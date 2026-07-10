# dbt Fusion EXPERIMENTAL Postgres adapter — connect-time SIGSEGV: root cause & fix

**Status:** root cause confirmed by binary forensics. The crash is a **build/link
defect in the prebuilt `adbc_driver_postgresql` C dylib** shipped by dbt-labs, not
a bug in any dbt-core Rust code. It **cannot** be fixed by a dbt-core-only patch;
the real fix lives in `dbt-labs/arrow-adbc` and dbt-core then adopts the rebuilt
artifact. This branch lands (a) a genuinely-correct, independently-needed dbt-core
fix that forwards SSL conninfo options (required to reach RDS even once the driver
is fixed), (b) a gated connect regression test, and (c) the ready-to-apply
arrow-adbc patch plus adoption instructions under
`crates/dbt-adbc/docs/postgres-segfault-fix/`.

---

## Symptom

With `DBT_ALLOW_EXPERIMENTAL_ADAPTERS=true`, `dbt parse` / `dbt list` / `dbt debug`
succeed, but `dbt run` against any Postgres SIGSEGVs (exit 139) **before any user
SQL executes**, for *every* `sslmode` (disable / prefer / require / allow) and
against both a no-SSL trust server and a TLS-enabled (RDS-analog) server.

macOS crash report faulting frame:

```
pc = 0   (NULL function-pointer jump)
sslVerifyProtocolVersion + 0x2c
pqConnectOptions2  ->  PQconnectStart  ->  PQconnectdb
adbcpq::PostgresDatabase::Connect -> ::Init -> PostgresDatabaseInit
EXC_BAD_ACCESS (SIGSEGV), KERN_INVALID_ADDRESS at 0x0
```

---

## Root cause (confirmed by binary forensics on the shipped dylib)

The prebuilt `libadbc_driver_postgresql-0.21.0+dbt0.21.0.dylib` (macOS arm64) is
**mis-linked**: it statically absorbs libpq's `fe-*.o` objects but **not** the
companion static archives `libpgport` / `libpgcommon` that those objects call
into. Combined with the blanket Apple `-undefined dynamic_lookup` link flag, the
missing Postgres-internal helpers become unbound flat-namespace externals that
resolve to **NULL at load**.

Evidence (shipped dylib):

- `otool -L` → links only `libc++.1.dylib` / `libSystem.B.dylib` — **no** load
  command for `libpq`, `libssl`, or `libcrypto`.
- `nm` → `_PQconnectdb` and `_sslVerifyProtocolVersion` are **defined** (T/t),
  but `_pg_strcasecmp`, `_pg_getaddrinfo_all`, `_pg_b64_encode`, `_pg_hmac_*`, …
  are **undefined** (U) — ~349 undefined externals total.
- `otool -tvV` at `_sslVerifyProtocolVersion` → `bl … symbol stub for
  _pg_strcasecmp`; there is no defined `_pg_strcasecmp` in the image, so the lazy
  stub resolves to 0.

**Why it fires on every connection, TLS or not:** `PQconnectdb → pqConnectOptions2`
validates `ssl_min_protocol_version` / `ssl_max_protocol_version` via
`sslVerifyProtocolVersion()`. libpq defaults `ssl_min_protocol_version` to
`"TLSv1.2"` for *every* connection, so it calls `pg_strcasecmp("TLSv1.2", …)` —
a `bl` into the NULL stub → `pc=0` → SIGSEGV. This is **upstream of any `sslmode`
branch and before any TLS handshake**, which is exactly why the crash is identical
for all sslmodes and on non-TLS servers.

**Why no Rust workaround exists:** even if you forced
`ssl_min/max_protocol_version` empty to dodge the first `pg_strcasecmp`, the
connect path immediately reaches the also-undefined `pg_getaddrinfo_all` (host
resolution) and `pg_b64_encode` / `pg_hmac_*` (SCRAM auth). The crash can only be
removed by rebuilding the driver dylib.

**Empirical falsification of the "missing OpenSSL" hypothesis:** injecting
Homebrew `libssl`/`libcrypto` into the process (via added `LC_LOAD_DYLIB` +
ad-hoc re-sign) produced a **byte-identical** crash, because the *first* missing
symbol is `pg_strcasecmp` from **libpgport**, not an SSL symbol. OpenSSL is a
necessary part of the fix for the TLS *handshake*, but it is not the cause of the
connect crash.

### Where the bad link comes from (arrow-adbc @ pinned rev `d2808cf`)

- `c/driver/postgresql/CMakeLists.txt` (non-Windows branch): resolves libpq via
  `pkg_check_modules(LIBPQ REQUIRED libpq)`. The **SHARED** `adbc_driver_postgresql`
  target links `${LIBPQ_LINK_LIBRARIES}` — derived from `libpq.pc`'s `Libs:`
  (`-lpq` only). The companion archives (`-lpgcommon -lpgport -lssl -lcrypto`)
  live in `Libs.private:` and are surfaced by pkg-config only under the
  `*_STATIC_*` variables, which reach **only the STATIC target**.
- `c/cmake_modules/BuildUtils.cmake` (`APPLE AND NOT IOS`): sets
  `-undefined dynamic_lookup` on every shared driver, converting the missing
  archives from a hard link error into deferred flat-namespace lookups.
- `c/driver/postgresql/database.cc` `Connect()` is clean
  (`PQconnectdb(uri_.c_str())`) — there is nothing to fix in the driver *source*.

### Why Redshift works but Postgres doesn't

`crates/dbt-adbc/src/driver.rs:127/131` maps `Backend::Postgres →
adbc_driver_postgresql` (the broken `0.21.0+dbt0.21.0` dylib) vs
`Backend::Redshift → adbc_driver_redshift` (a **separate, independently
AWS-built** `0.18.0+dbt0.18.4` dylib that is linked correctly). Both share the
identical Rust URI builder (`crates/dbt-adbc/src/database/builder.rs:344-382`), so
the URI builder is exonerated; the difference is which binary is loaded.

### Why the Cargo `0.22` pin does not fix it

`Cargo.toml` (~345-350) pins the **Rust** crates `adbc-core` /
`adbc-driver-manager` / `adbc-ffi` to arrow-adbc `0.22`. The crashing artifact is
the **C dylib**, selected by version string in
`crates/dbt-adbc/src/lib.rs:88` (`POSTGRES_DRIVER_VERSION = "0.21.0+dbt0.21.0"`)
and fetched from the CDN. Bumping the Rust crates changes nothing about which
prebuilt dylib is downloaded.

---

## The fix

### PRIMARY — in `dbt-labs/arrow-adbc` (C++ build config)

`crates/dbt-adbc/docs/postgres-segfault-fix/arrow-adbc-postgres-static-libpq.patch`
(validated: applies cleanly with `git apply` and `patch -p1` against
`c/driver/postgresql/CMakeLists.txt` at rev `d2808cf`). It makes the SHARED
`adbc_driver_postgresql` target link the full **static** libpq closure
(`pgport` + `pgcommon` + `ssl` + `crypto`) by pointing `LIBPQ_LINK_LIBRARIES` at
`LIBPQ_STATIC_LINK_LIBRARIES` (guarded so it only fires when a static libpq is in
use). Scoped to the postgres driver's CMakeLists only — it does **not** touch the
global `-undefined dynamic_lookup`, so no other Apple shared driver can regress.

A new `adbc_driver_postgresql-<ver>+dbt<ver>` artifact must then be **rebuilt and
republished to the CDN for all four platform triplets** (apple-darwin
aarch64/x86_64, manylinux_2_17-linux-gnu aarch64/x86_64, pc-windows-msvc x86_64).

Verify the rebuilt dylib before publishing:

```
nm libadbc_driver_postgresql-*.dylib | grep -E ' U _pg_strcasecmp| U _pg_getaddrinfo_all| U _pg_b64_encode'
# EXPECTED: no output (these must be defined t/T, not undefined U)
otool -L libadbc_driver_postgresql-*.dylib | grep -Ei 'ssl|crypto'
# EXPECTED (or statically embedded): OpenSSL present so TLS/RDS works
```

### ADOPTION — in dbt-core (this repo), ONLY after the artifact is republished

Purely mechanical; **must not** be done before a fixed CDN artifact exists or the
adapter breaks with a checksum/download failure. Deliberately **not** applied on
this branch:

1. `crates/dbt-adbc/src/lib.rs:88` — bump `POSTGRES_DRIVER_VERSION` to the new
   version.
2. `crates/dbt-adbc/src/checksums.rs` (~404) — add SHA-256 rows for the
   `("postgresql", <os>, <arch>, <new-version>)` tuples on all four platforms;
   keep the table sorted.
3. `crates/dbt-adbc/drivers.toml` — add the new `postgresql-<new-version>` entry.

### SECONDARY (landed on this branch) — forward SSL conninfo options

**Independent of the crash**, dbt-core silently dropped every Postgres SSL option.
`crates/dbt-auth/src/postgres/mod.rs::apply_connection_args` was a literal no-op
(`Ok(builder)`), and the base URI carried only user/password/host/port/database.
So `sslmode` / `sslcert` / `sslkey` / `sslrootcert` from the profile (parsed into
`PostgresDbConfig`, `crates/dbt-schemas/src/schemas/profiles.rs:741-747`) **never
reached libpq** — making a TLS-only endpoint (AWS RDS/Aurora) unreachable even by
a correctly-linked driver. This branch implements `apply_connection_args` to
append the SSL keywords as URI query pairs (borrowed `&str` via `get_str`, per the
`dbt-auth` crate CLAUDE.md invariants), plus a read-only `Builder::uri()` getter
in `crates/dbt-adbc/src/database/builder.rs` so the auth pipeline can read the URI
that `apply()` set.

This is a real, upstreamable dbt-core fix on its own, **but it does not and cannot
stop the SIGSEGV** — the crash is pre-`sslmode`-branch inside the broken dylib.

---

## What this branch contains

| File | Change |
|------|--------|
| `crates/dbt-auth/src/postgres/mod.rs` | Implement `apply_connection_args` to forward `sslmode`/`sslcert`/`sslkey`/`sslrootcert` into the conninfo URI; + 2 DB-free unit tests. |
| `crates/dbt-adbc/src/database/builder.rs` | Add read-only `Builder::uri()` getter. |
| `crates/dbt-adbc/tests/driver/mod.rs` | Add gated `postgres_connect_smoke` regression test (env `ADBC_POSTGRES_URI`) that isolates the connect step. |
| `crates/dbt-adbc/docs/postgres-segfault-fix/arrow-adbc-postgres-static-libpq.patch` | The real fix, ready to apply to `dbt-labs/arrow-adbc`. |
| `crates/dbt-adbc/docs/postgres-segfault-fix/README.md` | Forensics + verify/adopt instructions. |
| `POSTGRES_SEGFAULT_FINDINGS.md` | This document. |

No runtime code path that selects/loads the driver is changed, so no other adapter
(snowflake/bigquery/databricks/redshift/duckdb/salesforce) can regress.

---

## Reproduction

```
env HOME=<tmp> DBT_ALLOW_EXPERIMENTAL_ADAPTERS=true \
  <fusion-cli>/dbt run --project-dir <proj> --profiles-dir <proj>
# -> exit 139 (SIGSEGV) before any user SQL, against both trust and TLS servers.
```

Reproduced against a local `postgres:17` trust server (sslmode=disable) **and** a
throwaway TLS-enabled `postgres:17` server (`ssl=on`, verified working from host
`psql --set=sslmode=require`) — both exit 139, identically.

Regression test (post-fix, once a rebuilt driver exists):

```
export ADBC_POSTGRES_URI="postgres://user:pw@host:5432/db?sslmode=require"
cargo test -p dbt-adbc --test dbt_adbc_tests postgres_connect_smoke
```

---

## RDS / TLS compatibility (prod is AWS RDS)

**Do not treat this branch as RDS-ready on its own.** Honest status:

- **Connect crash on the TLS path:** the SIGSEGV reproduces **identically** with
  `sslmode=require` against a real TLS-enabled Postgres (exit 139). It happens in
  libpq option validation *before* the TLS handshake, so RDS's mandatory-TLS
  endpoint faceplants at the same point as a trust server. `sslmode=require` does
  **not** error cleanly today — it crashes.
- **Does the arrow-adbc fix restore TLS/RDS?** Yes, by construction *provided the
  rebuilt static libpq embeds OpenSSL*. The vcpkg `libpq` port's default features
  include `openssl`, and its `Libs.private` surfaces `-lssl -lcrypto` into
  `LIBPQ_STATIC_LINK_LIBRARIES`, which the patch links into the shared driver. So
  the rebuilt dylib should (a) resolve `pg_strcasecmp`/`pg_getaddrinfo_all`/
  `pg_b64_encode` (ending the crash) and (b) carry real OpenSSL for the handshake.
  **This must be verified on the rebuilt binary** with the `otool -L … ssl|crypto`
  and `nm … U _pg_*` checks above — it is currently reasoned/structural, **not**
  empirically demonstrated (no fixed binary was producible in this pass).
- **`verify-ca` / `verify-full`:** the SSL-forwarding patch now delivers
  `sslmode` and `sslrootcert` to libpq, so these modes are *configurable* for the
  first time. But they additionally require a CA bundle reachable at the
  `sslrootcert` path at runtime; the fix links OpenSSL but does not provision a CA
  store. `verify-full` is therefore **unproven** end-to-end and should be smoke-
  tested against the actual RDS CA bundle once a rebuilt driver exists. Only
  `sslmode=require` (no server-cert verification) is covered by the structural
  argument.

Bottom line: RDS-readiness requires **both** the arrow-adbc rebuild (with OpenSSL)
**and** the SSL-forwarding patch on this branch, then an end-to-end smoke test
against a real RDS/Aurora endpoint with `verify-full` + the RDS CA bundle.

---

## Remaining work to a green build + real end-to-end run

1. **arrow-adbc:** apply the patch to a `scientist-labs/arrow-adbc` fork (or
   upstream to apache/arrow-adbc — see the note in the patch header about guarding
   the static override for dynamic-libpq distro builds), rebuild the postgres
   driver per-platform with the vcpkg static triplet, run the `nm`/`otool` verify
   gate, and publish a new `postgresql-<ver>+dbt<ver>` artifact to the CDN.
2. **dbt-core adoption:** bump `POSTGRES_DRIVER_VERSION` + add checksums +
   `drivers.toml` entry (the 3 mechanical steps above).
3. **Build the Fusion CLI from this checkout** (heavy full-workspace build) so the
   patched constants are exercised — the shipped preview CLI hard-codes
   `0.21.0+dbt0.21.0`.
4. **End-to-end:** run `postgres_connect_smoke` and a real `dbt run` against
   (a) the local trust server and (b) a TLS server / RDS endpoint with
   `sslmode=require` and then `verify-full` + CA bundle; confirm exit 0 and that
   `sslmode` reached libpq.
