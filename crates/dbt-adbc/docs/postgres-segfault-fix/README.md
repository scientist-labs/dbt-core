# EXPERIMENTAL Postgres adapter SIGSEGV-on-connect — root cause & fix

## Symptom
With `DBT_ALLOW_EXPERIMENTAL_ADAPTERS=true`, `dbt parse`/`dbt list`/`dbt debug`
succeed but `dbt run` against any Postgres SIGSEGVs (exit 139) before any user
SQL executes, for **every** `sslmode` (disable / prefer / require / allow) and
against both a no-SSL trust server and a TLS-enabled (RDS-analog) server.

## Root cause (confirmed by binary forensics on the shipped dylib)
The prebuilt `libadbc_driver_postgresql-0.21.0+dbt0.21.0.dylib` is mis-linked.

- `otool -L` shows only `libc++`/`libSystem` — libpq is statically pulled in, but
  there are **no** load commands for `libpq`/`libssl`/`libcrypto`.
- `nm` shows `_PQconnectdb` and `_sslVerifyProtocolVersion` **defined** (T/t), yet
  `_pg_strcasecmp`, `_pg_getaddrinfo_all`, `_pg_b64_encode`, `_pg_hmac_*`, … are
  **undefined** (U) — 349 undefined externals total.
- `otool -tvV` at `_sslVerifyProtocolVersion` shows `bl … symbol stub for
  _pg_strcasecmp`.

libpq's static archive (`libpq.a`) supplies `fe-connect.o` (PQconnectdb,
sslVerifyProtocolVersion) but its calls into **libpgport**/**libpgcommon** are
unresolved because the arrow-adbc Postgres driver links the SHARED target against
`${LIBPQ_LINK_LIBRARIES}` — derived from `libpq.pc`'s `Libs:` (`-lpq`) only. The
companion archives are exposed solely via `Libs.private:` (`-lpgcommon -lpgport
-lssl -lcrypto`), which pkg-config surfaces under the `*_STATIC_*` variables that
only the STATIC target consumes. Apple shared drivers are built with
`-undefined dynamic_lookup` (`c/cmake_modules/BuildUtils.cmake`), so the missing
symbols become deferred flat-namespace lookups that resolve to **NULL** at load.

On connect, `pqConnectOptions2()` validates `ssl_min_protocol_version` /
`ssl_max_protocol_version` by calling `sslVerifyProtocolVersion()`. That returns
early for NULL/empty, **but libpq defaults `ssl_min_protocol_version` to
`"TLSv1.2"`** for every connection, so it calls `pg_strcasecmp("TLSv1.2", …)` —
a `bl` to a NULL stub → jump to `pc=0` → `EXC_BAD_ACCESS` / SIGSEGV. This is
pre-`sslmode`-branch and pre-SSL-handshake, which is exactly why it crashes
identically for all sslmodes and on non-TLS servers.

A Rust-side workaround is impossible: even if you forced
`ssl_min_protocol_version=`/`ssl_max_protocol_version=` empty to dodge the first
`pg_strcasecmp`, the connect path immediately calls the also-undefined
`pg_getaddrinfo_all` (host resolution) and `pg_b64_encode`/`pg_hmac_*` (SCRAM
auth). The crash can only be fixed by rebuilding the driver dylib.

## The fix (PRIMARY — in dbt-labs/arrow-adbc)
See `arrow-adbc-postgres-static-libpq.patch` in this directory. It makes the
SHARED `adbc_driver_postgresql` target link the full **static** libpq closure
(pgport + pgcommon + ssl + crypto) by pointing `LIBPQ_LINK_LIBRARIES` at
`LIBPQ_STATIC_LINK_LIBRARIES`. Scoped to `c/driver/postgresql/CMakeLists.txt`
only — it does not touch the global `-undefined dynamic_lookup`, so no other
Apple shared driver can regress.

### How to verify the rebuilt dylib before publishing
```
nm libadbc_driver_postgresql-*.dylib | grep -E ' U _pg_strcasecmp| U _pg_getaddrinfo_all| U _pg_b64_encode'
# EXPECTED: no output (these must be defined 't'/'T', not undefined 'U')
otool -tvV libadbc_driver_postgresql-*.dylib | grep -A2 '_sslVerifyProtocolVersion:'
# EXPECTED: the pg_strcasecmp branch targets a real address, not a NULL flat-namespace stub
```

## The follow-on (in THIS repo, dbt-core — do AFTER the artifact is republished)
This is purely mechanical and MUST NOT be done before a fixed artifact exists at
the CDN, or it will break the adapter with a checksum/download failure. It is
intentionally **not** applied in this branch.

1. `crates/dbt-adbc/src/lib.rs` — bump
   `POSTGRES_DRIVER_VERSION` (currently `"0.21.0+dbt0.21.0"`) to the republished
   version, e.g. `"0.22.0+dbt0.22.1"`.
2. `crates/dbt-adbc/src/checksums.rs` — add the new SHA-256 rows for the
   `("postgresql", <os>, <arch>, <new-version>)` tuples on all four platforms
   (apple-darwin aarch64/x86_64, manylinux aarch64/x86_64, pc-windows-msvc
   x86_64). The table is sorted; keep it sorted.
3. `crates/dbt-adbc/drivers.toml` — add `"postgresql-<new-version>"` to the list.

## Regression test
`crates/dbt-adbc/tests/driver/mod.rs::postgres_connect_smoke` (gated behind
`ADBC_POSTGRES_URI`) isolates the connect step so a re-broken driver surfaces at
the driver-load boundary. Point `ADBC_POSTGRES_URI` at a TLS server with
`?sslmode=require` to exercise the exact SSL code path that crashes.
```
export ADBC_POSTGRES_URI="postgres://user:pw@host:5432/db?sslmode=require"
cargo test -p dbt-adbc --test dbt_adbc_tests postgres_connect_smoke
```
