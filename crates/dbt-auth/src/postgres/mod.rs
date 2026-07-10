use crate::{AdapterConfig, Auth, AuthError, AuthOutcome, auth_configure_pipeline};
use database::Builder as DatabaseBuilder;

use dbt_adbc::{Backend, database};
use std::borrow::Cow;

/// libpq conninfo keywords that map directly from the dbt postgres profile and
/// must be forwarded into the connection URI (they are NOT part of userinfo and
/// were previously dropped on the floor).
///
/// See https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-PARAMKEYWORDS
const SSL_CONNINFO_KEYS: &[&str] = &["sslmode", "sslcert", "sslkey", "sslrootcert"];

#[derive(Debug)]
enum PostgresAuthIR<'a> {
    Database {
        user: &'a str,
        password: &'a str,
        host: &'a str,
        port: Cow<'a, str>,
        database: &'a str,
    },
}

impl<'a> PostgresAuthIR<'a> {
    pub fn apply(self, mut builder: DatabaseBuilder) -> Result<DatabaseBuilder, AuthError> {
        match self {
            Self::Database {
                user,
                password,
                host,
                port,
                database,
            } => {
                builder.with_parse_uri(format!(
                    "postgresql://{user}:{password}@{host}:{port}/{database}",
                ))?;
            }
        }

        Ok(builder)
    }
}

fn parse_auth<'a>(config: &'a AdapterConfig) -> Result<PostgresAuthIR<'a>, AuthError> {
    Ok(PostgresAuthIR::Database {
        user: config.require_str("user")?,
        password: config.require_str("password")?,
        host: config.require_str("host")?,
        // In profiles.yml `port` is commonly an integer; accept both numeric and string values.
        port: config.require_string("port")?,
        database: config.require_str("database")?,
    })
}

/// Forward SSL/TLS conninfo keywords from the profile into the connection URI.
///
/// The base URI built in `PostgresAuthIR::apply` only carries user/password/
/// host/port/database. Anything else in the profile (notably `sslmode` and the
/// `ssl*` cert paths, which are REQUIRED to reach a TLS-only endpoint such as
/// AWS RDS/Aurora) was silently discarded here. We re-parse the URI the builder
/// already holds and append the SSL keywords as query pairs, which libpq reads
/// as connection options.
fn apply_connection_args(
    config: &AdapterConfig,
    mut builder: DatabaseBuilder,
) -> Result<DatabaseBuilder, AuthError> {
    // Collect the SSL keywords that are actually present, preserving borrowed data.
    let ssl_pairs: Vec<(&'static str, &str)> = SSL_CONNINFO_KEYS
        .iter()
        .filter_map(|&key| config.get_str(key).map(|value| (key, value)))
        .collect();

    if ssl_pairs.is_empty() {
        return Ok(builder);
    }

    // The builder already holds the URI produced by `apply`; re-parse it so the
    // url crate handles query encoding/merging correctly.
    let mut uri = builder.uri().cloned().ok_or_else(|| {
        AuthError::config("postgres connection URI was not set before applying SSL options")
    })?;
    {
        let mut query = uri.query_pairs_mut();
        for (key, value) in ssl_pairs {
            query.append_pair(key, value);
        }
    }
    builder.with_uri(uri);

    Ok(builder)
}

pub struct PostgresAuth;

impl Auth for PostgresAuth {
    fn backend(&self) -> Backend {
        Backend::Postgres
    }

    fn configure(&self, config: &AdapterConfig) -> Result<AuthOutcome, AuthError> {
        auth_configure_pipeline!(self.backend(), &config, parse_auth, apply_connection_args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_options::uri_value;
    use dbt_test_primitives::assert_contains;
    use dbt_yaml::Mapping;

    #[test]
    fn test_uri_contains_expected_parts() {
        let config = Mapping::from_iter([
            ("user".into(), "alice".into()),
            ("password".into(), "secret".into()),
            ("host".into(), "pg.local".into()),
            ("port".into(), "5432".into()),
            ("database".into(), "db".into()),
        ]);

        let builder = PostgresAuth {}
            .configure(&AdapterConfig::new(config))
            .expect("configure")
            .builder;

        let uri = uri_value(&builder);
        assert_contains!(&uri, "postgresql://alice:secret@pg.local:5432/db");
        assert_contains!(&uri, "user=alice");
        assert_contains!(&uri, "password=secret");
    }

    #[test]
    fn test_sslmode_is_forwarded_into_uri() {
        // sslmode=require must reach the driver as a conninfo query param, or a
        // TLS-only endpoint (e.g. AWS RDS) can never be contacted. Prior to the
        // fix, apply_connection_args was a no-op and this value was dropped.
        let config = Mapping::from_iter([
            ("user".into(), "alice".into()),
            ("password".into(), "secret".into()),
            ("host".into(), "pg.local".into()),
            ("port".into(), "5432".into()),
            ("database".into(), "db".into()),
            ("sslmode".into(), "require".into()),
            ("sslrootcert".into(), "/etc/ssl/rds-ca.pem".into()),
        ]);

        let builder = PostgresAuth {}
            .configure(&AdapterConfig::new(config))
            .expect("configure")
            .builder;

        let uri = uri_value(&builder);
        assert_contains!(&uri, "sslmode=require");
        assert_contains!(&uri, "sslrootcert=");
    }

    #[test]
    fn test_no_ssl_options_leaves_uri_unchanged() {
        // When no ssl* keys are present the URI must be identical to the
        // pre-fix behavior (no stray query keys beyond user/password).
        let config = Mapping::from_iter([
            ("user".into(), "alice".into()),
            ("password".into(), "secret".into()),
            ("host".into(), "pg.local".into()),
            ("port".into(), "5432".into()),
            ("database".into(), "db".into()),
        ]);

        let builder = PostgresAuth {}
            .configure(&AdapterConfig::new(config))
            .expect("configure")
            .builder;

        let uri = uri_value(&builder);
        assert!(!uri.contains("sslmode"));
    }

    #[test]
    fn test_port_accepts_integer_value() {
        let config: Mapping = dbt_yaml::from_str(
            r#"
user: alice
password: secret
host: pg.local
port: 5432
database: db
"#,
        )
        .expect("parse yaml");

        let builder = PostgresAuth {}
            .configure(&AdapterConfig::new(config))
            .expect("configure")
            .builder;

        let uri = uri_value(&builder);
        assert_contains!(&uri, "postgresql://alice:secret@pg.local:5432/db");
    }
}
