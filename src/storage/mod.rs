//! Persistent storage layer for `ScorchKit`.
//!
//! Provides async `PostgreSQL` access via `sqlx` for storing projects,
//! scan records, and tracked findings. This module is feature-gated
//! behind the `storage` Cargo feature — it is not compiled into the
//! default CLI-only build.
//!
//! # Usage
//!
//! ```no_run
//! use scorchkit::storage;
//!
//! # async fn example() -> scorchkit::engine::error::Result<()> {
//! let pool = storage::connect("postgresql://localhost/scorchkit").await?;
//! storage::migrate::run_migrations(&pool).await?;
//! # Ok(())
//! # }
//! ```

pub mod attack_paths;
pub mod context;
pub mod findings;
pub mod intelligence;
pub mod jobs;
pub mod metrics;
pub mod migrate;
pub mod models;
pub mod projects;
pub mod scans;
pub mod schedules;
pub mod triage;
pub mod webhooks;

use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;

use crate::engine::error::{Result, ScorchError};

fn postgres_timestamp(value: chrono::DateTime<chrono::Utc>) -> Result<time::OffsetDateTime> {
    postgres_timestamp_from_parts((value.timestamp(), value.timestamp_subsec_nanos()))
}

fn postgres_record_timestamp(value: scorchkit_time::UtcTimestamp) -> Result<time::OffsetDateTime> {
    postgres_timestamp_from_parts(value.unix_parts())
}

/// Project Unix seconds and their leap-preserving fraction onto the `PostgreSQL` timeline.
/// The index folds a leap second into the next second. The canonical JSON retains the leap.
pub(crate) fn postgres_timestamp_from_parts(
    (seconds, nanos): (i64, u32),
) -> Result<time::OffsetDateTime> {
    let nanos = i128::from(seconds) * 1_000_000_000 + i128::from(nanos);
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|error| ScorchError::Database(format!("unsupported database timestamp: {error}")))
}

/// Check the exact microsecond written by `SQLx` for a canonical document.
pub(crate) fn stored_record_time_matches(
    column: scorchkit_time::UtcTimestamp,
    recorded: scorchkit_time::UtcTimestamp,
) -> bool {
    // SQLx truncates signed durations toward the PostgreSQL epoch (2000-01-01).
    let postgres_nanos = |seconds: i64, nanos: u32| {
        (i128::from(seconds) - 946_684_800) * 1_000_000_000 + i128::from(nanos)
    };
    let (seconds, nanos) = recorded.unix_parts();
    let raw = postgres_nanos(seconds, nanos);
    let (seconds, nanos) = column.unix_parts();
    postgres_nanos(seconds, nanos) == raw / 1_000 * 1_000
}

/// Connect to a `PostgreSQL` database and return a connection pool.
///
/// The `database_url` should be a full `PostgreSQL` connection string,
/// e.g., `postgresql://user:password@localhost:5432/scorchkit`.
///
/// # Errors
///
/// Returns an error if the database connection fails.
pub async fn connect(database_url: &str) -> Result<PgPool> {
    let options = connection_options(database_url)?;
    PgPoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .map_err(|e| ScorchError::Database(format!("connection failed: {e}")))
}

/// Connect with a custom maximum connection count.
///
/// # Errors
///
/// Returns an error if the database connection fails.
pub async fn connect_with_max(database_url: &str, max_connections: u32) -> Result<PgPool> {
    let options = connection_options(database_url)?;
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options)
        .await
        .map_err(|e| ScorchError::Database(format!("connection failed: {e}")))
}

fn connection_options(database_url: &str) -> Result<PgConnectOptions> {
    let parsed_url = url::Url::parse(database_url).map_err(|_| {
        ScorchError::Database("connection failed: connection URL is invalid".to_string())
    })?;
    let options = PgConnectOptions::from_str(database_url).map_err(|_| {
        ScorchError::Database("connection failed: connection URL is invalid".to_string())
    })?;

    let username_is_explicit =
        !parsed_url.username().is_empty() || parsed_url.query_pairs().any(|(key, _)| key == "user");
    if !username_is_explicit {
        let expected_username = std::env::var("PGUSER")
            .ok()
            .or_else(|| whoami::username().ok())
            .unwrap_or_else(|| "unknown".to_string());
        if options.get_username() != expected_username {
            return Err(ScorchError::Database(
                "connection URL omitted a username, but the local PostgreSQL username could not be resolved"
                    .to_string(),
            ));
        }
    }

    Ok(options)
}

/// Connect using application configuration.
///
/// Resolves the database URL with the following precedence:
/// 1. `url_override` parameter (from CLI `--database-url` flag)
/// 2. `config.url` (from `config.toml` `[database]` section)
/// 3. `DATABASE_URL` environment variable
///
/// If `config.migrate_on_startup` is true, runs pending migrations
/// after connecting.
///
/// # Errors
///
/// Returns an error if no database URL is configured, the connection
/// fails, or migration execution fails.
pub async fn connect_from_config(
    config: &crate::config::DatabaseConfig,
    url_override: Option<&str>,
) -> Result<PgPool> {
    let url = url_override
        .map(String::from)
        .or_else(|| config.url.clone())
        .or_else(|| std::env::var("DATABASE_URL").ok())
        .ok_or_else(|| {
            ScorchError::Config(
                "no database URL configured. Set database.url in config.toml, \
                 pass --database-url, or set DATABASE_URL environment variable"
                    .to_string(),
            )
        })?;

    let pool = connect_with_max(&url, config.max_connections).await?;

    if config.migrate_on_startup {
        migrate::run_migrations(&pool).await?;
    }

    Ok(pool)
}
