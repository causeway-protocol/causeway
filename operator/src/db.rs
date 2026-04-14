//! Postgres pool wiring + migration runner.
//!
//! Each operator runs its own local Postgres instance with two persistent
//! tables:
//!   * `shares`  — encrypted FROST KeyPackage blobs.
//!   * `rounds`  — per-round state machine + transcripts indexed by round_id.
//!
//! Migrations live under `migrations/`; we apply them at startup so a
//! freshly-installed operator only needs the database URL configured.

use anyhow::{Context, Result};
use sqlx::postgres::{PgPoolOptions, Postgres};
use sqlx::Pool;

pub type DbPool = Pool<Postgres>;

/// Open a Postgres connection pool from a connection URL. Defaults are
/// tuned for a single operator process: 5 connections, 30-second idle
/// timeout. Bump if the operator starts running concurrent rounds.
pub async fn connect(database_url: &str) -> Result<DbPool> {
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .idle_timeout(Some(std::time::Duration::from_secs(30)))
        .connect(database_url)
        .await
        .with_context(|| format!("connect to postgres at {database_url}"))?;
    Ok(pool)
}

/// Apply pending migrations from the embedded `migrations/` directory.
pub async fn migrate(pool: &DbPool) -> Result<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .context("apply migrations")?;
    Ok(())
}

/// Convenience: connect + migrate in one shot, used by `main`.
pub async fn open_and_migrate(database_url: &str) -> Result<DbPool> {
    let pool = connect(database_url).await?;
    migrate(&pool).await?;
    Ok(pool)
}
