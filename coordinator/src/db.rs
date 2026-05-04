//! Postgres pool used by the shielded prover state (Sapling notes,
//! witness paths, FVK at rest).
//!
//! Initialised once at coordinator boot from the
//! `CAUSEWAY_COORDINATOR_DB` env var. Migrations under
//! `coordinator/migrations/` are applied on startup before the gRPC
//! listener begins accepting traffic, so no in-flight round can race
//! a half-applied schema.

use std::env;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use sqlx::postgres::{PgPool, PgPoolOptions};

pub const ENV_DB_URL: &str = "CAUSEWAY_COORDINATOR_DB";

/// Connect to Postgres if the env var is set. Returns `Ok(None)` when
/// unset — coordinator deployments without shielded support stay
/// happy without configuring a database.
pub async fn maybe_connect() -> Result<Option<PgPool>> {
    let url = match env::var(ENV_DB_URL) {
        Ok(u) if !u.is_empty() => u,
        _ => return Ok(None),
    };
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&url)
        .await
        .with_context(|| format!("connect to coordinator postgres at {url}"))?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| anyhow!("migrate coordinator schema: {e}"))?;
    tracing::info!(%url, "coordinator postgres pool ready, migrations applied");
    Ok(Some(pool))
}
