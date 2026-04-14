//! Causeway operator daemon entrypoint.
//!
//! Runs a tokio multi-threaded runtime, opens the local Postgres pool
//! holding share + transcript state, and serves the operator gRPC
//! surface. The signing logic lives in submodules under `src/`; this
//! file is glue.

use anyhow::{Context, Result};
use tracing_subscriber::{fmt, EnvFilter};

mod db;
mod secret;
mod share_db;

#[tokio::main]
async fn main() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_target(false)
        .compact()
        .init();

    tracing::info!(version = env!("CARGO_PKG_VERSION"), "causeway-operator starting");

    let database_url = std::env::var("CAUSEWAY_OPERATOR_DB_URL").context(
        "CAUSEWAY_OPERATOR_DB_URL must point at the operator's local Postgres instance",
    )?;
    let _pool = db::open_and_migrate(&database_url).await?;
    tracing::info!("postgres pool ready, migrations applied");

    tracing::warn!("operator daemon scaffold only — gRPC surface lands Day 8");
    Ok(())
}
