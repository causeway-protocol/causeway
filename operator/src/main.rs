//! Causeway operator daemon entrypoint.
//!
//! Runs a tokio multi-threaded runtime, opens the local Postgres pool
//! holding share + transcript state, and serves the operator gRPC
//! surface. The signing logic lives in submodules under `src/`; this
//! file is glue.

use anyhow::Result;
use tracing_subscriber::{fmt, EnvFilter};

#[tokio::main]
async fn main() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_target(false)
        .compact()
        .init();

    tracing::info!(version = env!("CARGO_PKG_VERSION"), "causeway-operator starting");
    tracing::warn!("operator daemon scaffold only — gRPC surface lands Day 8");
    Ok(())
}
