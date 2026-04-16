//! Causeway coordinator daemon entrypoint.

use anyhow::Result;
use tracing_subscriber::{fmt, EnvFilter};

#[tokio::main]
async fn main() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_target(false)
        .compact()
        .init();

    tracing::info!(version = env!("CARGO_PKG_VERSION"), "causeway-coordinator starting");
    tracing::warn!("scaffold only — full dispatch/publish pipeline lands incrementally on Day 9");
    Ok(())
}
