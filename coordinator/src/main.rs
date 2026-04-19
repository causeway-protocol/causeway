//! Causeway coordinator daemon entrypoint.
//!
//! Loads the active-vault `PublicKeyPackage` from disk, opens connections
//! to the 7 operator daemons, and serves the `CoordinatorControl` gRPC
//! surface — the CLI's hand into the coordinator. Each
//! `RunSigningRound` request fans out to operators 0..=6 (filtered by
//! the participating bitmask) and returns the aggregated 64-byte
//! Schnorr signature.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use causeway_frost_btc::frost;
use tonic::transport::Server;
use tracing_subscriber::{fmt, EnvFilter};

use causeway_coordinator::control::ControlService;

#[tokio::main]
async fn main() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_target(false)
        .compact()
        .init();

    let label = std::env::var("CAUSEWAY_COORDINATOR_LABEL").unwrap_or_else(|_| "a".into());
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        coordinator_label = %label,
        "causeway-coordinator starting"
    );

    let endpoints_csv = std::env::var("CAUSEWAY_OPERATOR_ENDPOINTS")
        .context("CAUSEWAY_OPERATOR_ENDPOINTS must be set (csv of 7 host:port)")?;
    let endpoints: Vec<String> = endpoints_csv.split(',').map(|s| s.trim().to_string()).collect();
    if endpoints.len() != 7 {
        anyhow::bail!(
            "CAUSEWAY_OPERATOR_ENDPOINTS must have exactly 7 entries (got {})",
            endpoints.len()
        );
    }
    let mut operator_endpoints: [String; 7] = Default::default();
    for (i, e) in endpoints.into_iter().enumerate() {
        operator_endpoints[i] = e;
    }
    tracing::info!(operator_endpoints = ?operator_endpoints, "operator targets");

    let public_key_path = std::env::var("CAUSEWAY_PUBLIC_KEY_PACKAGE_PATH")
        .unwrap_or_else(|_| "/var/causeway/shares/public-key-package.hex".into());
    let pkp_hex = std::fs::read_to_string(PathBuf::from(&public_key_path))
        .with_context(|| format!("read public-key-package at {}", public_key_path))?;
    let pkp_bytes = hex::decode(pkp_hex.trim()).context("decode public-key-package hex")?;
    let public_key_package = frost::keys::PublicKeyPackage::deserialize(&pkp_bytes)
        .context("deserialize PublicKeyPackage")?;
    tracing::info!("public key package loaded for active vault epoch");

    let bind = std::env::var("CAUSEWAY_COORDINATOR_BIND").unwrap_or_else(|_| {
        if label == "a" {
            "0.0.0.0:50090".into()
        } else {
            "0.0.0.0:50091".into()
        }
    });
    let addr: std::net::SocketAddr = bind.parse().context("parse bind addr")?;

    let svc = ControlService::new(operator_endpoints, Arc::new(public_key_package));
    tracing::info!(%addr, "coordinator control gRPC listening");
    Server::builder()
        .add_service(svc.into_server())
        .serve(addr)
        .await
        .context("coordinator gRPC server")?;
    Ok(())
}
