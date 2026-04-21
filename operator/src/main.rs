//! Causeway operator daemon entrypoint.
//!
//! Loads the per-operator FROST share + Ed25519 identity from disk,
//! then serves the `OperatorSigning` gRPC surface backed by the in-memory
//! transcript store + FROST round-1 / round-2 logic. Postgres is opened
//! and migrated if `CAUSEWAY_OPERATOR_DB_URL` is set so the share-storage
//! path stays exercised; the in-flight signing-round state itself is
//! kept in memory for simplicity.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use tonic::transport::Server;
use tracing_subscriber::{fmt, EnvFilter};

use causeway_operator::ecdsa::bootstrap as ecdsa_bootstrap;
use causeway_operator::ecdsa::grpc::OperatorEcdsaService;
use causeway_operator::{bootstrap, db, grpc::OperatorService};

#[tokio::main]
async fn main() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_target(false)
        .compact()
        .init();

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "causeway-operator starting"
    );

    let index: u16 = std::env::var("CAUSEWAY_OPERATOR_INDEX")
        .context("CAUSEWAY_OPERATOR_INDEX must be set (0..=6)")?
        .parse()
        .context("parse CAUSEWAY_OPERATOR_INDEX")?;
    let bind = std::env::var("CAUSEWAY_OPERATOR_GRPC_BIND")
        .unwrap_or_else(|_| format!("0.0.0.0:{}", 50051 + index));
    let addr: std::net::SocketAddr = bind.parse().context("parse gRPC bind addr")?;
    tracing::info!(operator_index = index, gRPC = %addr, "operator config");

    let share_path = std::env::var("CAUSEWAY_OPERATOR_SHARE_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/shares/operator-{}.json", index));
    let identity_path = std::env::var("CAUSEWAY_OPERATOR_IDENTITY_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/identities/operator-{}.key", index));

    let signing = bootstrap::load_signing_state(
        &PathBuf::from(&share_path),
        &PathBuf::from(&identity_path),
    )
    .with_context(|| {
        format!(
            "load signing state from share={} identity={}",
            share_path, identity_path
        )
    })?;
    tracing::info!(
        participant_index = signing.participant_index,
        "FROST share + identity loaded"
    );

    if let Ok(database_url) = std::env::var("CAUSEWAY_OPERATOR_DB_URL") {
        let _pool = db::open_and_migrate(&database_url).await?;
        tracing::info!("postgres pool ready, migrations applied");
    } else {
        tracing::info!("CAUSEWAY_OPERATOR_DB_URL unset; running with in-memory transcript only");
    }

    let mut service = OperatorService::new().with_signing(Arc::clone(&signing));
    if let Ok(vault_hex) = std::env::var("CAUSEWAY_VAULT_PUBKEY_HEX") {
        if let Ok(vault) = decode_32(&vault_hex) {
            service = service.with_vault(vault);
        }
    }
    if let Ok(tenant_hex) = std::env::var("CAUSEWAY_TENANT_PUBKEY_HEX") {
        if let Ok(tenant) = decode_32(&tenant_hex) {
            service = service.with_tenant(tenant);
        }
    }
    let server_svc = service.into_server();

    // ECDSA service registers only when an ETH share is present.
    // Operators boot BTC-only when the ETH share file is missing,
    // letting M1.0 deployments coexist with M1.1 deployments.
    let eth_share_path = std::env::var("CAUSEWAY_OPERATOR_ETH_SHARE_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/eth-shares/operator-{}.json", index));
    let eth_identity_path = std::env::var("CAUSEWAY_OPERATOR_ETH_IDENTITY_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/eth-identities/operator-{}.key", index));

    let mut server_builder = Server::builder();
    let mut server_builder_with_btc = server_builder.add_service(server_svc);

    if std::path::Path::new(&eth_share_path).exists()
        && std::path::Path::new(&eth_identity_path).exists()
    {
        // Clone the Ed25519 secret into an Arc so the ECDSA service
        // shares the same identity bytes. SigningKey doesn't own its
        // bytes irreversibly so a clone is just a 32-byte copy.
        let identity_arc = Arc::new(signing.identity.clone());
        match ecdsa_bootstrap::load_ecdsa_state(
            std::path::Path::new(&eth_share_path),
            std::path::Path::new(&eth_identity_path),
            identity_arc,
        ) {
            Ok(ecdsa_state) => {
                tracing::info!(
                    participant_index = ecdsa_state.participant_index,
                    "ECDSA share + identity loaded; OperatorEcdsa registered"
                );
                let ecdsa_svc = OperatorEcdsaService::new(ecdsa_state);
                server_builder_with_btc =
                    server_builder_with_btc.add_service(ecdsa_svc.into_server());
            }
            Err(e) => {
                tracing::warn!(error = %e, "ETH share found but failed to load; running BTC-only");
            }
        }
    } else {
        tracing::info!(
            eth_share_path = %eth_share_path,
            "no ETH share present; running BTC-only"
        );
    }

    tracing::info!(%addr, "operator gRPC server listening");
    server_builder_with_btc
        .serve(addr)
        .await
        .context("operator gRPC server")?;
    Ok(())
}

fn decode_32(hex_str: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim_start_matches("0x")).context("hex decode")?;
    if bytes.len() != 32 {
        anyhow::bail!("expected 32 bytes, got {}", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}
