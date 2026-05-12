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

    // The OperatorEcdsa service registers when ANY per-asset share
    // is present (ETH or ZEC, independently). Each asset has its own
    // DKG output, identity secret, and on-chain operator-set; the
    // service routes per-RPC by asset byte.
    let eth_share_path = std::env::var("CAUSEWAY_OPERATOR_ETH_SHARE_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/eth-shares/operator-{}.json", index));
    let eth_identity_path = std::env::var("CAUSEWAY_OPERATOR_ETH_IDENTITY_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/eth-identities/operator-{}.key", index));
    let zec_share_path = std::env::var("CAUSEWAY_OPERATOR_ZEC_SHARE_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/zec-shares/operator-{}.json", index));
    let zec_identity_path = std::env::var("CAUSEWAY_OPERATOR_ZEC_IDENTITY_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/zec-identities/operator-{}.key", index));

    let mut server_builder = Server::builder();
    let mut server_builder_with_btc = server_builder.add_service(server_svc);

    let identity_arc = Arc::new(signing.identity.clone());
    let mut ecdsa_svc: Option<OperatorEcdsaService> = None;

    // ETH (asset byte 1).
    if std::path::Path::new(&eth_share_path).exists()
        && std::path::Path::new(&eth_identity_path).exists()
    {
        match ecdsa_bootstrap::load_ecdsa_state(
            std::path::Path::new(&eth_share_path),
            std::path::Path::new(&eth_identity_path),
            identity_arc.clone(),
        ) {
            Ok(s) => {
                tracing::info!(
                    asset = "Eth",
                    participant_index = s.participant_index,
                    "ETH ECDSA share loaded"
                );
                ecdsa_svc = Some(OperatorEcdsaService::new(1, s));
            }
            Err(e) => {
                tracing::warn!(error = %e, "ETH share found but failed to load");
            }
        }
    } else {
        tracing::info!(eth_share_path = %eth_share_path, "no ETH share present");
    }

    // ZEC-T (asset byte 2). Independent of ETH.
    if std::path::Path::new(&zec_share_path).exists()
        && std::path::Path::new(&zec_identity_path).exists()
    {
        match ecdsa_bootstrap::load_ecdsa_state(
            std::path::Path::new(&zec_share_path),
            std::path::Path::new(&zec_identity_path),
            identity_arc.clone(),
        ) {
            Ok(s) => {
                tracing::info!(
                    asset = "ZecT",
                    participant_index = s.participant_index,
                    "ZEC ECDSA share loaded"
                );
                match &mut ecdsa_svc {
                    Some(svc) => svc.add_state(2, s),
                    None => ecdsa_svc = Some(OperatorEcdsaService::new(2, s)),
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "ZEC share found but failed to load");
            }
        }
    } else {
        tracing::info!(zec_share_path = %zec_share_path, "no ZEC share present");
    }

    if let Some(svc) = ecdsa_svc {
        tracing::info!(
            assets = ?svc.states.keys().copied().collect::<Vec<_>>(),
            "OperatorEcdsa service registered"
        );
        server_builder_with_btc = server_builder_with_btc.add_service(svc.into_server());
    } else {
        tracing::info!("no ECDSA shares (ETH or ZEC) — running BTC-only");
    }

    // ReddsaSigning service — Sapling + Orchard FROST. Each pool is
    // optional and gated on its share file being on disk. We mount the
    // multi-pool service if EITHER share is present.
    let sapling_share_path = std::env::var("CAUSEWAY_OPERATOR_SAPLING_SHARE_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/sapling-shares/operator-{}.json", index));
    let orchard_share_path = std::env::var("CAUSEWAY_OPERATOR_ORCHARD_SHARE_PATH")
        .unwrap_or_else(|_| format!("/var/causeway/orchard-shares/operator-{}.json", index));

    let sapling_handler = if std::path::Path::new(&sapling_share_path).exists() {
        match load_sapling_share(std::path::Path::new(&sapling_share_path)) {
            Ok(handler) => {
                tracing::info!(asset = "Sapling", "Sapling FROST share loaded");
                Some(Arc::new(handler))
            }
            Err(e) => {
                tracing::warn!(error = %e, "Sapling share found but failed to load");
                None
            }
        }
    } else {
        tracing::info!(sapling_share_path = %sapling_share_path, "no Sapling share present");
        None
    };

    let orchard_handler = if std::path::Path::new(&orchard_share_path).exists() {
        match load_orchard_share(std::path::Path::new(&orchard_share_path)) {
            Ok(handler) => {
                tracing::info!(asset = "Orchard", "Orchard FROST share loaded");
                Some(Arc::new(handler))
            }
            Err(e) => {
                tracing::warn!(error = %e, "Orchard share found but failed to load");
                None
            }
        }
    } else {
        tracing::info!(orchard_share_path = %orchard_share_path, "no Orchard share present");
        None
    };

    if sapling_handler.is_some() || orchard_handler.is_some() {
        let svc = causeway_operator::sapling::grpc::ReddsaSigningService::with_pools(
            sapling_handler,
            orchard_handler,
        );
        tracing::info!("ReddsaSigning service registered (Sapling + Orchard dispatch)");
        server_builder_with_btc = server_builder_with_btc.add_service(
            causeway_reddsa::wire::reddsa_signing_server::ReddsaSigningServer::new(svc),
        );
    }

    tracing::info!(%addr, "operator gRPC server listening");
    server_builder_with_btc
        .serve(addr)
        .await
        .context("operator gRPC server")?;
    Ok(())
}

fn load_sapling_share(
    path: &std::path::Path,
) -> Result<causeway_operator::sapling::handler::SaplingHandler> {
    let raw = std::fs::read_to_string(path).context("read sapling share file")?;
    let envelope: causeway_reddsa::share::SaplingShareFile =
        serde_json::from_str(&raw).context("parse sapling share envelope")?;
    causeway_operator::sapling::handler::SaplingHandler::from_share_file(envelope)
        .map_err(|e| anyhow::anyhow!("from_share_file: {e}"))
}

fn load_orchard_share(
    path: &std::path::Path,
) -> Result<causeway_operator::orchard::handler::OrchardHandler> {
    let raw = std::fs::read_to_string(path).context("read orchard share file")?;
    let envelope: causeway_reddsa::orchard_share::OrchardShareFile =
        serde_json::from_str(&raw).context("parse orchard share envelope")?;
    causeway_operator::orchard::handler::OrchardHandler::from_share_file(envelope)
        .map_err(|e| anyhow::anyhow!("from_share_file: {e}"))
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
