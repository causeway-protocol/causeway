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

    // Load tenant program id from env (32-byte bs58 Solana pubkey).
    // Defaults to the committed tenant-demo program id so the demo
    // works without extra configuration.
    let tenant_bs58 = std::env::var("CAUSEWAY_TENANT_PROGRAM_ID_BS58")
        .unwrap_or_else(|_| "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR".into());
    let tenant_program_id = decode_bs58_32(&tenant_bs58)
        .with_context(|| format!("decode CAUSEWAY_TENANT_PROGRAM_ID_BS58={tenant_bs58}"))?;
    tracing::info!(tenant_program_id = %tenant_bs58, "loaded tenant program id");

    // Optional ETH vault pubkey (33-byte compressed secp256k1 hex).
    // Coordinator runs BTC-only when not present.
    let eth_pk_path = std::env::var("CAUSEWAY_ETH_PUBLIC_KEY_PATH")
        .unwrap_or_else(|_| "/var/causeway/eth-public-key.hex".into());
    let eth_vault_pubkey = load_optional_compressed_pubkey(&eth_pk_path, "ETH");

    // Optional ZEC-T vault pubkey. Same shape as ETH; loaded
    // independently so a coordinator can serve ETH-only, ZEC-only, or
    // both depending on which bootstraps were run.
    let zec_pk_path = std::env::var("CAUSEWAY_ZEC_PUBLIC_KEY_PATH")
        .unwrap_or_else(|_| "/var/causeway/zec-public-key.hex".into());
    let zec_vault_pubkey = load_optional_compressed_pubkey(&zec_pk_path, "ZEC");

    // Bring up the postgres pool BEFORE we accept any gRPC traffic
    // so a request that lands in the half-second between bind and
    // migration completion can't see a half-applied schema.
    // Also handed to the health poller so /health can probe pg
    // reachability without a separate connection.
    let db_pool = causeway_coordinator::db::maybe_connect()
        .await
        .context("coordinator postgres init")?;

    // Sapling runtime: vault FVK + Groth16 prover + scanner. Optional
    // — boots BTC/ETH/ZEC-T even when the sapling bootstrap files
    // aren't present.
    let sapling_runtime = match (
        std::env::var("CAUSEWAY_SAPLING_VAULT_FVK_PATH").ok(),
        std::env::var("CAUSEWAY_SAPLING_PUBLIC_KEY_PATH").ok(),
        std::env::var("CAUSEWAY_SAPLING_SPEND_PARAMS").ok(),
        std::env::var("CAUSEWAY_SAPLING_OUTPUT_PARAMS").ok(),
    ) {
        (Some(fvk), Some(pkp), Some(spend), Some(output))
            if std::path::Path::new(&fvk).exists()
                && std::fs::metadata(&fvk).map(|m| m.len() > 2).unwrap_or(false)
                && std::path::Path::new(&pkp).exists()
                && std::fs::metadata(&pkp).map(|m| m.len() > 2).unwrap_or(false)
                && std::path::Path::new(&spend).exists()
                && std::path::Path::new(&output).exists() =>
        {
            // Convert pkp.hex path into the json sibling. We mount
            // both; convention: <dir>/sapling-public-key-package.json.
            let pkp_json = std::path::Path::new(&pkp).with_extension("json");
            tracing::info!(
                fvk = %fvk,
                pkp = %pkp_json.display(),
                spend_params = %spend,
                output_params = %output,
                "loading sapling runtime"
            );
            let lwd_url = std::env::var("CAUSEWAY_LIGHTWALLETD_URL").unwrap_or_else(|_| "http://lightwalletd:9067".into());
            match causeway_coordinator::sapling::state::SaplingRuntimeState::load_from_disk(
                std::path::Path::new(&fvk),
                &pkp_json,
                std::path::Path::new(&spend),
                std::path::Path::new(&output),
                lwd_url.clone(),
            )
            .await
            {
                Ok(state) => {
                    let scanner_handle = state.scanner.clone();
                    let scanner_lwd_url = lwd_url.clone();
                    tokio::spawn(async move {
                        if let Err(e) = causeway_coordinator::sapling::note_scanner::run_scanner_loop(
                            scanner_handle,
                            scanner_lwd_url,
                        )
                        .await
                        {
                            tracing::error!(error = %e, "sapling scanner loop exited");
                        }
                    });
                    tracing::info!("sapling runtime + scanner started");
                    Some(Arc::new(state))
                }
                Err(e) => {
                    tracing::warn!(error = %e, "could not load sapling runtime; sapling RPC disabled");
                    None
                }
            }
        }
        _ => {
            tracing::info!("sapling env vars incomplete or files missing; sapling RPC disabled");
            None
        }
    };

    // Orchard runtime: vault FVK + orchard FROST PublicKeyPackage +
    // Halo 2 ProvingKey + scanner. Optional — coordinator boots fine
    // without it. Gated on the orchard-vault-fvk.json + orchard pkp
    // files being present.
    let orchard_runtime = match (
        std::env::var("CAUSEWAY_ORCHARD_VAULT_FVK_PATH").ok(),
        std::env::var("CAUSEWAY_ORCHARD_PUBLIC_KEY_PATH").ok(),
    ) {
        (Some(fvk), Some(pkp))
            if std::path::Path::new(&fvk).exists()
                && std::fs::metadata(&fvk).map(|m| m.len() > 2).unwrap_or(false)
                && std::path::Path::new(&pkp).exists()
                && std::fs::metadata(&pkp).map(|m| m.len() > 2).unwrap_or(false) =>
        {
            let pkp_json = std::path::Path::new(&pkp).with_extension("json");
            tracing::info!(
                fvk = %fvk,
                pkp = %pkp_json.display(),
                "loading orchard runtime (Halo 2 ProvingKey build ~50s)"
            );
            // Orchard scanner accepts a separate lwd URL from the
            // Sapling scanner so deployments can park Sapling on
            // mainnet (`zec.rocks:443`) while pinning Orchard at a
            // regtest / testnet lwd endpoint until the mainnet
            // backfill finishes. Falls back to the shared
            // `CAUSEWAY_LIGHTWALLETD_URL`, then to the docker default.
            let lwd_url = std::env::var("CAUSEWAY_ORCHARD_LIGHTWALLETD_URL")
                .or_else(|_| std::env::var("CAUSEWAY_LIGHTWALLETD_URL"))
                .unwrap_or_else(|_| "http://lightwalletd:9067".into());
            match causeway_coordinator::orchard::state::OrchardRuntimeState::load_from_disk(
                std::path::Path::new(&fvk),
                &pkp_json,
                lwd_url.clone(),
            )
            .await
            {
                Ok(state) => {
                    let scanner_handle = state.scanner.clone();
                    let scanner_lwd_url = lwd_url.clone();
                    tokio::spawn(async move {
                        if let Err(e) =
                            causeway_coordinator::orchard::note_scanner::run_scanner_loop(
                                scanner_handle,
                                scanner_lwd_url,
                            )
                            .await
                        {
                            tracing::error!(error = %e, "orchard scanner loop exited");
                        }
                    });
                    tracing::info!("orchard runtime + scanner started");
                    Some(Arc::new(state))
                }
                Err(e) => {
                    tracing::warn!(error = %e, "could not load orchard runtime; orchard RPC disabled");
                    None
                }
            }
        }
        _ => {
            tracing::info!("orchard env vars incomplete or files missing; orchard RPC disabled");
            None
        }
    };

    // Spin up the /health HTTP server on a separate port. EasyPanel /
    // k8s probes hit this with plain HTTP GET; serving them on the
    // gRPC port would force the probe to speak gRPC-Web, which most
    // PaaS healthcheck wiring doesn't do natively. Background poller
    // refreshes the snapshot every 10s; the route reads cached state.
    let health_bind = std::env::var("CAUSEWAY_HEALTH_BIND")
        .unwrap_or_else(|_| "0.0.0.0:50091".into());
    let health_addr: std::net::SocketAddr =
        health_bind.parse().context("parse CAUSEWAY_HEALTH_BIND")?;
    let orchard_branch_label = std::env::var("CAUSEWAY_ORCHARD_BRANCH_ID")
        .unwrap_or_else(|_| "nu6_1".into());
    let health_inputs = causeway_coordinator::health::HealthInputs {
        operator_endpoints: operator_endpoints.clone(),
        pg_pool: db_pool.clone(),
        btc_group_pubkey_loaded: true, // mandatory; coordinator panics earlier without it
        eth_vault_pubkey_loaded: eth_vault_pubkey.is_some(),
        sapling_runtime: sapling_runtime.clone(),
        orchard_runtime: orchard_runtime.clone(),
        orchard_branch_id: orchard_branch_label,
    };
    tokio::spawn(async move {
        if let Err(e) =
            causeway_coordinator::health::serve(health_addr, health_inputs).await
        {
            tracing::error!(error = %e, "health http server exited");
        }
    });

    let svc = ControlService::with_orchard(
        operator_endpoints,
        Arc::new(public_key_package),
        tenant_program_id,
        eth_vault_pubkey,
        zec_vault_pubkey,
        sapling_runtime,
        orchard_runtime,
    );
    tracing::info!(%addr, "coordinator control gRPC listening (gRPC + gRPC-Web)");
    // tonic_web::enable wraps the service so browser callers (gRPC-Web
    // over fetch) can hit the same endpoint as native tonic clients —
    // unblocks the @causeway-sh/sdk-ts coordinator client without
    // requiring a separate proxy. Native gRPC traffic is unaffected.
    Server::builder()
        .accept_http1(true)
        .add_service(tonic_web::enable(svc.into_server()))
        .serve(addr)
        .await
        .context("coordinator gRPC server")?;
    Ok(())
}

/// Read a 33-byte compressed secp256k1 public key from a hex file.
/// Returns `None` (with a tracing log) when the file is missing or
/// malformed — coordinator boots happily without per-asset bootstrap.
fn load_optional_compressed_pubkey(path: &str, label: &str) -> Option<[u8; 33]> {
    match std::fs::read_to_string(path) {
        Ok(hex_str) => match hex::decode(hex_str.trim()) {
            Ok(bytes) if bytes.len() == 33 => {
                let mut arr = [0u8; 33];
                arr.copy_from_slice(&bytes);
                tracing::info!(path = %path, asset = label, "vault pubkey loaded");
                Some(arr)
            }
            Ok(bytes) => {
                tracing::warn!(
                    path = %path,
                    asset = label,
                    len = bytes.len(),
                    "vault pubkey wrong length, ignoring"
                );
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, asset = label, "vault pubkey hex decode failed");
                None
            }
        },
        Err(_) => {
            tracing::info!(
                path = %path,
                asset = label,
                "no vault pubkey present; this asset disabled on this coordinator"
            );
            None
        }
    }
}

fn decode_bs58_32(s: &str) -> Result<[u8; 32]> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut decoded = vec![0u8; 32 + 8];
    let mut top = decoded.len();
    let bytes = s.as_bytes();
    for &c in bytes {
        let idx = ALPHABET
            .iter()
            .position(|&a| a == c)
            .ok_or_else(|| anyhow::anyhow!("bad bs58 char: {}", c as char))?;
        let mut carry = idx as u32;
        for j in (top..decoded.len()).rev() {
            carry += (decoded[j] as u32) * 58;
            decoded[j] = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            top -= 1;
            decoded[top] = (carry & 0xFF) as u8;
            carry >>= 8;
        }
    }
    let mut leading_zeros = 0;
    for &c in bytes {
        if c == b'1' {
            leading_zeros += 1;
        } else {
            break;
        }
    }
    let result_start = top.saturating_sub(leading_zeros);
    let result = &decoded[result_start..];
    if result.len() != 32 {
        anyhow::bail!("decoded length {} != 32", result.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(result);
    Ok(out)
}
