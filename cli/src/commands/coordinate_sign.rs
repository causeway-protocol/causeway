//! `causeway-demo coordinate-sign` — drive a signing round through the
//! coordinator daemon and print the resulting BIP-340 Schnorr signature.
//!
//! For the local demo we pass a synthetic 32-byte sighash and a path
//! string; the coordinator dispatches to operators 0..=4 (the first
//! five participants) and aggregates the round-2 shares.

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};

pub mod proto {
    tonic::include_proto!("causeway.coordinator.v1");
}

use proto::coordinator_control_client::CoordinatorControlClient;
use proto::RunSigningRoundRequest;

pub async fn run(
    coordinator_url: &str,
    path: &str,
    sighash_hex: Option<&str>,
    bitmask_byte: u8,
) -> Result<()> {
    let url = if coordinator_url.starts_with("http") {
        coordinator_url.to_string()
    } else {
        format!("http://{coordinator_url}")
    };
    let mut client = CoordinatorControlClient::connect(url.clone())
        .await
        .with_context(|| format!("connect coordinator at {url}"))?;

    let sighash = if let Some(h) = sighash_hex {
        let bytes = hex::decode(h.trim_start_matches("0x")).context("decode sighash hex")?;
        if bytes.len() != 32 {
            return Err(anyhow!("sighash must be 32 bytes (got {})", bytes.len()));
        }
        bytes
    } else {
        // Synthetic sighash: SHA-256("causeway-demo-sighash:" || path).
        let mut hasher = Sha256::new();
        hasher.update(b"causeway-demo-sighash:");
        hasher.update(path.as_bytes());
        hasher.finalize().to_vec()
    };

    let mut path_canonical = vec![0x01u8, path.len() as u8];
    path_canonical.extend_from_slice(path.as_bytes());
    let mut path_hasher = Sha256::new();
    path_hasher.update(&path_canonical);
    let path_hash = path_hasher.finalize().to_vec();

    let mut pda_hasher = Sha256::new();
    pda_hasher.update(b"causeway-demo-pda:");
    pda_hasher.update(path.as_bytes());
    let pda = pda_hasher.finalize().to_vec();

    let req = RunSigningRoundRequest {
        signing_request_pda: pda,
        sighash_to_sign: sighash,
        derivation_path_canonical: path_canonical,
        derivation_path_hash: path_hash,
        attempt_index: 0,
        participating_bitmask: bitmask_byte as u32,
        asset: "Btc".into(),
        sighash_kind: 0,
    };

    let resp = client
        .run_signing_round(req)
        .await
        .context("RunSigningRound RPC")?
        .into_inner();
    if !resp.success {
        return Err(anyhow!("coordinator reported failure: {}", resp.error_message));
    }
    println!("signing round succeeded:");
    println!("  round_id: {}", hex::encode(&resp.round_id));
    println!(
        "  final signature (64 bytes BIP-340): {}",
        hex::encode(&resp.final_signature)
    );
    println!("  attestations collected: {}", resp.attestations.len());
    Ok(())
}
