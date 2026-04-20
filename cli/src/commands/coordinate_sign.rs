//! `causeway-demo coordinate-sign` — drive a signing round through the
//! coordinator daemon and print the resulting BIP-340 Schnorr signature.
//!
//! For the local demo we pass a synthetic 32-byte sighash and a path
//! string; the coordinator dispatches to operators 0..=4 (the first
//! five participants) and aggregates the round-2 shares.

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use causeway_frost_btc::frost;
use causeway_frost_btc::frost::keys::Tweak;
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
    bootstrap_dir: Option<&Path>,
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
        // The standalone `coordinate-sign` test path doesn't run the
        // on-chain `complete_signing` — its attestations bind to a
        // synthetic vault. Zero-fill so the proto field is present.
        vault: vec![0u8; 32],
        is_rotation_drain: false,
        destination_address_hash: vec![0u8; 32],
        signature_format: 0,
    };

    let sighash_for_verify = req.sighash_to_sign.clone();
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

    if let Some(dir) = bootstrap_dir {
        match verify_against_tweaked_vault(dir, &resp.final_signature, &sighash_for_verify) {
            Ok(()) => println!(
                "  ✓ signature verifies under the BIP-341 tweaked vault output key"
            ),
            Err(e) => println!("  ✗ verification failed: {e:#}"),
        }
    }
    Ok(())
}

fn verify_against_tweaked_vault(
    bootstrap_dir: &Path,
    sig_bytes: &[u8],
    msg: &[u8],
) -> Result<()> {
    let pkp_hex = std::fs::read_to_string(bootstrap_dir.join("public-key-package.hex"))
        .context("read public-key-package.hex")?;
    let pkp_bytes = hex::decode(pkp_hex.trim()).context("decode public-key-package hex")?;
    let pkp = frost::keys::PublicKeyPackage::deserialize(&pkp_bytes)?;
    let tweaked = pkp.clone().tweak::<&[u8]>(None);
    if sig_bytes.len() != 64 {
        return Err(anyhow!("signature length {} != 64", sig_bytes.len()));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(sig_bytes);
    let signature = frost::Signature::deserialize(&sig_arr)
        .map_err(|e| anyhow!("deserialize signature: {e:?}"))?;
    tweaked
        .verifying_key()
        .verify(msg, &signature)
        .map_err(|e| anyhow!("frost verify: {e:?}"))?;
    Ok(())
}
