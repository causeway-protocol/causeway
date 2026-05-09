//! `causeway-demo complete-sapling-send-onchain` — close the audit
//! trail for a previously-initiated Sapling spend.
//!
//! 1. Load pending state written by `initiate-sapling-send-onchain`
//!    (`bootstrap/sapling-pending/<request_id>.json`).
//! 2. Call coordinator's `RunSaplingSigningRound`. Coordinator looks
//!    up the cached PCZT via `session_id`, drives FROST, applies
//!    signatures, freezes the v5 tx, calls SignAttestation on each
//!    participating operator, returns `(raw_tx, sig, attestations)`.
//! 3. Submit Solana `complete_signing(sig, attestations)` — same
//!    pattern as BTC: 5 Ed25519 verify instructions stitched ahead of
//!    the causeway::complete_signing ix.
//! 4. Broadcast `raw_tx` via zcashd `sendrawtransaction`.
//!
//! Mirrors `complete_and_broadcast.rs` (BTC) for the shielded path.

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use serde_json::json;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signer::Signer;

use crate::commands::initiate_sapling_send_onchain::SaplingPendingRequest;
use crate::solana_tx::{
    build_complete_signing_ix, build_ed25519_verify_ix, causeway_program_id, compute_payload_hash,
    compute_round_id, find_vault, load_keypair_from_file, submit_tx, tenant_demo_program_id,
    CompleteSigningArgs, SignatureFormatBorsh,
};

pub mod proto {
    tonic::include_proto!("causeway.coordinator.v1");
}

use proto::coordinator_control_client::CoordinatorControlClient;
use proto::RunSaplingSigningRoundRequest;

#[derive(Deserialize)]
struct ZcashdRpcResponse {
    result: Option<serde_json::Value>,
    error: Option<serde_json::Value>,
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    bootstrap_dir: &Path,
    coordinator_url: &str,
    rpc_url: &str,
    zcashd_rpc_url: &str,
    payer_path: &Path,
    request_id_hex: &str,
    bitmask: u8,
    broadcast: bool,
) -> Result<()> {
    use crate::ui;
    ui::banner("Complete Sapling Send (on-chain)");

    let pending_path = bootstrap_dir
        .join("sapling-pending")
        .join(format!("{}.json", request_id_hex));
    let raw = std::fs::read_to_string(&pending_path)
        .with_context(|| format!("read {}", pending_path.display()))?;
    let pending: SaplingPendingRequest =
        serde_json::from_str(&raw).context("parse sapling pending json")?;
    ui::step("request_id:", &ui::dim(request_id_hex));
    ui::step("user:", &ui::cyan(&pending.user_pubkey));
    ui::step("recipient:", &pending.recipient_zaddr);
    ui::step("amount:", &format!("{} zat", pending.amount_zat));
    ui::step("session_id:", &ui::dim(&pending.session_id_hex));
    ui::step("signing_request:", &ui::dim(&pending.signing_request_pda));

    let mut request_id = [0u8; 32];
    let request_id_bytes = hex::decode(request_id_hex).context("decode request_id hex")?;
    if request_id_bytes.len() != 32 {
        return Err(anyhow!("request_id must be 32 bytes"));
    }
    request_id.copy_from_slice(&request_id_bytes);

    let session_id_bytes =
        hex::decode(&pending.session_id_hex).context("decode session_id hex")?;
    if session_id_bytes.len() != 16 {
        return Err(anyhow!("session_id must be 16 bytes"));
    }
    let mut path_hash = [0u8; 32];
    let path_hash_bytes =
        hex::decode(&pending.derivation_path_hash_hex).context("decode path_hash hex")?;
    if path_hash_bytes.len() != 32 {
        return Err(anyhow!("derivation_path_hash must be 32 bytes"));
    }
    path_hash.copy_from_slice(&path_hash_bytes);

    let mut sighash = [0u8; 32];
    let sighash_bytes = hex::decode(&pending.sighash_hex).context("decode sighash hex")?;
    if sighash_bytes.len() != 32 {
        return Err(anyhow!("sighash must be 32 bytes"));
    }
    sighash.copy_from_slice(&sighash_bytes);

    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let vault_pda = find_vault(&causeway_id, /* AssetId::Sapling */ 3, 1).0;
    let signing_request_pda = pending
        .signing_request_pda
        .parse::<Pubkey>()
        .context("parse signing_request_pda")?;
    let pda_bytes = signing_request_pda.to_bytes();

    // Phase 1: coordinator RunSaplingSigningRound -----------------------
    let url = if coordinator_url.starts_with("http") {
        coordinator_url.to_string()
    } else {
        format!("http://{coordinator_url}")
    };
    let mut coord = CoordinatorControlClient::connect(url.clone())
        .await
        .with_context(|| format!("connect coordinator at {url}"))?;
    println!(
        "  {} driving FROST round + applying signatures via {}",
        ui::dim("→"),
        url
    );
    let run_resp = coord
        .run_sapling_signing_round(RunSaplingSigningRoundRequest {
            session_id: session_id_bytes.clone(),
            signing_request_pda: pda_bytes.to_vec(),
            vault: vault_pda.to_bytes().to_vec(),
            derivation_path_hash: path_hash.to_vec(),
            attempt_index: 0,
            participating_bitmask: bitmask as u32,
        })
        .await
        .context("RunSaplingSigningRound RPC")?
        .into_inner();
    if !run_resp.success {
        return Err(anyhow!(
            "coordinator RunSaplingSigningRound failed: {}",
            run_resp.error_message
        ));
    }
    if run_resp.final_signature.len() != 64 {
        return Err(anyhow!(
            "signature length {} != 64",
            run_resp.final_signature.len()
        ));
    }
    if run_resp.attestations.len() != 5 {
        return Err(anyhow!(
            "expected 5 attestations for 5-of-7, got {}",
            run_resp.attestations.len()
        ));
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&run_resp.final_signature);
    ui::ok(&format!(
        "FROST 5-of-7 produced 64-byte RedJubjub sig {}",
        ui::dim(&hex::encode(sig))
    ));

    // Phase 2: assemble Ed25519 verify ixs + complete_signing ----------
    println!();
    println!(
        "  {} submitting complete_signing on Solana...",
        ui::dim("→")
    );
    let participating = bitmask_to_bools(bitmask);
    let mut signature_blob = [0u8; 80];
    signature_blob[..64].copy_from_slice(&sig);
    let signature_len = 64u8;

    let mut tenant_bytes = [0u8; 32];
    tenant_bytes.copy_from_slice(&tenant_id.to_bytes());
    let round_id_arr = compute_round_id(
        &pda_bytes,
        0, // attempt_index
        &participating,
        &sighash,
        &path_hash,
    );
    // RedJubjub64 = 3 on-chain SignatureFormat byte.
    let signature_format_byte: u8 = 3;
    // SaplingSpendAuth = 5 on-chain SighashKind byte.
    let sighash_kind_byte: u8 = 5;
    let payload_hash = compute_payload_hash(
        &pda_bytes,
        &vault_pda.to_bytes(),
        &tenant_bytes,
        &path_hash,
        sighash_kind_byte,
        &sighash,
        signature_format_byte,
        0, // attempt_index
        &participating,
        &round_id_arr,
        false,
        &[0u8; 32],
        &signature_blob[..signature_len as usize],
    );
    ui::step("I4 payload_hash:", &ui::dim(&hex::encode(payload_hash)));

    // Sort attestations by participant_index ascending so the on-chain
    // Ed25519 walk sees them in operator_set order.
    let mut sorted = run_resp.attestations.clone();
    sorted.sort_by_key(|a| a.participant_index);
    let mut ed25519_ixs = Vec::with_capacity(5);
    for entry in &sorted {
        if entry.ed25519_signature.len() != 64 {
            return Err(anyhow!("attestation length != 64"));
        }
        if entry.identity_pubkey.len() != 32 {
            return Err(anyhow!("identity_pubkey length != 32"));
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&entry.ed25519_signature);
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&entry.identity_pubkey);
        ed25519_ixs.push(build_ed25519_verify_ix(&pk_arr, &sig_arr, &payload_hash));
    }

    let cs_args = CompleteSigningArgs {
        participating_operators: participating,
        attempt_index: 0,
        round_id: round_id_arr,
        signature_format: SignatureFormatBorsh::RedJubjub64,
        signature_blob,
        signature_len,
    };
    let cs_ix = build_complete_signing_ix(&causeway_id, &signing_request_pda, &vault_pda, &cs_args);
    let mut all_ixs = ed25519_ixs;
    all_ixs.push(cs_ix);

    let payer = load_keypair_from_file(payer_path)?;
    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    let cs_sig = submit_tx(&blocking_rpc, &payer, &all_ixs, &[]).context("submit complete_signing")?;
    ui::ok(&format!(
        "{} {}",
        ui::bold("complete_signing accepted"),
        ui::dim("(Solana audit trail closed)")
    ));
    ui::step("solana sig:", &ui::green(&cs_sig.to_string()));

    // Phase 3: broadcast raw_tx. ------------------------------------
    // Two backends:
    //   * zcashd JSON-RPC `sendrawtransaction` — for regtest where we
    //     have a local zcashd in compose.
    //   * lightwalletd `SendTransaction` gRPC — for mainnet/testnet
    //     where there's no public zcashd RPC but plenty of public
    //     lightwalletd endpoints. Pick by setting
    //     CAUSEWAY_LIGHTWALLETD_URL (overrides --zcashd-rpc-url).
    if !broadcast {
        println!();
        ui::ok("done — broadcast skipped (--no-broadcast)");
        return Ok(());
    }
    if let Ok(lwd_url) = std::env::var("CAUSEWAY_LIGHTWALLETD_URL") {
        println!();
        println!(
            "  {} broadcasting via lightwalletd {} (SendTransaction gRPC)…",
            ui::dim("→"),
            lwd_url
        );
        let mut lwd = crate::zec_rpc::LightwalletdClient::connect(&lwd_url)
            .await
            .with_context(|| format!("connect lightwalletd at {lwd_url}"))?;
        lwd.send_transaction(&run_resp.raw_tx)
            .await
            .context("lightwalletd SendTransaction")?;
        // lwd's SendTransaction surfaces an error code but no txid in
        // the response shape we wrap; compute the txid client-side
        // from the raw bytes for the log line.
        let parsed = zcash_primitives::transaction::Transaction::read(
            &run_resp.raw_tx[..],
            zcash_protocol::consensus::BranchId::Nu6,
        )
        .map_err(|e| anyhow!("re-parse signed tx for txid: {e}"))?;
        let broadcast_txid = hex::encode(parsed.txid().as_ref());
        ui::ok(&format!(
            "broadcast txid {} (via lightwalletd)",
            ui::green(&broadcast_txid)
        ));
        return Ok(());
    }
    let raw_hex = hex::encode(&run_resp.raw_tx);
    println!();
    println!(
        "  {} broadcasting via {} sendrawtransaction…",
        ui::dim("→"),
        zcashd_rpc_url
    );
    let http = reqwest::Client::new();
    let resp_json: ZcashdRpcResponse = http
        .post(zcashd_rpc_url)
        .json(&json!({
            "jsonrpc": "1.0",
            "id": "causeway-complete-sapling",
            "method": "sendrawtransaction",
            "params": [raw_hex],
        }))
        .send()
        .await
        .context("zcashd sendrawtransaction request")?
        .json()
        .await
        .context("parse zcashd sendrawtransaction response")?;
    if let Some(err) = resp_json.error {
        return Err(anyhow!("zcashd rejected sendrawtransaction: {err}"));
    }
    let broadcast_txid = resp_json
        .result
        .as_ref()
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("zcashd returned no txid"))?
        .to_string();
    ui::ok(&format!("broadcast txid {}", ui::green(&broadcast_txid)));
    Ok(())
}

fn bitmask_to_bools(byte: u8) -> [bool; 7] {
    let mut out = [false; 7];
    for i in 0..7 {
        out[i] = (byte & (1 << i)) != 0;
    }
    out
}
