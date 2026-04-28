//! `causeway-demo complete-zec` — drive 5-of-7 cait-sith threshold
//! ECDSA via the coordinator and submit the on-chain audit-trail
//! transaction for a ZEC-T vault.
//!
//! Pipeline:
//!
//!   1. Read `bootstrap/zec-pending/<request_id>.json` for the
//!      vault t-address + ZIP-244 sighash from `initiate-zec-send`
//!   2. Resolve the on-chain SigningRequest PDA (asset=ZecT, epoch=1,
//!      tenant=tenant-demo, path=[user.pubkey], request_id)
//!   3. Call coordinator's `RunEcdsaSigningRound` with `asset = 2` —
//!      runs presign + sign across 5 of 7 operators, returns (r, s) +
//!      per-operator I4 attestations bound to the operators' 20-byte
//!      identity addresses
//!   4. Normalize (r, s) to low-S (cait-sith threshold output is NOT
//!      auto-normalized; raw output may be high-S which Zcash
//!      consensus rejects per BIP-146)
//!   5. DER-encode the normalized (r, s); store as the aggregate
//!      `signature_blob` (70-72 bytes; on-chain validation length
//!      check accepts both)
//!   6. Build a Solana tx with 5 secp256k1_program verify ixs +
//!      `complete_signing` (signature_format = EcdsaDer) and submit
//!   7. Per-operator attestations use the SAME secp256k1 precompile
//!      sysvar walk as ETH — operators sign keccak(payload_hash) with
//!      their identity keys; the on-chain handler validates against
//!      `vault.eth_operator_address(idx)` (the accessor name is
//!      legacy ETH but the slot layout is per-asset).

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use k256::ecdsa::Signature as K256Signature;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;

use crate::commands::zec_tx::PendingZecRequest;
use crate::solana_tx::{
    build_complete_signing_ix, build_secp256k1_verify_ix, causeway_program_id,
    compute_payload_hash, compute_round_id, find_signing_request, find_tenant_authority,
    find_vault, load_keypair_from_file, submit_tx, tenant_demo_program_id,
    CompleteSigningArgs, SignatureFormatBorsh,
};
use crate::ui;

pub mod proto {
    tonic::include_proto!("causeway.coordinator.v1");
}

use proto::coordinator_control_client::CoordinatorControlClient;
use proto::RunEcdsaSigningRoundRequest;

#[allow(clippy::too_many_arguments)]
pub async fn run(
    bootstrap_dir: &Path,
    coordinator_url: &str,
    rpc_url: &str,
    payer_path: &Path,
    request_id_hex: &str,
    bitmask: u8,
    user_pubkey_bs58: &str,
) -> Result<()> {
    let pending_path = bootstrap_dir
        .join("zec-pending")
        .join(format!("{}.json", request_id_hex));
    let raw = std::fs::read_to_string(&pending_path)
        .with_context(|| format!("read {}", pending_path.display()))?;
    let pending: PendingZecRequest =
        serde_json::from_str(&raw).context("parse pending zec JSON")?;

    ui::banner("Complete ZEC (Solana audit trail)");
    ui::step("user:", &ui::cyan(&pending.user_pubkey));
    ui::step("vault t-address:", &ui::bold(&pending.vault_t_address));
    ui::step("destination:", &pending.destination_t_address);
    ui::step("amount (zat):", &pending.amount_zat.to_string());
    ui::step("request_id:", &ui::dim(request_id_hex));

    if pending.user_pubkey != user_pubkey_bs58 {
        return Err(anyhow!(
            "pending request is for {}, not {}",
            pending.user_pubkey,
            user_pubkey_bs58
        ));
    }

    let sighash_bytes = hex::decode(&pending.sighash_hex).context("decode sighash")?;
    if sighash_bytes.len() != 32 {
        return Err(anyhow!("bad sighash length"));
    }
    let mut sighash = [0u8; 32];
    sighash.copy_from_slice(&sighash_bytes);

    // PDA derivations. Asset byte = 2 (ZecT) flows through both the
    // vault PDA seed and the tenant_authority PDA seed.
    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let user_pk: Pubkey = user_pubkey_bs58.parse().context("parse user_pubkey")?;
    let user_bytes: [u8; 32] = user_pk.to_bytes();
    let mut path_canonical = Vec::with_capacity(2 + 32);
    path_canonical.push(0x01u8);
    path_canonical.push(32u8);
    path_canonical.extend_from_slice(&user_bytes);
    let path_hash = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(&path_canonical);
        let bytes = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    };
    let request_id_bytes = hex::decode(request_id_hex).context("decode request_id hex")?;
    if request_id_bytes.len() != 32 {
        return Err(anyhow!("request_id must be 32 bytes"));
    }
    let mut request_id = [0u8; 32];
    request_id.copy_from_slice(&request_id_bytes);
    let (vault_pda, _) = find_vault(&causeway_id, /* AssetId::ZecT */ 2, /* epoch */ 1);
    let (tenant_authority, _) =
        find_tenant_authority(&tenant_id, /* AssetId::ZecT */ 2, &path_hash);
    let (signing_request_pda, _) = find_signing_request(
        &causeway_id,
        &vault_pda,
        &tenant_authority,
        &path_hash,
        &request_id,
    );

    // Drive the threshold ECDSA round through the coordinator.
    let url = if coordinator_url.starts_with("http") {
        coordinator_url.to_string()
    } else {
        format!("http://{coordinator_url}")
    };
    let mut client = CoordinatorControlClient::connect(url.clone())
        .await
        .with_context(|| format!("connect coordinator at {url}"))?;
    let req = RunEcdsaSigningRoundRequest {
        signing_request_pda: signing_request_pda.to_bytes().to_vec(),
        msg_hash: sighash.to_vec(),
        derivation_path_canonical: path_canonical.clone(),
        derivation_path_hash: path_hash.to_vec(),
        attempt_index: 0,
        participating_bitmask: bitmask as u32,
        vault: vault_pda.to_bytes().to_vec(),
        tenant_program_id: tenant_id.to_bytes().to_vec(),
        epoch: 1,
        sighash_kind: 4, // ZecTransparentZip244
        tenant_authority_pda: tenant_authority.to_bytes().to_vec(),
        asset: 2, // AssetId::ZecT
    };
    println!();
    println!(
        "  {} driving 5-of-7 threshold ECDSA round via {}",
        ui::dim("→"),
        url
    );
    let resp = client
        .run_ecdsa_signing_round(req)
        .await
        .context("RunEcdsaSigningRound RPC")?
        .into_inner();
    if !resp.success {
        return Err(anyhow!("coordinator failure: {}", resp.error_message));
    }
    if resp.signature_r.len() != 32 || resp.signature_s.len() != 32 {
        return Err(anyhow!("bad signature components"));
    }
    let mut sig_r = [0u8; 32];
    let mut sig_s = [0u8; 32];
    sig_r.copy_from_slice(&resp.signature_r);
    sig_s.copy_from_slice(&resp.signature_s);

    // Low-S normalization. cait-sith's threshold sign does NOT enforce
    // low-S — it returns whichever (r, s) the protocol produced.
    // Zcash consensus (BIP-146) rejects high-S signatures, so we must
    // normalize before DER-encoding.
    use k256::elliptic_curve::scalar::FromUintUnchecked;
    use k256::{Scalar, U256};
    let r_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(&sig_r));
    let s_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(&sig_s));
    let raw = K256Signature::from_scalars(r_scalar, s_scalar)
        .map_err(|e| anyhow!("invalid (r, s): {e}"))?;
    let normalized = raw.normalize_s().unwrap_or(raw);
    let der = normalized.to_der();
    let der_bytes: &[u8] = der.as_bytes();
    if !(70..=72).contains(&der_bytes.len()) {
        return Err(anyhow!(
            "DER signature length {} out of range [70, 72]",
            der_bytes.len()
        ));
    }
    ui::ok(&format!(
        "{} {}",
        ui::bold("threshold ECDSA produced canonical DER signature"),
        ui::dim(&format!(
            "(across {} operators, {} bytes)",
            resp.attestations.len(),
            der_bytes.len()
        ))
    ));
    ui::step("r:", &ui::dim(&hex::encode(sig_r)));
    ui::step("s (low-s):", &ui::dim(&hex::encode(normalized.to_bytes()[32..].to_vec())));
    ui::step("DER:", &ui::dim(&hex::encode(der_bytes)));

    // Submit the on-chain complete_signing tx.
    println!();
    println!(
        "  {} submitting complete_signing on Solana...",
        ui::dim("→")
    );

    let participating = bitmask_to_bools(bitmask);
    // signature_blob carries the DER bytes left-aligned; trailing
    // bytes up to the 80-byte capacity are zero. signature_len tells
    // the on-chain handler the active range.
    let mut signature_blob = [0u8; 80];
    signature_blob[..der_bytes.len()].copy_from_slice(der_bytes);
    let signature_len = der_bytes.len() as u8;

    // Reproduce the I4 payload_hash. Operators signed
    // `keccak256(payload_hash)`; on-chain side recomputes the same.
    // Crucial: the sighash_kind + signature_format bytes that flow
    // into the hash MUST match the on-chain enum discriminants.
    let mut tenant_bytes = [0u8; 32];
    tenant_bytes.copy_from_slice(&tenant_id.to_bytes());
    let request_pda_arr: [u8; 32] = signing_request_pda.to_bytes();
    let round_id_arr = compute_round_id(
        &request_pda_arr,
        0,
        &participating,
        &sighash,
        &path_hash,
    );
    let payload_hash = compute_payload_hash(
        &request_pda_arr,
        &vault_pda.to_bytes(),
        &tenant_bytes,
        &path_hash,
        4, // sighash_kind = ZecTransparentZip244
        &sighash,
        1, // signature_format = EcdsaDer
        0, // attempt_index
        &participating,
        &round_id_arr,
        false,
        &[0u8; 32],
        &signature_blob[..signature_len as usize],
    );
    ui::step("I4 payload_hash:", &ui::dim(&hex::encode(payload_hash)));

    // Sort attestations ascending by participant_index so the
    // operator-side identity addresses match
    // `vault.operator_set[selected]` in the same order the on-chain
    // sysvar walk reads.
    let mut sorted = resp.attestations.clone();
    sorted.sort_by_key(|a| a.participant_index);

    let mut secp_ixs = Vec::with_capacity(5);
    for (i, entry) in sorted.iter().enumerate() {
        if entry.eth_address.len() != 20 {
            return Err(anyhow!(
                "operator returned identity_address of {} bytes",
                entry.eth_address.len()
            ));
        }
        if entry.ed25519_signature.len() != 65 {
            return Err(anyhow!(
                "operator returned signature of {} bytes (need 65 = r||s||v)",
                entry.ed25519_signature.len()
            ));
        }
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&entry.eth_address);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&entry.ed25519_signature[..64]);
        let recid = entry.ed25519_signature[64];
        // tx layout will be: [secp_0, secp_1, ..., secp_{k_sig-1},
        // complete_signing]. So the tx-index of the i-th secp ix is i.
        secp_ixs.push(build_secp256k1_verify_ix(
            &addr,
            &sig,
            recid,
            &payload_hash,
            i as u8,
        ));
    }
    if secp_ixs.len() != 5 {
        return Err(anyhow!(
            "expected 5 attestations for 5-of-7, got {}",
            secp_ixs.len()
        ));
    }

    let cs_args = CompleteSigningArgs {
        participating_operators: participating,
        attempt_index: 0,
        round_id: round_id_arr,
        signature_format: SignatureFormatBorsh::EcdsaDer,
        signature_blob,
        signature_len,
    };
    let cs_ix = build_complete_signing_ix(
        &causeway_id,
        &Pubkey::new_from_array(request_pda_arr),
        &vault_pda,
        &cs_args,
    );

    let mut all_ixs = secp_ixs;
    all_ixs.push(cs_ix);

    let payer = load_keypair_from_file(payer_path)?;
    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    let cs_sig = submit_tx(&blocking_rpc, &payer, &all_ixs, &[])?;
    let cs_sig_str = cs_sig.to_string();
    ui::ok(&format!(
        "{} {}",
        ui::bold("complete_signing accepted"),
        ui::dim("(ZEC audit trail closed)")
    ));
    ui::step("signature:", &ui::green(&cs_sig_str));
    ui::step(
        "explorer:",
        &ui::dim(&ui::solana_tx_link(&cs_sig_str, rpc_url)),
    );
    println!();
    ui::step("signing_request:", &ui::cyan(&signing_request_pda.to_string()));
    println!();
    println!(
        "  {} run: {} {}",
        ui::dim("next"),
        ui::bold("causeway-demo broadcast-zec"),
        ui::dim(&format!(
            "--request-id {} --user-pubkey {}",
            request_id_hex, user_pubkey_bs58
        )),
    );
    println!();
    Ok(())
}

fn bitmask_to_bools(byte: u8) -> [bool; 7] {
    let mut out = [false; 7];
    for i in 0..7 {
        out[i] = (byte & (1 << i)) != 0;
    }
    out
}
