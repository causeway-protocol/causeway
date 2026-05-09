//! `causeway-demo initiate-sapling-send-onchain` — three-phase
//! Sapling spend with full Solana audit trail.
//!
//! 1. Call coordinator's `PrepareSaplingSpend` RPC. Coordinator picks
//!    a note, builds the PCZT, runs Groth16, computes ZIP-244 sighash.
//!    Returns `(sighash, session_id)`.
//! 2. Submit Solana `tenant_demo::initiate_sapling_send(sighash, ...)`
//!    as the user. Tenant program enforces user-vault binding,
//!    opens the `SigningRequest` PDA.
//! 3. Persist `{ pda, session_id, sighash, derivation_path_hash, ... }`
//!    to `bootstrap/sapling-pending/<request_id>.json` so the
//!    `complete-sapling-send-onchain` follow-up can pick it up.

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use rand::RngCore;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signer::Signer;

use crate::solana_tx::{
    build_initiate_sapling_send_ix, causeway_program_id, derivation_path_hash, find_signing_request,
    find_tenant_authority, find_vault, load_keypair_from_file, submit_tx, tenant_demo_program_id,
    InitiateSaplingSendArgs,
};

pub mod proto {
    tonic::include_proto!("causeway.coordinator.v1");
}

use proto::coordinator_control_client::CoordinatorControlClient;
use proto::PrepareSaplingSpendRequest;

/// Persisted to `bootstrap/sapling-pending/<request_id>.json` between
/// the initiate and complete phases.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct SaplingPendingRequest {
    pub request_id_hex: String,
    pub user_pubkey: String,
    pub vault_address_hex: String,
    pub recipient_zaddr: String,
    pub amount_zat: u64,
    pub fee_zat: u64,
    pub sighash_hex: String,
    pub session_id_hex: String,
    pub derivation_path_hash_hex: String,
    pub signing_request_pda: String,
    pub anchor_height: u32,
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    bootstrap_dir: &Path,
    coordinator_url: &str,
    rpc_url: &str,
    user_keypair: &Path,
    fee_payer: &Path,
    to: &str,
    amount_zat: u64,
    fee_zat: u64,
    deadline_slots: u64,
) -> Result<()> {
    use crate::ui;
    ui::banner("Initiate Sapling Send (on-chain)");

    let user = load_keypair_from_file(user_keypair)?;
    let payer = load_keypair_from_file(fee_payer)?;
    let user_pubkey_bs58 = user.pubkey().to_string();
    ui::step("user:", &ui::cyan(&user_pubkey_bs58));
    ui::step("recipient:", to);
    ui::step("amount:", &format!("{amount_zat} zat"));
    ui::step("fee:", &format!("{fee_zat} zat"));

    // Phase 1: PrepareSaplingSpend → (sighash, session_id) ----------
    let url = if coordinator_url.starts_with("http") {
        coordinator_url.to_string()
    } else {
        format!("http://{coordinator_url}")
    };
    let mut coord = CoordinatorControlClient::connect(url.clone())
        .await
        .with_context(|| format!("connect coordinator at {url}"))?;

    // derivation_path = [user.pubkey] — tenant_demo binds spends to
    // the user's Solana pubkey.
    let user_bytes = user.pubkey().to_bytes();
    let path_hash = derivation_path_hash(&[&user_bytes]);
    let derivation_path = vec![user_bytes.to_vec()];

    // Decode the bech32 recipient z-address into the 43-byte raw
    // payload the coordinator expects.
    let (hrp, raw43) = bech32::decode(to).context("decode recipient z-address bech32")?;
    if hrp.as_str() != "zregtestsapling"
        && hrp.as_str() != "ztestsapling"
        && hrp.as_str() != "zs"
    {
        return Err(anyhow!(
            "unexpected sapling hrp '{}' (want zregtestsapling/ztestsapling/zs)",
            hrp.as_str()
        ));
    }
    if raw43.len() != 43 {
        return Err(anyhow!("z-address payload {} bytes, want 43", raw43.len()));
    }

    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let vault_pda = find_vault(&causeway_id, /* AssetId::Sapling */ 3, 1).0;
    ui::step("vault:", &ui::dim(&vault_pda.to_string()));

    println!("  {} calling PrepareSaplingSpend on coordinator…", ui::dim("→"));
    let prep_resp = coord
        .prepare_sapling_spend(PrepareSaplingSpendRequest {
            vault: vault_pda.to_bytes().to_vec(),
            recipient_payment_address_raw: raw43.clone(),
            amount_zat,
            fee_zat,
            derivation_path_hash: path_hash.to_vec(),
        })
        .await
        .context("PrepareSaplingSpend RPC")?
        .into_inner();
    if !prep_resp.success {
        return Err(anyhow!(
            "coordinator PrepareSaplingSpend failed: {}",
            prep_resp.error_message
        ));
    }
    if prep_resp.sighash_to_sign.len() != 32 {
        return Err(anyhow!(
            "sighash length {} != 32",
            prep_resp.sighash_to_sign.len()
        ));
    }
    if prep_resp.session_id.len() != 16 {
        return Err(anyhow!(
            "session_id length {} != 16",
            prep_resp.session_id.len()
        ));
    }
    let mut sighash = [0u8; 32];
    sighash.copy_from_slice(&prep_resp.sighash_to_sign);
    let mut session_id = [0u8; 16];
    session_id.copy_from_slice(&prep_resp.session_id);
    ui::ok(&format!(
        "PrepareSaplingSpend → sighash {}, session_id {}",
        ui::dim(&hex::encode(sighash)),
        ui::dim(&hex::encode(session_id))
    ));
    ui::step(
        "anchor_height:",
        &format!("{}", prep_resp.anchor_height),
    );

    // Phase 2: on-chain initiate_sapling_send ---------------------------
    let mut request_id = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut request_id);
    let request_id_hex = hex::encode(request_id);
    ui::step("request_id:", &ui::dim(&request_id_hex));

    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    let current_slot = blocking_rpc.get_slot().context("get_slot")?;
    let deadline_slot = current_slot + deadline_slots;
    let initiate_args = InitiateSaplingSendArgs {
        request_id,
        derivation_path_hash: path_hash,
        derivation_path: derivation_path.clone(),
        sighash_to_sign: sighash,
        deadline_slot,
    };
    let initiate_ix = build_initiate_sapling_send_ix(
        &causeway_id,
        &tenant_id,
        &user.pubkey(),
        &vault_pda,
        &initiate_args,
    );

    println!("  {} submitting initiate_sapling_send on Solana…", ui::dim("→"));
    let sig = submit_tx(&blocking_rpc, &payer, &[initiate_ix], &[&user])
        .context("submit initiate_sapling_send tx")?;
    ui::ok(&format!(
        "{} {}",
        ui::bold("on-chain SigningRequest opened"),
        ui::dim(&sig.to_string())
    ));

    let (tenant_authority, _) = find_tenant_authority(&tenant_id, 3, &path_hash);
    let (signing_request_pda, _) = find_signing_request(
        &causeway_id,
        &vault_pda,
        &tenant_authority,
        &path_hash,
        &request_id,
    );
    ui::step("signing_request:", &ui::dim(&signing_request_pda.to_string()));

    // Phase 3: persist pending state -----------------------------------
    let pending = SaplingPendingRequest {
        request_id_hex: request_id_hex.clone(),
        user_pubkey: user_pubkey_bs58,
        vault_address_hex: hex::encode(vault_pda.to_bytes()),
        recipient_zaddr: to.to_string(),
        amount_zat,
        fee_zat,
        sighash_hex: hex::encode(sighash),
        session_id_hex: hex::encode(session_id),
        derivation_path_hash_hex: hex::encode(path_hash),
        signing_request_pda: signing_request_pda.to_string(),
        anchor_height: prep_resp.anchor_height,
    };
    let pending_dir = bootstrap_dir.join("sapling-pending");
    std::fs::create_dir_all(&pending_dir)
        .with_context(|| format!("mkdir {}", pending_dir.display()))?;
    let pending_path = pending_dir.join(format!("{}.json", request_id_hex));
    std::fs::write(
        &pending_path,
        serde_json::to_string_pretty(&pending).context("serialize pending")?,
    )
    .with_context(|| format!("write {}", pending_path.display()))?;
    ui::step("pending tx saved:", &ui::dim(&pending_path.display().to_string()));
    println!();
    ui::ok(&format!(
        "next: causeway-demo complete-sapling-send-onchain --request-id {}",
        request_id_hex
    ));
    println!();
    let _ = (Pubkey::default(),); // satisfy unused-import quiet check if any
    Ok(())
}
