//! `causeway-demo initiate-zec-send` — submit
//! `tenant_demo::initiate_zec_send` Solana tx as the user.
//!
//! Pipeline:
//!
//!   1. derive Alice's vault t-address from her pubkey + the
//!      Causeway tweak (asset = ZecT)
//!   2. fetch chain state from lightwalletd: tip height +
//!      consensus_branch_id
//!   3. find a fundable UTXO at the vault address via
//!      `GetAddressUtxos`
//!   4. construct unsigned v5 transparent tx + compute ZIP-244 sighash
//!   5. persist `bootstrap/zec-pending/<request_id>.json` so
//!      `complete-zec` + `broadcast-zec` can reassemble at broadcast
//!      time
//!   6. submit `initiate_zec_send` to tenant-demo program — Solana
//!      enforces `derivation_path == [user.pubkey]` (per-user binding;
//!      the same `--spoof-path-pubkey` escape hatch ETH uses is
//!      reused for negative tests)

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signer::Signer;

use crate::commands::zec_address::derive_user_zec_address;
use crate::commands::zec_tx::{
    build_unsigned_v5_bytes, compute_zip244_sighash, p2pkh_script_pubkey, parse_t_address,
    PendingZecRequest, ZecSendPlan, ZIP_317_DEMO_FEE_ZAT,
};
use crate::solana_tx::{
    build_initiate_zec_send_ix, causeway_program_id, derivation_path_hash, find_vault,
    load_keypair_from_file, submit_tx, tenant_demo_program_id, InitiateZecSendArgs,
};
use crate::ui;
use crate::zec_rpc::LightwalletdClient;

/// `expiry_height` cushion above current tip — ~1 hour at 75s blocks.
/// Long enough that the threshold round + on-chain `complete_signing`
/// + broadcast round-trip never lands past expiry, but short enough
/// that the tx doesn't sit in the mempool indefinitely if something
/// stalls.
const EXPIRY_HEIGHT_CUSHION: u32 = 40;

#[allow(clippy::too_many_arguments)]
pub async fn run(
    bootstrap_dir: &Path,
    lightwalletd_url: &str,
    network: &str,
    rpc_url: &str,
    user_keypair_path: &Path,
    fee_payer_keypair_path: &Path,
    destination: &str,
    amount_zat: u64,
    deadline_slots: u64,
    target_user_pubkey: Option<Pubkey>,
) -> Result<()> {
    let user = load_keypair_from_file(user_keypair_path)?;
    let fee_payer = load_keypair_from_file(fee_payer_keypair_path)?;

    let path_pubkey = target_user_pubkey.unwrap_or_else(|| user.pubkey());

    let (vault_pkh, vault_t_address, tweaked_compressed) =
        derive_user_zec_address(bootstrap_dir, &path_pubkey, network)?;
    let (_dest_prefix, dest_pkh) =
        parse_t_address(destination).context("parse --to address")?;

    ui::banner("Initiate ZEC Send");
    if path_pubkey != user.pubkey() {
        ui::warn(&format!(
            "{} signing for {}'s vault — Solana program WILL reject (negative-test)",
            ui::yellow(&user.pubkey().to_string()),
            ui::yellow(&path_pubkey.to_string()),
        ));
        println!();
    }
    ui::step("signer pubkey:", &ui::cyan(&user.pubkey().to_string()));
    ui::step("vault path pubkey:", &ui::cyan(&path_pubkey.to_string()));
    ui::step("vault t-address:", &ui::bold(&vault_t_address));
    ui::step(
        "vault explorer:",
        &ui::dim(&ui::zec_address_link(&vault_t_address, network)),
    );
    ui::step("destination:", destination);
    ui::step("amount (zat):", &amount_zat.to_string());
    ui::step(
        "fee (zat):",
        &format!("{} (ZIP-317 conventional for 1-in/1-out)", ZIP_317_DEMO_FEE_ZAT),
    );

    // Connect to lightwalletd. Pulls chain tip + consensus_branch_id +
    // UTXO list at the vault address.
    println!();
    println!(
        "  {} querying lightwalletd at {}…",
        ui::dim("→"),
        ui::cyan(lightwalletd_url),
    );
    let mut lwd = LightwalletdClient::connect(lightwalletd_url).await?;
    let info = lwd.lightd_info().await?;
    let branch_id = LightwalletdClient::parse_branch_id(&info)?;
    let tip_height = info.block_height;
    ui::step("chain:", &info.chain_name);
    ui::step("tip height:", &tip_height.to_string());
    ui::step(
        "consensus_branch_id:",
        &format!("0x{:08x}", branch_id),
    );

    let utxos = lwd
        .get_address_utxos(&[vault_t_address.clone()], 0, 10)
        .await?;
    if utxos.is_empty() {
        return Err(anyhow!(
            "no UTXOs at vault address {} on lightwalletd — fund it via the testnet faucet first",
            vault_t_address
        ));
    }
    let needed = amount_zat
        .checked_add(ZIP_317_DEMO_FEE_ZAT)
        .ok_or_else(|| anyhow!("amount + fee overflow"))?;
    let utxo = utxos
        .iter()
        .find(|u| u.value_zat >= needed)
        .ok_or_else(|| {
            anyhow!(
                "no single UTXO at {} has ≥{} zat (largest: {} zat); multi-UTXO selection is M1.2 stretch scope",
                vault_t_address,
                needed,
                utxos.iter().map(|u| u.value_zat).max().unwrap_or(0)
            )
        })?
        .clone();
    ui::step(
        "selected UTXO:",
        &format!(
            "0x{}:{} ({} zat at height {})",
            hex::encode(utxo.txid),
            utxo.vout_index,
            utxo.value_zat,
            utxo.height
        ),
    );

    // Build the unsigned v5 tx, compute ZIP-244 sighash.
    //
    // Add a change output back to the vault address whenever the
    // selected UTXO is bigger than `amount + fee`. Without this, the
    // entire surplus is paid to miners as fee — zcashd's default
    // mempool rejects "absurdly-high-fee" transactions
    // (`-maxtxfee=0.1 ZEC` floor on regtest), so a 100M-zat UTXO + a
    // 50M-zat send would bounce. With change, the surplus accumulates
    // back to the same vault for the next send.
    let change_value = utxo
        .value_zat
        .checked_sub(amount_zat)
        .and_then(|v| v.checked_sub(ZIP_317_DEMO_FEE_ZAT))
        .ok_or_else(|| anyhow!("input < amount + fee — UTXO insufficient"))?;
    let change_output = if change_value > 0 {
        Some((p2pkh_script_pubkey(&vault_pkh), change_value))
    } else {
        None
    };
    let plan = ZecSendPlan {
        prev_outpoint_txid: utxo.txid,
        prev_outpoint_index: utxo.vout_index,
        input_script_pubkey: utxo.script_pubkey.clone(),
        input_value_zat: utxo.value_zat,
        output_script_pubkey: p2pkh_script_pubkey(&dest_pkh),
        output_value_zat: amount_zat,
        change_output,
        lock_time: 0,
        expiry_height: (tip_height as u32) + EXPIRY_HEIGHT_CUSHION,
        consensus_branch_id: branch_id,
    };
    let unsigned_bytes = build_unsigned_v5_bytes(&plan)?;
    let sighash = compute_zip244_sighash(&plan)?;

    println!();
    ui::step("expiry height:", &plan.expiry_height.to_string());
    ui::step("zip-244 sighash:", &hex::encode(sighash));
    ui::step(
        "unsigned tx size:",
        &format!("{} bytes", unsigned_bytes.len()),
    );

    // Persist pending state. Mix nanos-since-epoch into request_id so
    // retries for the same (user, sighash) don't collide on the
    // on-chain SigningRequest PDA.
    use sha2::{Digest, Sha256};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut request_id = [0u8; 32];
    let mut h = Sha256::new();
    h.update(b"causeway-zec-request-id:");
    h.update(user.pubkey().as_ref());
    h.update(sighash);
    h.update(amount_zat.to_be_bytes());
    h.update(nanos.to_le_bytes());
    request_id.copy_from_slice(&h.finalize());

    let pending_dir = bootstrap_dir.join("zec-pending");
    std::fs::create_dir_all(&pending_dir)?;
    let pending_path = pending_dir.join(format!("{}.json", hex::encode(request_id)));
    let pending = PendingZecRequest {
        request_id_hex: hex::encode(request_id),
        user_pubkey: user.pubkey().to_string(),
        vault_t_address: vault_t_address.clone(),
        destination_t_address: destination.to_string(),
        amount_zat,
        fee_zat: ZIP_317_DEMO_FEE_ZAT,
        network: network.to_string(),
        consensus_branch_id: branch_id,
        lock_time: plan.lock_time,
        expiry_height: plan.expiry_height,
        prev_outpoint_txid_hex: hex::encode(utxo.txid),
        prev_outpoint_index: utxo.vout_index,
        input_value_zat: utxo.value_zat,
        input_script_pubkey_hex: hex::encode(&utxo.script_pubkey),
        output_script_pubkey_hex: hex::encode(&plan.output_script_pubkey),
        sighash_hex: hex::encode(sighash),
        unsigned_tx_hex: hex::encode(&unsigned_bytes),
        vault_compressed_pubkey_hex: hex::encode(tweaked_compressed),
    };
    std::fs::write(&pending_path, serde_json::to_string_pretty(&pending)?)?;
    ui::step("request_id:", &hex::encode(request_id));
    ui::step(
        "pending tx saved:",
        &ui::dim(&pending_path.display().to_string()),
    );

    // Build the on-chain instruction.
    let path_pubkey_bytes: [u8; 32] = path_pubkey.to_bytes();
    let path_segments = vec![path_pubkey_bytes.to_vec()];
    let path_hash = derivation_path_hash(&[&path_pubkey_bytes]);
    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let (vault_pda, _) = find_vault(&causeway_id, /* AssetId::ZecT */ 2, /* epoch */ 1);

    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    let current_slot = blocking_rpc.get_slot().context("get slot")?;
    let deadline_slot = current_slot + deadline_slots;

    let args = InitiateZecSendArgs {
        request_id,
        derivation_path_hash: path_hash,
        derivation_path: path_segments,
        sighash_to_sign: sighash,
        deadline_slot,
    };
    let ix =
        build_initiate_zec_send_ix(&causeway_id, &tenant_id, &user.pubkey(), &vault_pda, &args);

    println!();
    println!("  {} submitting initiate_zec_send to Solana…", ui::dim("→"));
    let sig = submit_tx(&blocking_rpc, &fee_payer, &[ix], &[&user])?;
    let sig_str = sig.to_string();
    ui::ok(&format!(
        "{} {}",
        ui::bold("initiate_zec_send accepted"),
        ui::dim("(on Solana)")
    ));
    ui::step("signature:", &ui::green(&sig_str));
    ui::step("explorer:", &ui::dim(&ui::solana_tx_link(&sig_str, rpc_url)));
    println!();
    println!(
        "  {} run: {} {}",
        ui::dim("next"),
        ui::bold("causeway-demo complete-and-broadcast-zec"),
        ui::dim(&format!(
            "--request-id {} --user-pubkey {}",
            hex::encode(request_id),
            user.pubkey()
        )),
    );
    println!();
    Ok(())
}
