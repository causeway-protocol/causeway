//! `causeway-demo initiate-eth-send` — submit
//! `tenant_demo::initiate_eth_send` Solana tx as the user.
//!
//! Pipeline:
//!
//!   1. derive Alice's vault ETH address from her pubkey
//!   2. fetch nonce + chain_id + base/priority fees from anvil RPC
//!   3. construct EIP-1559 tx + compute keccak256 sighash
//!   4. persist `bootstrap/eth-pending/<request_id>.json` so the
//!      `complete-eth` step can re-assemble at broadcast time
//!   5. submit `initiate_eth_send` to tenant-demo program — Solana
//!      enforces `derivation_path == [user.pubkey]` (same per-user
//!      binding as BTC; rejection scenario reuses the existing
//!      `--spoof-path-pubkey` flag)

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use alloy::primitives::U256;
use alloy::providers::{Provider, ProviderBuilder};
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signer::Signer;

use crate::commands::eth_address::derive_user_eth_address;
use crate::commands::eth_tx::{
    build_eip1559_tx, compute_sighash, parse_address, rlp_encode_unsigned, EthSendPlan,
    PendingEthRequest,
};
use crate::solana_tx::{
    build_initiate_eth_send_ix, causeway_program_id, derivation_path_hash, find_vault,
    load_keypair_from_file, submit_tx, tenant_demo_program_id, InitiateEthSendArgs,
};
use crate::ui;

#[allow(clippy::too_many_arguments)]
pub async fn run(
    bootstrap_dir: &Path,
    eth_rpc_url: &str,
    rpc_url: &str,
    user_keypair_path: &Path,
    fee_payer_keypair_path: &Path,
    destination: &str,
    amount_wei: U256,
    deadline_slots: u64,
    target_user_pubkey: Option<Pubkey>,
) -> Result<()> {
    let user = load_keypair_from_file(user_keypair_path)?;
    let fee_payer = load_keypair_from_file(fee_payer_keypair_path)?;

    let path_pubkey = target_user_pubkey.unwrap_or_else(|| user.pubkey());

    let (vault_addr_bytes, vault_addr_eip55, _) =
        derive_user_eth_address(bootstrap_dir, &path_pubkey)?;
    let from_addr = alloy::primitives::Address::from(vault_addr_bytes);
    let to_addr = parse_address(destination)?;

    ui::banner("Initiate ETH Send");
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
    ui::step("vault eth address:", &ui::bold(&vault_addr_eip55));
    ui::step(
        "vault explorer:",
        &ui::dim(&ui::eth_address_link(&vault_addr_eip55, eth_rpc_url)),
    );
    ui::step("destination:", destination);
    ui::step("amount (wei):", &amount_wei.to_string());

    // Fetch chain state from anvil. ProviderBuilder::new is fine for
    // read-only RPC; we don't sign anything here on the EVM side.
    let url = eth_rpc_url
        .parse()
        .with_context(|| format!("parse eth_rpc_url {eth_rpc_url}"))?;
    let provider = ProviderBuilder::new().on_http(url);
    let chain_id = provider.get_chain_id().await.context("eth_chainId")?;
    let nonce = provider
        .get_transaction_count(from_addr)
        .await
        .context("eth_getTransactionCount")?;
    let gas_limit: u64 = 21_000;
    // Pull base + priority fees from `eth_feeHistory` via the alloy
    // helper. This works against anvil (which still serves
    // `eth_feeHistory` even on a flat fee market) and Sepolia/mainnet
    // where the base fee actually moves. The estimator floors the
    // priority tip at a 1-gwei minimum, which is fine for a demo.
    let fee_estimate = provider
        .estimate_eip1559_fees(None)
        .await
        .context("eth_feeHistory / estimate_eip1559_fees")?;
    let max_fee_per_gas: u128 = fee_estimate.max_fee_per_gas;
    let max_priority_fee_per_gas: u128 = fee_estimate.max_priority_fee_per_gas;

    let plan = EthSendPlan {
        from: from_addr,
        to: to_addr,
        value_wei: amount_wei,
        nonce,
        chain_id,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        gas_limit,
    };
    let tx = build_eip1559_tx(&plan);
    let sighash = compute_sighash(&tx);
    let unsigned_rlp = rlp_encode_unsigned(&tx);

    println!();
    ui::step("chain_id:", &chain_id.to_string());
    ui::step("nonce:", &nonce.to_string());
    ui::step("gas_limit:", &gas_limit.to_string());
    ui::step(
        "max fee/gas (gwei):",
        &format!("{:.3}", max_fee_per_gas as f64 / 1e9),
    );
    ui::step(
        "tip/gas (gwei):",
        &format!("{:.3}", max_priority_fee_per_gas as f64 / 1e9),
    );
    ui::step("eip1559 sighash:", &hex::encode(sighash));

    // Persist pending state. Mix a nanos-since-epoch into request_id
    // so retries don't collide on the on-chain SigningRequest PDA.
    use sha2::{Digest, Sha256};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut request_id = [0u8; 32];
    let mut h = Sha256::new();
    h.update(b"causeway-eth-request-id:");
    h.update(user.pubkey().as_ref());
    h.update(sighash);
    h.update(amount_wei.to_be_bytes::<32>());
    h.update(nanos.to_le_bytes());
    request_id.copy_from_slice(&h.finalize());

    let pending_dir = bootstrap_dir.join("eth-pending");
    std::fs::create_dir_all(&pending_dir)?;
    let pending_path = pending_dir.join(format!("{}.json", hex::encode(request_id)));
    let pending = PendingEthRequest {
        request_id_hex: hex::encode(request_id),
        user_pubkey: user.pubkey().to_string(),
        vault_address_eip55: vault_addr_eip55,
        destination_eip55: destination.to_string(),
        amount_wei_dec: amount_wei.to_string(),
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas_dec: max_fee_per_gas.to_string(),
        max_priority_fee_per_gas_dec: max_priority_fee_per_gas.to_string(),
        sighash_hex: hex::encode(sighash),
        unsigned_rlp_hex: hex::encode(&unsigned_rlp),
    };
    std::fs::write(&pending_path, serde_json::to_string_pretty(&pending)?)?;
    ui::step("request_id:", &hex::encode(request_id));
    ui::step("pending tx saved:", &ui::dim(&pending_path.display().to_string()));

    // Compose the on-chain instruction.
    let path_pubkey_bytes: [u8; 32] = path_pubkey.to_bytes();
    let path_segments = vec![path_pubkey_bytes.to_vec()];
    let path_hash = derivation_path_hash(&[&path_pubkey_bytes]);
    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let (vault_pda, _) = find_vault(&causeway_id, /* AssetId::Eth */ 1, /* epoch */ 1);

    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    let current_slot = blocking_rpc.get_slot().context("get slot")?;
    let deadline_slot = current_slot + deadline_slots;

    let args = InitiateEthSendArgs {
        request_id,
        derivation_path_hash: path_hash,
        derivation_path: path_segments,
        msg_hash: sighash,
        deadline_slot,
    };
    let ix = build_initiate_eth_send_ix(&causeway_id, &tenant_id, &user.pubkey(), &vault_pda, &args);

    println!();
    println!("  {} submitting initiate_eth_send to Solana...", ui::dim("→"));
    let sig = submit_tx(&blocking_rpc, &fee_payer, &[ix], &[&user])?;
    let sig_str = sig.to_string();
    ui::ok(&format!(
        "{} {}",
        ui::bold("initiate_eth_send accepted"),
        ui::dim("(on Solana)")
    ));
    ui::step("signature:", &ui::green(&sig_str));
    ui::step(
        "explorer:",
        &ui::dim(&ui::solana_tx_link(&sig_str, rpc_url)),
    );
    println!();
    println!(
        "  {} run: {} {}",
        ui::dim("next"),
        ui::bold("causeway-demo complete-eth"),
        ui::dim(&format!(
            "--request-id {} --user-pubkey {}",
            hex::encode(request_id),
            user.pubkey()
        )),
    );
    println!();
    let _ = anyhow::Result::<()>::Ok(()); // suppress warning about anyhow import
    Ok(())
}
