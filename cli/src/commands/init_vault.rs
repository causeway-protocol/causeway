//! `causeway-demo init-vault --epoch N` — submit `initialize_vault` to
//! the local validator with the threshold pubkey + operator set from
//! the bootstrap dir.

use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::Deserialize;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signer::Signer;

use crate::solana_rpc::SolanaRpc;
use crate::solana_tx::{
    build_initialize_vault_ix, causeway_program_id, decode_33_hex, find_vault,
    load_keypair_from_file, submit_tx, DerivationMode, InitializeVaultArgs,
};

#[derive(Debug, Deserialize)]
pub struct DkgTranscriptDigest {
    pub asset: String,
    pub epoch: u32,
    pub k_sig: u8,
    pub n_op: u8,
    pub verifying_key_hex: String,
}

#[derive(Debug, Deserialize)]
struct RosterEntryFile {
    pub identity_pubkey_hex: String,
}

#[derive(Debug, Deserialize)]
struct RosterFile {
    pub vault_pubkey_hex: String,
    pub k_sig: u8,
    pub n_op: u8,
    pub operators: Vec<RosterEntryFile>,
}

pub async fn run(
    rpc: &SolanaRpc,
    rpc_url: &str,
    payer_path: &PathBuf,
    bootstrap_dir: &PathBuf,
    epoch: u32,
) -> Result<()> {
    rpc.get_health().await?;

    let roster_path = bootstrap_dir.join("roster.json");
    let raw = std::fs::read_to_string(&roster_path)
        .with_context(|| format!("read {}", roster_path.display()))?;
    let roster: RosterFile = serde_json::from_str(&raw).context("parse roster.json")?;
    if roster.k_sig != 5 || roster.n_op != 7 {
        anyhow::bail!(
            "roster has unexpected threshold {}-of-{}; M1 freeze is 5-of-7",
            roster.k_sig,
            roster.n_op
        );
    }

    let threshold_pubkey = decode_33_hex(&roster.vault_pubkey_hex)?;
    if roster.operators.len() != 7 {
        anyhow::bail!("roster has {} operators, expected 7", roster.operators.len());
    }
    let mut operator_set = [[0u8; 32]; 7];
    for (i, entry) in roster.operators.iter().enumerate() {
        let bytes = hex::decode(&entry.identity_pubkey_hex).context("decode identity")?;
        if bytes.len() != 32 {
            anyhow::bail!(
                "operator {i} identity pubkey is {} bytes (need 32)",
                bytes.len()
            );
        }
        operator_set[i].copy_from_slice(&bytes);
    }

    let payer = load_keypair_from_file(payer_path)?;
    let program_id = causeway_program_id()?;
    let (vault_pda, _) = find_vault(&program_id, /* AssetId::Btc */ 0, epoch);

    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    if blocking_rpc.get_account(&vault_pda).is_ok() {
        println!("Vault PDA already initialised at {vault_pda}");
        return Ok(());
    }

    let args = InitializeVaultArgs {
        asset: 0, // AssetId::Btc
        epoch,
        threshold_pubkey,
        operator_set,
        k_sig: 5,
        n_op: 7,
        derivation_mode: DerivationMode::SingleAddress,
    };
    let governance: Pubkey = payer.pubkey();
    let ix = build_initialize_vault_ix(&program_id, &governance, &payer.pubkey(), &args);

    use crate::ui;
    ui::banner("Initialize Vault (BTC, epoch 1)");
    ui::step("vault PDA:", &ui::cyan(&vault_pda.to_string()));
    ui::step("threshold pubkey:", &ui::dim(&roster.vault_pubkey_hex));
    ui::step("operators:", "5-of-7");
    println!();
    println!("  {} submitting initialize_vault...", ui::dim("→"));
    let sig = submit_tx(&blocking_rpc, &payer, &[ix], &[])?;
    let sig_str = sig.to_string();
    ui::ok(&format!("{} {}", ui::bold("Vault PDA created"), ui::dim("(on Solana)")));
    ui::step("signature:", &ui::green(&sig_str));
    ui::step("explorer:", &ui::dim(&ui::solana_tx_link(&sig_str, rpc_url)));
    println!();
    Ok(())
}
