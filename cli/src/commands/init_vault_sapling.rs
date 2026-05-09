//! `causeway-demo init-vault-sapling --epoch N` — initialize the
//! on-chain Sapling Vault PDA against the bootstrap-generated FROST-
//! RedJubjub group public key + the existing operator identity set.
//!
//! Wire format for the threshold_pubkey field (vault.rs §5.6): bytes
//! [1..33] are the 32-byte Jubjub group point (the FROST `ak`),
//! byte 0 is a protocol-reserved tag pinned to 0x00. The on-chain
//! `initialize_vault` validation matches this exact layout for
//! AssetId::Sapling — bytes are stored opaquely and hashed into the
//! round_id; subgroup membership is enforced off-chain by the dealer
//! ceremony.

use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::Deserialize;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signer::Signer;

use crate::solana_rpc::SolanaRpc;
use crate::solana_tx::{
    build_initialize_vault_ix, causeway_program_id, find_vault, load_keypair_from_file,
    submit_tx, DerivationMode, InitializeVaultArgs,
};

#[derive(Debug, Deserialize)]
struct RosterEntryFile {
    pub identity_pubkey_hex: String,
}

#[derive(Debug, Deserialize)]
struct RosterFile {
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

    // Reuse the BTC roster for the operator identity set — operators
    // share their Ed25519 identity across all assets, so the I4
    // attestation walk on-chain finds the same identity pubkeys
    // whether the spend is BTC, ETH, ZEC-T, or Sapling.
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

    // FROST-RedJubjub group public key (32 bytes Jubjub point).
    let sapling_pkp_hex_path = bootstrap_dir.join("sapling-public-key-package.hex");
    let pkp_hex = std::fs::read_to_string(&sapling_pkp_hex_path)
        .with_context(|| format!("read {}", sapling_pkp_hex_path.display()))?;
    let pkp_bytes = hex::decode(pkp_hex.trim()).context("decode sapling pkp hex")?;
    if pkp_bytes.len() != 32 {
        anyhow::bail!(
            "sapling pkp is {} bytes (need 32 — Jubjub group point)",
            pkp_bytes.len()
        );
    }
    let mut threshold_pubkey = [0u8; 33];
    threshold_pubkey[0] = 0x00; // protocol-reserved tag
    threshold_pubkey[1..33].copy_from_slice(&pkp_bytes);

    let payer = load_keypair_from_file(payer_path)?;
    let program_id = causeway_program_id()?;
    let (vault_pda, _) = find_vault(&program_id, /* AssetId::Sapling */ 3, epoch);

    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    if blocking_rpc.get_account(&vault_pda).is_ok() {
        println!("Sapling Vault PDA already initialised at {vault_pda}");
        return Ok(());
    }

    let args = InitializeVaultArgs {
        asset: 3, // AssetId::Sapling
        epoch,
        threshold_pubkey,
        operator_set,
        k_sig: 5,
        n_op: 7,
        // Shielded vaults use a single payment address per epoch (the
        // off-chain bootstrap picks one diversifier + persists it).
        // Path A captures that: no per-call derivation, one address.
        derivation_mode: DerivationMode::SingleAddress,
    };
    let governance: Pubkey = payer.pubkey();
    let ix = build_initialize_vault_ix(&program_id, &governance, &payer.pubkey(), &args);

    use crate::ui;
    ui::banner("Initialize Vault (Sapling)");
    ui::step("vault PDA:", &ui::cyan(&vault_pda.to_string()));
    ui::step("threshold pubkey:", &ui::dim(&hex::encode(threshold_pubkey)));
    ui::step("operators:", "5-of-7");
    println!();
    println!("  {} submitting initialize_vault...", ui::dim("→"));
    let sig = submit_tx(&blocking_rpc, &payer, &[ix], &[])?;
    let sig_str = sig.to_string();
    ui::ok(&format!("{} {}", ui::bold("Sapling Vault PDA created"), ui::dim("(on Solana)")));
    ui::step("signature:", &ui::green(&sig_str));
    ui::step("explorer:", &ui::dim(&ui::solana_tx_link(&sig_str, rpc_url)));
    println!();
    Ok(())
}
