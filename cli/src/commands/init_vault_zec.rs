//! `causeway-demo init-vault-zec --epoch N` — submit `initialize_vault`
//! for a ZEC-T vault. Reads `bootstrap/public-key-zec.hex` for the
//! cait-sith threshold pubkey and `bootstrap/roster-zec.json` for the
//! per-operator identity addresses.
//!
//! Vault PDA seeds include `asset_byte=0x02` (ZecT) so this is a
//! separate account from any BTC or ETH vault for the same epoch.
//!
//! The on-chain `complete_signing` precompile sysvar walk reuses the
//! ETH path for ZEC: each operator's secp256k1 identity is identified
//! on-chain by a 20-byte keccak-derived hash, packed into the low 20
//! bytes of a 32-byte Pubkey slot in `operator_set`. The same
//! `Vault::eth_operator_address(idx)` accessor reads it back.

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
struct ZecRosterEntry {
    pub identity_address_hex: String,
}

#[derive(Debug, Deserialize)]
struct ZecRoster {
    pub k_sig: u8,
    pub n_op: u8,
    pub vault_pubkey_hex: String,
    pub operators: Vec<ZecRosterEntry>,
}

pub async fn run(
    rpc: &SolanaRpc,
    rpc_url: &str,
    payer_path: &PathBuf,
    bootstrap_dir: &PathBuf,
    epoch: u32,
) -> Result<()> {
    rpc.get_health().await?;

    let roster_path = bootstrap_dir.join("roster-zec.json");
    let raw = std::fs::read_to_string(&roster_path)
        .with_context(|| format!("read {}", roster_path.display()))?;
    let roster: ZecRoster = serde_json::from_str(&raw).context("parse roster-zec.json")?;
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

    // Pack each 20-byte identity address into the low bytes of a
    // 32-byte Pubkey slot in operator_set, same scheme ETH uses. The
    // on-chain `Vault::eth_operator_address(idx)` reads back the low
    // 20 bytes during the secp256k1 sysvar walk; we deliberately
    // reuse that accessor because per-operator attestations are
    // shape-identical between ETH and ZEC.
    let mut operator_set: [[u8; 32]; 7] = [[0u8; 32]; 7];
    for (i, entry) in roster.operators.iter().enumerate() {
        let bytes = hex::decode(&entry.identity_address_hex).context("decode identity_address")?;
        if bytes.len() != 20 {
            anyhow::bail!(
                "operator {i} identity_address is {} bytes (need 20)",
                bytes.len()
            );
        }
        operator_set[i][..20].copy_from_slice(&bytes);
    }

    let payer = load_keypair_from_file(payer_path)?;
    let program_id = causeway_program_id()?;
    let (vault_pda, _) = find_vault(&program_id, /* AssetId::ZecT */ 2, epoch);

    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    if blocking_rpc.get_account(&vault_pda).is_ok() {
        println!("ZEC Vault PDA already initialised at {vault_pda}");
        return Ok(());
    }

    let args = InitializeVaultArgs {
        asset: 2, // AssetId::ZecT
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
    ui::banner(&format!("Initialize ZEC Vault (epoch {epoch})"));
    ui::step("vault PDA:", &ui::cyan(&vault_pda.to_string()));
    ui::step("threshold pubkey:", &ui::dim(&roster.vault_pubkey_hex));
    ui::step("operators:", "5-of-7");
    println!();
    println!("  {} submitting initialize_vault (asset=ZecT)...", ui::dim("→"));
    let sig = submit_tx(&blocking_rpc, &payer, &[ix], &[])?;
    let sig_str = sig.to_string();
    ui::ok(&format!(
        "{} {}",
        ui::bold("ZEC Vault PDA created"),
        ui::dim("(on Solana)")
    ));
    ui::step("signature:", &ui::green(&sig_str));
    ui::step("explorer:", &ui::dim(&ui::solana_tx_link(&sig_str, rpc_url)));
    println!();
    Ok(())
}
