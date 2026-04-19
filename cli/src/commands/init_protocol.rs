//! `causeway-demo init-protocol` — submit `initialize_protocol_config`
//! to the local validator. Idempotent: if the PDA already exists, we
//! print its address and exit cleanly.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::signer::Signer;

use crate::solana_rpc::SolanaRpc;
use crate::solana_tx::{
    build_initialize_protocol_config_ix, causeway_program_id, find_protocol_config,
    load_keypair_from_file, submit_tx, InitializeProtocolConfigArgs,
};

pub const CAUSEWAY_PROGRAM_ID_BS58: &str = "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi";
pub const PROTOCOL_CONFIG_PDA_BS58: &str = "AjPJYZH4iwLcucnKi8oFP6KdkkLfTtMQa7nfJUNV3DzD";

pub async fn run(rpc: &SolanaRpc, payer_path: &PathBuf, rpc_url: &str) -> Result<()> {
    rpc.get_health().await?;
    tracing::info!("solana-validator health OK");

    let program_id = causeway_program_id()?;
    let (pda, bump) = find_protocol_config(&program_id);
    tracing::info!(pda = %pda, bump = bump, "ProtocolConfig PDA");

    // Idempotency: if the PDA already exists, we're done.
    let blocking_rpc = RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    if blocking_rpc.get_account(&pda).is_ok() {
        println!("ProtocolConfig PDA already exists at {pda}");
        return Ok(());
    }

    let payer = load_keypair_from_file(payer_path)?;

    use crate::ui;
    ui::banner("Initialize Causeway Protocol");
    ui::step("program id:", &ui::dim(super::init_protocol::CAUSEWAY_PROGRAM_ID_BS58));
    ui::step("protocol_config PDA:", &ui::cyan(&pda.to_string()));
    ui::step("payer:", &payer.pubkey().to_string());
    println!();

    // Use the payer as all three authorities for the demo.
    let auth = payer.pubkey().to_bytes();
    let args = InitializeProtocolConfigArgs {
        governance_authority: auth,
        upgrade_authority: auth,
        emergency_pause_authority: auth,
    };
    let ix = build_initialize_protocol_config_ix(&program_id, &payer.pubkey(), &args);
    println!("  {} submitting initialize_protocol_config...", ui::dim("→"));
    let sig = submit_tx(&blocking_rpc, &payer, &[ix], &[])?;
    let sig_str = sig.to_string();
    ui::ok(&format!("{} {}", ui::bold("ProtocolConfig PDA created"), ui::dim("(on Solana)")));
    ui::step("signature:", &ui::green(&sig_str));
    ui::step("explorer:", &ui::dim(&ui::solana_tx_link(&sig_str, rpc_url)));
    println!();
    let _ = bump;
    Ok(())
}

pub fn default_payer_path() -> PathBuf {
    PathBuf::from(
        std::env::var("CAUSEWAY_PAYER_KEYPAIR")
            .unwrap_or_else(|_| "./bootstrap/payer.json".into()),
    )
}

#[allow(dead_code)]
pub async fn ensure_payer_funded(rpc_url: &str, payer_path: &PathBuf) -> Result<()> {
    let blocking_rpc = RpcClient::new_with_commitment(
        rpc_url.to_string(),
        CommitmentConfig::confirmed(),
    );
    let payer = load_keypair_from_file(payer_path)
        .with_context(|| format!("load payer keypair from {}", payer_path.display()))?;
    let balance = blocking_rpc.get_balance(&payer.pubkey()).context("get balance")?;
    if balance < 1_000_000_000 {
        bail!(
            "payer {} has {} lamports; airdrop more before submitting",
            payer.pubkey(),
            balance
        );
    }
    Ok(())
}
