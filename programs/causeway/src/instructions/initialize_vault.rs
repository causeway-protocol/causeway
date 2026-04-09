//! `initialize_vault` — bootstrap a per-(asset, epoch) vault account.
//!
//! Spec §7.2 (instruction surface) + §7.1 (account model) + I9 (init integrity).
//!
//! For epoch >= 2 the prior-epoch vault account must be passed as an extra
//! read-only account and must be in `Paused` state. That validation is layered
//! in alongside the other checks; the skeleton here just establishes the
//! account topology and PDA seeds so subsequent commits can drop validations
//! into a stable scaffold.

use anchor_lang::prelude::*;

use crate::state::{
    AssetId, DerivationMode, ProtocolConfig, Vault, PROTOCOL_CONFIG_SEED, VAULT_LEN, VAULT_SEED,
};

#[derive(Accounts)]
#[instruction(asset: AssetId, epoch: u32)]
pub struct InitializeVault<'info> {
    #[account(
        seeds = [PROTOCOL_CONFIG_SEED],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(
        init,
        payer = payer,
        space = VAULT_LEN,
        seeds = [VAULT_SEED, &[asset.as_byte()], &epoch.to_le_bytes()],
        bump,
    )]
    pub vault: Account<'info, Vault>,

    /// Governance authority — must match `protocol_config.governance_authority`.
    /// Verified inside the handler so we surface a named error rather than
    /// anchor's generic constraint failure.
    pub governance_authority: Signer<'info>,

    #[account(mut)]
    pub payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

pub fn handler(
    ctx: Context<InitializeVault>,
    asset: AssetId,
    epoch: u32,
    _threshold_pubkey: [u8; 33],
    _operator_set: [Pubkey; 5],
    _k_sig: u8,
    _n_op: u8,
    derivation_mode: DerivationMode,
) -> Result<()> {
    // Validations land in subsequent commits. For now: stamp the trivially
    // derivable fields so the account exists in a coherent state during the
    // incremental build-out.
    let vault = &mut ctx.accounts.vault;
    vault.bump = ctx.bumps.vault;
    vault.asset = asset;
    vault.epoch = epoch;
    vault.derivation_mode = derivation_mode;
    vault.created_at = Clock::get()?.unix_timestamp;
    Ok(())
}
