//! `unpause_vault` — lift an emergency or governance-halt pause (spec §7.2).
//!
//! Rejects when the pause reason is `RotationFinalized`: those vaults are
//! permanently retired (the cryptographic key still exists per §7.7, but the
//! protocol forbids any further signing through it).

use anchor_lang::prelude::*;

use crate::errors::CausewayError;
use crate::events::VaultUnpaused;
use crate::state::{
    PauseReason, ProtocolConfig, Vault, VaultStatus, PROTOCOL_CONFIG_SEED,
};

#[derive(Accounts)]
pub struct UnpauseVault<'info> {
    #[account(
        seeds = [PROTOCOL_CONFIG_SEED],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(mut)]
    pub vault: Account<'info, Vault>,

    pub emergency_pause_authority: Signer<'info>,
}

/// Pure-logic predicate for `unpause_vault`.
pub fn validate_unpause(
    current_status: VaultStatus,
    paused_reason: Option<PauseReason>,
) -> Result<()> {
    require!(
        current_status == VaultStatus::Paused,
        CausewayError::VaultNotPaused
    );
    match paused_reason {
        Some(PauseReason::EmergencyPause) | Some(PauseReason::GovernanceHalt) => Ok(()),
        Some(PauseReason::RotationFinalized) => err!(CausewayError::VaultPermanentlyRetired),
        None => err!(CausewayError::VaultNotPaused),
    }
}

pub fn handler(ctx: Context<UnpauseVault>) -> Result<()> {
    require_keys_eq!(
        ctx.accounts.emergency_pause_authority.key(),
        ctx.accounts.protocol_config.emergency_pause_authority,
        CausewayError::UnauthorizedPauseSigner,
    );
    validate_unpause(ctx.accounts.vault.status, ctx.accounts.vault.paused_reason)?;

    let vault_pda = ctx.accounts.vault.key();
    let vault = &mut ctx.accounts.vault;
    vault.status = VaultStatus::Active;
    vault.paused_reason = None;

    emit!(VaultUnpaused {
        vault: vault_pda,
        unpaused_slot: Clock::get()?.slot,
    });

    Ok(())
}
