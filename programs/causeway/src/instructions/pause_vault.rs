//! `pause_vault` — emergency-pause an Active vault (spec §7.2, I6).
//!
//! Signed by `ProtocolConfig.emergency_pause_authority`. Only `EmergencyPause`
//! and `GovernanceHalt` are valid reasons here; `RotationFinalized` is set
//! exclusively by `finalize_rotation`.

use anchor_lang::prelude::*;

use crate::errors::CausewayError;
use crate::events::VaultPaused;
use crate::state::{
    PauseReason, ProtocolConfig, Vault, VaultStatus, PROTOCOL_CONFIG_SEED,
};

#[derive(Accounts)]
pub struct PauseVault<'info> {
    #[account(
        seeds = [PROTOCOL_CONFIG_SEED],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(mut)]
    pub vault: Account<'info, Vault>,

    pub emergency_pause_authority: Signer<'info>,
}

/// Pure-logic predicate for `pause_vault`. Same code path as the on-chain
/// handler so unit tests don't need a validator.
pub fn validate_pause(reason: PauseReason, current_status: VaultStatus) -> Result<()> {
    require!(
        matches!(reason, PauseReason::EmergencyPause | PauseReason::GovernanceHalt),
        CausewayError::InvalidPauseReason
    );
    require!(
        current_status == VaultStatus::Active,
        CausewayError::VaultNotActive
    );
    Ok(())
}

pub fn handler(ctx: Context<PauseVault>, reason: PauseReason) -> Result<()> {
    require_keys_eq!(
        ctx.accounts.emergency_pause_authority.key(),
        ctx.accounts.protocol_config.emergency_pause_authority,
        CausewayError::UnauthorizedPauseSigner,
    );
    validate_pause(reason, ctx.accounts.vault.status)?;

    let vault_pda = ctx.accounts.vault.key();
    let vault = &mut ctx.accounts.vault;
    vault.status = VaultStatus::Paused;
    vault.paused_reason = Some(reason);

    emit!(VaultPaused {
        vault: vault_pda,
        paused_reason: reason,
        paused_slot: Clock::get()?.slot,
    });

    Ok(())
}
