//! `finalize_rotation` — close out a rotation cycle by permanently retiring
//! the old-epoch vault (spec §7.2, §7.6, §7.7).
//!
//! Post-finalization, the vault is `Paused` with `paused_reason ==
//! RotationFinalized`. `unpause_vault` then rejects with
//! `VaultPermanentlyRetired` so the operational lifecycle is terminal.

use anchor_lang::prelude::*;

use crate::auth::require_governance;
use crate::errors::CausewayError;
use crate::events::RotationFinalized;
use crate::state::{
    PauseReason, ProtocolConfig, Vault, VaultStatus, PROTOCOL_CONFIG_SEED,
};

#[derive(Accounts)]
pub struct FinalizeRotation<'info> {
    #[account(
        seeds = [PROTOCOL_CONFIG_SEED],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(mut)]
    pub vault: Account<'info, Vault>,

    pub governance_authority: Signer<'info>,
}

pub fn validate_finalize(status: VaultStatus) -> Result<()> {
    require!(
        status == VaultStatus::Rotating,
        CausewayError::VaultNotRotating
    );
    Ok(())
}

pub fn handler(ctx: Context<FinalizeRotation>) -> Result<()> {
    require_governance(&ctx.accounts.protocol_config, &ctx.accounts.governance_authority)?;
    validate_finalize(ctx.accounts.vault.status)?;

    let finalized_slot = Clock::get()?.slot;
    let vault_pda = ctx.accounts.vault.key();
    let asset = ctx.accounts.vault.asset;
    let epoch = ctx.accounts.vault.epoch;

    let vault = &mut ctx.accounts.vault;
    vault.status = VaultStatus::Paused;
    vault.paused_reason = Some(PauseReason::RotationFinalized);

    emit!(RotationFinalized {
        vault: vault_pda,
        asset,
        epoch,
        finalized_slot,
    });

    Ok(())
}
