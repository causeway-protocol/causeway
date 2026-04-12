//! `begin_rotation` — flip an Active vault into Rotating with a committed
//! drain destination and authority (spec §7.2, §7.6).

use anchor_lang::prelude::*;
use anchor_lang::solana_program::bpf_loader_upgradeable;

use crate::auth::require_governance;
use crate::errors::CausewayError;
use crate::events::RotationBegun;
use crate::state::{
    ProtocolConfig, RotationDrainCommit, Vault, VaultStatus, PROTOCOL_CONFIG_SEED,
};

#[derive(Accounts)]
pub struct BeginRotation<'info> {
    #[account(
        seeds = [PROTOCOL_CONFIG_SEED],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(mut)]
    pub vault: Account<'info, Vault>,

    pub governance_authority: Signer<'info>,

    /// The program designated to authorise the drain `request_signing`.
    /// CHECK: must be `executable`; ownership check below.
    pub rotation_drain_authority_program: AccountInfo<'info>,
}

/// Pure-logic side of `begin_rotation`. The drain authority must be a
/// program (executable + loader-owned), the vault must currently be Active,
/// and the supplied `next_epoch` must equal `vault.epoch + 1`.
pub fn validate_begin_rotation(
    vault_status: VaultStatus,
    vault_epoch: u32,
    next_epoch: u32,
    drain_authority_executable: bool,
    drain_authority_owner: Pubkey,
) -> Result<()> {
    require!(
        vault_status == VaultStatus::Active,
        CausewayError::VaultAlreadyRotating
    );
    require!(
        next_epoch == vault_epoch + 1,
        CausewayError::RotationEpochMismatch
    );
    require!(
        drain_authority_executable,
        CausewayError::RotationDrainAuthorityMustBeProgram
    );
    // The two valid owners for an executable program account on Solana are
    // the legacy BPF loader and the upgradeable BPF loader. Any other owner
    // (notably the system program — i.e. a regular wallet) means the
    // caller passed something that *isn't* a deployed program.
    require!(
        drain_authority_owner == bpf_loader_upgradeable::id()
            || drain_authority_owner
                == anchor_lang::solana_program::bpf_loader::id(),
        CausewayError::RotationDrainAuthorityMustBeProgram
    );
    Ok(())
}

pub fn handler(
    ctx: Context<BeginRotation>,
    next_epoch: u32,
    destination_address_hash: [u8; 32],
) -> Result<()> {
    require_governance(&ctx.accounts.protocol_config, &ctx.accounts.governance_authority)?;

    let drain_authority = &ctx.accounts.rotation_drain_authority_program;
    validate_begin_rotation(
        ctx.accounts.vault.status,
        ctx.accounts.vault.epoch,
        next_epoch,
        drain_authority.executable,
        *drain_authority.owner,
    )?;

    let begun_slot = Clock::get()?.slot;
    let vault_pda = ctx.accounts.vault.key();
    let asset = ctx.accounts.vault.asset;
    let epoch = ctx.accounts.vault.epoch;
    let drain_authority_key = drain_authority.key();

    let vault = &mut ctx.accounts.vault;
    vault.status = VaultStatus::Rotating;
    vault.rotation_drain_commit = Some(RotationDrainCommit {
        next_epoch,
        destination_address_hash,
        rotation_drain_authority: drain_authority_key,
    });

    emit!(RotationBegun {
        vault: vault_pda,
        asset,
        epoch,
        next_epoch,
        destination_address_hash,
        rotation_drain_authority: drain_authority_key,
        begun_slot,
    });

    Ok(())
}
