//! `initialize_protocol_config` — one-shot bootstrap (spec §7.2).
//!
//! Creates the singleton `ProtocolConfig` PDA with the three governance
//! authority pubkeys. Subsequent calls are rejected by the `init` constraint.

use anchor_lang::prelude::*;

use crate::events::ProtocolConfigInitialized;
use crate::state::{ProtocolConfig, PROTOCOL_CONFIG_LEN, PROTOCOL_CONFIG_SEED};

#[derive(Accounts)]
pub struct InitializeProtocolConfig<'info> {
    #[account(
        init,
        payer = payer,
        space = PROTOCOL_CONFIG_LEN,
        seeds = [PROTOCOL_CONFIG_SEED],
        bump,
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    /// Pays rent for the PDA. In production this is the program's upgrade
    /// authority; in tests it's any funded keypair.
    #[account(mut)]
    pub payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

pub fn handler(
    ctx: Context<InitializeProtocolConfig>,
    governance_authority: Pubkey,
    upgrade_authority: Pubkey,
    emergency_pause_authority: Pubkey,
) -> Result<()> {
    let cfg = &mut ctx.accounts.protocol_config;
    cfg.bump = ctx.bumps.protocol_config;
    cfg.governance_authority = governance_authority;
    cfg.upgrade_authority = upgrade_authority;
    cfg.emergency_pause_authority = emergency_pause_authority;
    cfg.created_at = Clock::get()?.unix_timestamp;

    emit!(ProtocolConfigInitialized {
        governance_authority,
        upgrade_authority,
        emergency_pause_authority,
        created_at: cfg.created_at,
    });

    Ok(())
}
