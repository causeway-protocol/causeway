//! Causeway — programmable threshold signing protocol on Solana.
//!
//! See `causeway-protocol-v2.md` for the protocol specification.

use anchor_lang::prelude::*;

pub mod auth;
pub mod derivation_path;
pub mod errors;
pub mod events;
pub mod instructions;
pub mod sig_verification;
pub mod state;

use instructions::*;

declare_id!("4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi");

/// M1 freeze: every vault is exactly 3-of-5. Loosened in M5+ (spec §5.3).
pub const M1_K_SIG: u8 = 3;
pub const M1_N_OP: u8 = 5;

#[program]
pub mod causeway {
    use super::*;

    pub fn initialize_protocol_config(
        ctx: Context<InitializeProtocolConfig>,
        governance_authority: Pubkey,
        upgrade_authority: Pubkey,
        emergency_pause_authority: Pubkey,
    ) -> Result<()> {
        instructions::initialize_protocol_config::handler(
            ctx,
            governance_authority,
            upgrade_authority,
            emergency_pause_authority,
        )
    }

    pub fn initialize_vault(
        ctx: Context<InitializeVault>,
        asset: state::AssetId,
        epoch: u32,
        threshold_pubkey: [u8; 33],
        operator_set: [Pubkey; 5],
        k_sig: u8,
        n_op: u8,
        derivation_mode: state::DerivationMode,
    ) -> Result<()> {
        instructions::initialize_vault::handler(
            ctx,
            asset,
            epoch,
            threshold_pubkey,
            operator_set,
            k_sig,
            n_op,
            derivation_mode,
        )
    }

    pub fn pause_vault(ctx: Context<PauseVault>, reason: state::PauseReason) -> Result<()> {
        instructions::pause_vault::handler(ctx, reason)
    }

    pub fn unpause_vault(ctx: Context<UnpauseVault>) -> Result<()> {
        instructions::unpause_vault::handler(ctx)
    }
}
