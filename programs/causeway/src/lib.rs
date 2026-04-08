//! Causeway — programmable threshold signing protocol on Solana.
//!
//! See `causeway-protocol-v2.md` for the protocol specification.

use anchor_lang::prelude::*;

pub mod errors;
pub mod events;
pub mod instructions;
pub mod state;

use instructions::*;

declare_id!("4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi");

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
}
