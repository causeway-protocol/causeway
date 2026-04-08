//! Causeway — programmable threshold signing protocol on Solana.
//!
//! See `causeway-protocol-v2.md` for the protocol specification.

use anchor_lang::prelude::*;

pub mod state;

declare_id!("4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi");

#[program]
pub mod causeway {
    use super::*;
}
