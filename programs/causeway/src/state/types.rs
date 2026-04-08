//! Shared on-chain enum types used across accounts and instructions.
//!
//! See `causeway-protocol-v2.md` §7.1 for the canonical definitions.

use anchor_lang::prelude::*;

/// Asset identifier. Discriminant byte is used in PDA seeds and the canonical
/// derivation-path tweak (spec §6.2, §7.1).
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum AssetId {
    Btc = 0,
    Eth = 1,
    ZecT = 2,
}

impl AssetId {
    /// Canonical single-byte representation used in PDA seeds and tweak inputs.
    pub fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Vault lifecycle status. Transitions are enforced by `pause_vault`,
/// `unpause_vault`, `begin_rotation`, and `finalize_rotation` (spec §7.6).
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum VaultStatus {
    Active = 0,
    Rotating = 1,
    Paused = 2,
}
