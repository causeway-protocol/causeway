//! Singleton `ProtocolConfig` account (spec §7.1).
//!
//! Holds the three governance authority pubkeys that gate every privileged
//! instruction. PDA seeds: `["causeway:protocol-config:v1"]`.

use anchor_lang::prelude::*;

pub const PROTOCOL_CONFIG_SEED: &[u8] = b"causeway:protocol-config:v1";

/// Total bytes consumed by `ProtocolConfig` on-chain, excluding the 8-byte
/// Anchor discriminator. Asserted against `INIT_SPACE` below so any field
/// reordering or addition fails at compile time rather than at runtime
/// rent-exemption check.
pub const PROTOCOL_CONFIG_INIT_SPACE: usize = 1   // bump
    + 32                                          // governance_authority
    + 32                                          // upgrade_authority
    + 32                                          // emergency_pause_authority
    + 8;                                          // created_at

#[account]
#[derive(InitSpace)]
pub struct ProtocolConfig {
    /// Bump byte for the singleton PDA. Stored on-chain so we never have to
    /// re-derive the bump in instructions that load this account.
    pub bump: u8,
    /// Signs `initialize_vault`, `begin_rotation`, `finalize_rotation`.
    pub governance_authority: Pubkey,
    /// Signs program upgrades (BPFLoaderUpgradeable). Recorded for auditing
    /// only; the runtime enforces upgrade authority separately.
    pub upgrade_authority: Pubkey,
    /// Signs `pause_vault` and `unpause_vault`.
    pub emergency_pause_authority: Pubkey,
    /// Unix-timestamp of initialization for audit trails.
    pub created_at: i64,
}

const _: () = assert!(ProtocolConfig::INIT_SPACE == PROTOCOL_CONFIG_INIT_SPACE);
