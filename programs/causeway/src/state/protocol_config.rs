//! Singleton `ProtocolConfig` account (spec §7.1).
//!
//! Holds the three governance authority pubkeys that gate every privileged
//! instruction. PDA seeds: `["causeway:protocol-config:v1"]`.

use anchor_lang::prelude::*;

pub const PROTOCOL_CONFIG_SEED: &[u8] = b"causeway:protocol-config:v1";

#[account]
#[derive(InitSpace)]
pub struct ProtocolConfig {
    /// Bump byte for the singleton PDA.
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
