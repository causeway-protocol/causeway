//! Anchor events emitted by Causeway instructions (spec §7.2).
//!
//! Coordinator and status-page subscribe to these via
//! `RpcClient::logs_subscribe` filtered to the program ID.

use anchor_lang::prelude::*;

#[event]
pub struct ProtocolConfigInitialized {
    pub governance_authority: Pubkey,
    pub upgrade_authority: Pubkey,
    pub emergency_pause_authority: Pubkey,
    pub created_at: i64,
}
