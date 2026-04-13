//! Anchor events emitted by Causeway instructions (spec §7.2).
//!
//! Coordinator and status-page subscribe to these via
//! `RpcClient::logs_subscribe` filtered to the program ID.

use anchor_lang::prelude::*;

use crate::state::{AssetId, DerivationMode, PauseReason, SighashKind};

#[event]
pub struct ProtocolConfigInitialized {
    pub governance_authority: Pubkey,
    pub upgrade_authority: Pubkey,
    pub emergency_pause_authority: Pubkey,
    pub created_at: i64,
}

#[event]
pub struct VaultInitialized {
    pub vault: Pubkey,
    pub asset: AssetId,
    pub epoch: u32,
    pub threshold_pubkey: [u8; 33],
    pub operator_set: [Pubkey; 7],
    pub derivation_mode: DerivationMode,
    pub created_at: i64,
}

#[event]
pub struct RequestCreated {
    pub signing_request: Pubkey,
    pub vault: Pubkey,
    pub tenant: Pubkey,
    pub derivation_path_hash: [u8; 32],
    pub sighash_to_sign: [u8; 32],
    pub sighash_kind: SighashKind,
    pub deadline_slot: u64,
    pub is_rotation_drain: bool,
    pub destination_address_hash: Option<[u8; 32]>,
}

#[event]
pub struct RequestCompleted {
    pub signing_request: Pubkey,
    pub vault: Pubkey,
    pub attempt_index: u8,
    pub participating_operators: [bool; 7],
    pub signature_format: crate::state::SignatureFormat,
    pub signature_blob: [u8; 80],
    pub signature_len: u8,
    pub completed_slot: u64,
}

#[event]
pub struct RequestExpired {
    pub signing_request: Pubkey,
    pub vault: Pubkey,
    pub tenant: Pubkey,
    pub derivation_path_hash: [u8; 32],
    pub sighash_to_sign: [u8; 32],
    pub deadline_slot: u64,
    pub expired_slot: u64,
}

#[event]
pub struct VaultPaused {
    pub vault: Pubkey,
    pub paused_reason: PauseReason,
    pub paused_slot: u64,
}

#[event]
pub struct VaultUnpaused {
    pub vault: Pubkey,
    pub unpaused_slot: u64,
}

#[event]
pub struct RotationBegun {
    pub vault: Pubkey,
    pub asset: AssetId,
    pub epoch: u32,
    pub next_epoch: u32,
    pub destination_address_hash: [u8; 32],
    pub rotation_drain_authority: Pubkey,
    pub begun_slot: u64,
}

#[event]
pub struct RotationFinalized {
    pub vault: Pubkey,
    pub asset: AssetId,
    pub epoch: u32,
    pub finalized_slot: u64,
}
