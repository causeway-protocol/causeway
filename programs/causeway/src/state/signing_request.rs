//! `SigningRequest` account (spec §7.1).
//!
//! One per (vault, tenant, derivation_path, request_id). Lifecycle:
//!   * `request_signing` creates with `status = Pending`.
//!   * `complete_signing` transitions to `Completed` and stamps the signature.
//!   * `expire_request` transitions a stale `Pending` to `Failed` and closes
//!     the account (rent refund to the original payer).
//!
//! The derivation path is stored canonically (zero-padded to 133 bytes) so
//! every reader — operator, coordinator, indexer — sees the same bytes that
//! were hashed into `derivation_path_hash`.

use anchor_lang::prelude::*;

use super::types::{RequestStatus, SighashKind, SignatureFormat};

pub const SIGNING_REQUEST_SEED: &[u8] = b"causeway:signing-request:v1";

/// Maximum length of the canonical derivation-path encoding.
///
/// Encoding (spec §6.5):
///   `len_u8 || (len_seg_u8 || seg_bytes)*`
/// with at most 4 segments and 32 bytes per segment, so:
///   1 (count) + 4 * (1 (seg-len) + 32 (seg)) = 133 bytes.
pub const DERIVATION_PATH_MAX_LEN: usize = 133;

/// Hard cap on segment count — every Path A/B/C tenant must fit.
pub const DERIVATION_PATH_MAX_SEGMENTS: usize = 4;
pub const DERIVATION_PATH_MAX_SEGMENT_LEN: usize = 32;

/// Operator-set size mirrored from `Vault::N_OP`. Mirrored rather than imported
/// to keep `signing_request` independent of vault layout for IDL clarity.
pub const PARTICIPATING_OPERATORS_LEN: usize = 5;

/// Final aggregated signature, populated by `complete_signing`.
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, Debug)]
pub struct CompletedSignature {
    pub signature_format: SignatureFormat,
    pub signature_blob: [u8; 80],
    pub signature_len: u8,
    pub attempt_index: u8,
    pub round_id: [u8; 32],
    /// Per-operator Ed25519 attestations as gathered by the coordinator. The
    /// `Option`-ness encodes which 3 of 5 operators contributed; positions
    /// where the bitmask is `false` are `None`.
    pub operator_attestations: [Option<[u8; 64]>; PARTICIPATING_OPERATORS_LEN],
}

#[account]
#[derive(InitSpace)]
pub struct SigningRequest {
    pub bump: u8,
    pub vault: Pubkey,
    pub tenant: Pubkey,
    /// Caller-supplied uniqueness nonce, included in the PDA seeds.
    pub request_id: [u8; 32],

    /// SHA-256 of the canonical derivation-path encoding. Used in the I3 PDA
    /// derivation and as the binding input to `round_id` / `payload_hash`.
    pub derivation_path_hash: [u8; 32],
    /// Canonical encoding zero-padded to 133 bytes. The actual length lives
    /// in `derivation_path_len` so off-chain readers can recover the path.
    pub derivation_path_blob: [u8; DERIVATION_PATH_MAX_LEN],
    pub derivation_path_len: u8,

    pub sighash_to_sign: [u8; 32],
    pub sighash_kind: SighashKind,

    pub deadline_slot: u64,
    pub created_slot: u64,
    pub completed_slot: Option<u64>,

    /// Drain-mode flag (spec §7.6). Only meaningful when `vault.status` is
    /// `Rotating`; validated in `request_signing`.
    pub is_rotation_drain: bool,
    pub destination_address_hash: Option<[u8; 32]>,

    pub status: RequestStatus,
    /// 3-of-5 bitmask, populated at completion. All-false at creation.
    pub participating_operators: [bool; PARTICIPATING_OPERATORS_LEN],

    pub completed_signature: Option<CompletedSignature>,

    /// Original rent payer; preserved so `expire_request` can refund the
    /// correct account regardless of who calls it.
    pub rent_payer: Pubkey,
}
