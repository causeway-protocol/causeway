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

/// M1 freeze: every vault is exactly 5-of-7.
///
/// Tolerates 2 simultaneously-offline operators while still requiring 5
/// honest signatures, and tolerates a single byzantine operator without
/// loss of safety (k > n/2 + f/2 for f=1). Loosened in M5+ (spec §5.3).
pub const M1_K_SIG: u8 = 5;
pub const M1_N_OP: u8 = 7;

/// Maximum lifetime of a `SigningRequest` in Solana slots (~30 minutes at
/// 400ms/slot). The deadline window is also bounded below by the current
/// slot — see I5 in spec §7.2.
pub const MAX_REQUEST_TTL_SLOTS: u64 = 4500;

/// Maximum value of `attempt_index` accepted by `complete_signing` (spec §8.1).
/// 0..=3 = up to four attempts per signing request.
pub const MAX_RETRIES: u8 = 3;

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
        operator_set: [Pubkey; 7],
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

    pub fn expire_request(ctx: Context<ExpireRequest>) -> Result<()> {
        instructions::expire_request::handler(ctx)
    }

    pub fn begin_rotation(
        ctx: Context<BeginRotation>,
        next_epoch: u32,
        destination_address_hash: [u8; 32],
    ) -> Result<()> {
        instructions::begin_rotation::handler(ctx, next_epoch, destination_address_hash)
    }

    pub fn finalize_rotation(ctx: Context<FinalizeRotation>) -> Result<()> {
        instructions::finalize_rotation::handler(ctx)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_signing(
        ctx: Context<CompleteSigning>,
        participating_operators: [bool; 7],
        attempt_index: u8,
        round_id: [u8; 32],
        signature_format: state::SignatureFormat,
        signature_blob: [u8; 80],
        signature_len: u8,
        operator_attestations: [Option<[u8; 64]>; 7],
    ) -> Result<()> {
        instructions::complete_signing::handler(
            ctx,
            participating_operators,
            attempt_index,
            round_id,
            signature_format,
            signature_blob,
            signature_len,
            operator_attestations,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request_signing(
        ctx: Context<RequestSigning>,
        request_id: [u8; 32],
        derivation_path_hash_arg: [u8; 32],
        derivation_path: Vec<Vec<u8>>,
        sighash_to_sign: [u8; 32],
        sighash_kind: state::SighashKind,
        deadline_slot: u64,
        is_rotation_drain: bool,
        destination_address_hash: Option<[u8; 32]>,
    ) -> Result<()> {
        instructions::request_signing::handler(
            ctx,
            request_id,
            derivation_path_hash_arg,
            derivation_path,
            sighash_to_sign,
            sighash_kind,
            deadline_slot,
            is_rotation_drain,
            destination_address_hash,
        )
    }
}
