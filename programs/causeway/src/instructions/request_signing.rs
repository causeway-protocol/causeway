//! `request_signing` — tenant-authorised threshold-signing request (spec §7.2).
//!
//! Validations are layered into this file across several commits:
//! * I3: tenant authority PDA verification.
//! * I5: deadline window.
//! * I6: vault status × `is_rotation_drain` matrix.
//! * I7: sighash kind well-formedness.
//! * I8: asset/sighash compatibility.
//!
//! The skeleton in this commit just establishes account topology and PDA
//! seeds so subsequent commits can layer in checks against a stable scaffold.

use anchor_lang::prelude::*;

use crate::derivation_path::{canonicalize_derivation_path, derivation_path_hash};
use crate::errors::CausewayError;
use crate::events::RequestCreated;
use crate::state::{
    AssetId, SighashKind, SigningRequest, Vault, VaultStatus, SIGNING_REQUEST_LEN,
    SIGNING_REQUEST_SEED,
};
use crate::MAX_REQUEST_TTL_SLOTS;

/// I8 — per-asset compatibility table for `SighashKind`.
///
/// Exported as a `const` slice so the off-chain SDK can mirror it as JSON
/// fixtures and tests can iterate the matrix directly. Adding a new asset
/// or sighash kind requires updating exactly this table.
pub const SIGHASH_COMPAT_TABLE: &[(AssetId, SighashKind)] = &[
    (AssetId::Btc, SighashKind::BtcTaprootKeySpend),
    (AssetId::Btc, SighashKind::BtcSegwitV0),
    (AssetId::Eth, SighashKind::EthLegacy),
    (AssetId::Eth, SighashKind::EthEip1559),
    (AssetId::ZecT, SighashKind::ZecTransparentZip244),
    (AssetId::Sapling, SighashKind::SaplingSpendAuth),
    (AssetId::Orchard, SighashKind::OrchardSpendAuth),
];

pub fn is_sighash_compatible(asset: AssetId, kind: SighashKind) -> bool {
    SIGHASH_COMPAT_TABLE
        .iter()
        .any(|&(a, k)| a == asset && k == kind)
}

/// Lightweight snapshot of vault fields read by validation. Decoupled from
/// the on-chain Account so unit tests can drive the predicate directly.
#[derive(Clone, Copy, Debug)]
pub struct VaultSnapshotForRequest {
    pub asset: AssetId,
    pub status: VaultStatus,
    pub rotation_drain_destination: Option<[u8; 32]>,
    pub rotation_drain_authority: Option<Pubkey>,
}

/// I5 — deadline window. `current_slot` and `deadline_slot` are explicit so
/// callers can simulate.
pub fn validate_deadline(current_slot: u64, deadline_slot: u64) -> Result<()> {
    require!(deadline_slot > current_slot, CausewayError::DeadlineExpired);
    require!(
        deadline_slot - current_slot <= MAX_REQUEST_TTL_SLOTS,
        CausewayError::DeadlineTooFar
    );
    Ok(())
}

/// I6 — vault status × `is_rotation_drain` matrix.
pub fn validate_vault_status_for_request(
    vault: &VaultSnapshotForRequest,
    tenant_program_id: Pubkey,
    is_rotation_drain: bool,
    destination_address_hash: Option<[u8; 32]>,
) -> Result<()> {
    match vault.status {
        VaultStatus::Active => {
            require!(
                !is_rotation_drain,
                CausewayError::RotationDrainOnActiveVault
            );
            require!(
                destination_address_hash.is_none(),
                CausewayError::NonDrainRequestRequiresNoDestination
            );
        }
        VaultStatus::Rotating => {
            require!(
                is_rotation_drain,
                CausewayError::RotationDrainOnlyOnRotatingVault
            );
            let committed_destination = vault
                .rotation_drain_destination
                .ok_or(CausewayError::RotationDrainOnlyOnRotatingVault)?;
            let supplied =
                destination_address_hash.ok_or(CausewayError::DrainDestinationMismatch)?;
            require!(
                supplied == committed_destination,
                CausewayError::DrainDestinationMismatch
            );
            let committed_authority = vault
                .rotation_drain_authority
                .ok_or(CausewayError::DrainAuthorityMismatch)?;
            require_keys_eq!(
                tenant_program_id,
                committed_authority,
                CausewayError::DrainAuthorityMismatch,
            );
        }
        VaultStatus::Paused => return err!(CausewayError::VaultPaused),
    }
    Ok(())
}

pub const TENANT_AUTHORITY_SEED: &[u8] = b"causeway:tenant-authority:v1";

#[derive(Accounts)]
#[instruction(request_id: [u8; 32], derivation_path_hash: [u8; 32])]
pub struct RequestSigning<'info> {
    #[account(
        init,
        payer = rent_payer,
        space = SIGNING_REQUEST_LEN,
        seeds = [
            SIGNING_REQUEST_SEED,
            vault.key().as_ref(),
            tenant_authority_pda.key().as_ref(),
            derivation_path_hash.as_ref(),
            request_id.as_ref(),
        ],
        bump,
    )]
    pub signing_request: Box<Account<'info, SigningRequest>>,

    pub vault: Box<Account<'info, Vault>>,

    /// Tenant program owning the authority PDA. Verified to be `executable`
    /// in the I3 check that lands alongside this scaffold.
    /// CHECK: only used as a key in PDA derivation; ownership/exec checks
    /// are explicit in the handler.
    pub tenant_program: AccountInfo<'info>,

    /// PDA derived from `[b"causeway:tenant-authority:v1", &[asset_id], path_hash]`
    /// under `tenant_program`. Must sign the instruction (CPI from the tenant).
    pub tenant_authority_pda: Signer<'info>,

    #[account(mut)]
    pub rent_payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

pub fn handler(
    ctx: Context<RequestSigning>,
    request_id: [u8; 32],
    derivation_path_hash_arg: [u8; 32],
    derivation_path: Vec<Vec<u8>>,
    sighash_to_sign: [u8; 32],
    sighash_kind: SighashKind,
    deadline_slot: u64,
    is_rotation_drain: bool,
    destination_address_hash: Option<[u8; 32]>,
) -> Result<()> {
    // Canonicalise the path inside the instruction. The argument-hash MUST
    // match — clients pass it explicitly so we can use it as a PDA seed
    // without re-computing the hash twice (once for the seed, once for the
    // bind into round_id).
    let canonical = canonicalize_derivation_path(&derivation_path)?;
    let hash_now = derivation_path_hash(&canonical);
    require!(
        hash_now == derivation_path_hash_arg,
        CausewayError::DerivationPathHashMismatch
    );

    // I5 — deadline window.
    let now = Clock::get()?.slot;
    validate_deadline(now, deadline_slot)?;

    // I8 — sighash kind ↔ asset compatibility.
    require!(
        is_sighash_compatible(ctx.accounts.vault.asset, sighash_kind),
        CausewayError::SighashKindIncompatible
    );

    // I6 — vault status × is_rotation_drain matrix.
    let vault_snapshot = VaultSnapshotForRequest {
        asset: ctx.accounts.vault.asset,
        status: ctx.accounts.vault.status,
        rotation_drain_destination: ctx
            .accounts
            .vault
            .rotation_drain_commit
            .as_ref()
            .map(|c| c.destination_address_hash),
        rotation_drain_authority: ctx
            .accounts
            .vault
            .rotation_drain_commit
            .as_ref()
            .map(|c| c.rotation_drain_authority),
    };
    validate_vault_status_for_request(
        &vault_snapshot,
        ctx.accounts.tenant_program.key(),
        is_rotation_drain,
        destination_address_hash,
    )?;

    // I3 — tenant authority PDA verification.
    require!(
        ctx.accounts.tenant_program.executable,
        CausewayError::TenantProgramNotExecutable
    );
    let asset_byte = ctx.accounts.vault.asset.as_byte();
    let (expected_pda, _bump) = Pubkey::find_program_address(
        &[TENANT_AUTHORITY_SEED, &[asset_byte], hash_now.as_ref()],
        ctx.accounts.tenant_program.key,
    );
    require_keys_eq!(
        ctx.accounts.tenant_authority_pda.key(),
        expected_pda,
        CausewayError::TenantAuthorityMismatch,
    );

    let req = &mut ctx.accounts.signing_request;
    req.bump = ctx.bumps.signing_request;
    req.vault = ctx.accounts.vault.key();
    req.tenant = ctx.accounts.tenant_program.key();
    req.request_id = request_id;
    req.derivation_path_hash = hash_now;
    req.derivation_path_blob = canonical.bytes;
    req.derivation_path_len = canonical.len;
    req.sighash_to_sign = sighash_to_sign;
    req.sighash_kind = sighash_kind;
    req.deadline_slot = deadline_slot;
    req.created_slot = now;
    req.is_rotation_drain = is_rotation_drain;
    req.destination_address_hash = destination_address_hash;
    req.status = crate::state::RequestStatus::Pending;
    // Explicit defaults: Anchor `init` zero-fills the account, but stamping
    // these fields makes the post-condition obvious to a reviewer and
    // protects against future struct-layout changes that might leave
    // garbage in the unset region.
    req.participating_operators = [false; 7];
    req.completed_signature = None;
    req.completed_slot = None;
    req.rent_payer = ctx.accounts.rent_payer.key();

    let signing_request_pda = ctx.accounts.signing_request.key();
    emit!(RequestCreated {
        signing_request: signing_request_pda,
        vault: ctx.accounts.vault.key(),
        tenant: ctx.accounts.tenant_program.key(),
        derivation_path_hash: hash_now,
        sighash_to_sign,
        sighash_kind,
        deadline_slot,
        is_rotation_drain,
        destination_address_hash,
    });

    Ok(())
}
