//! `complete_signing` — close out a Pending request with a 3-of-5 attestation
//! (spec §7.2, Invariants I1, I2, I4, I7).
//!
//! Validations are layered into this file across several commits:
//!  * I2 — status must be Pending (atomic dual-coordinator race winner).
//!  * Bitmask validation — exactly `k_sig` true entries; matching `Some()`.
//!  * I7 — signature canonicality per format.
//!  * Round-id binding — argument must equal the canonical formula.
//!  * I4 — canonical payload_hash matches every operator attestation.
//!  * I1 — Ed25519 sysvar instructions at positions n-3, n-2, n-1.
//!
//! This commit lands the skeleton + I2 status check only.

use anchor_lang::prelude::*;
use anchor_lang::solana_program::sysvar::instructions as sysvar_instructions;

use crate::errors::CausewayError;
use crate::sig_verification::{parse_canonical_der_low_s, parse_ed25519_instruction};
use crate::state::{
    CompletedSignature, RequestStatus, SignatureFormat, SigningRequest, Vault,
};

/// I7 — per-format signature canonicality.
///
/// All formats share the same 80-byte storage envelope (`signature_blob`)
/// with a declared `signature_len`. The trailing bytes after `signature_len`
/// must be zero so the on-chain bytes are reproducible from
/// `signature_blob[..signature_len]`.
pub fn validate_signature_canonicality(
    format: SignatureFormat,
    blob: &[u8; 80],
    len: u8,
) -> Result<()> {
    let len_usize = len as usize;
    if len_usize > 80 {
        return err!(CausewayError::InvalidSignatureLength);
    }
    // Padding must be zero across every format — see spec §7.2.
    if blob[len_usize..].iter().any(|&b| b != 0) {
        return err!(CausewayError::SignaturePaddingNotZero);
    }
    match format {
        SignatureFormat::Schnorr64 => {
            require!(len == 64, CausewayError::InvalidSignatureLength);
            // BIP-340 Schnorr signatures are inherently canonical
            // (the signing equation pins `s`); no low-S variant exists.
        }
        SignatureFormat::EcdsaDer => {
            require!(
                (70..=72).contains(&len),
                CausewayError::InvalidSignatureLength
            );
            parse_canonical_der_low_s(&blob[..len_usize])
                .map_err(|_| error!(CausewayError::EcdsaSignatureNotLowS))?;
        }
        SignatureFormat::EcdsaRecoverable65 => {
            require!(len == 65, CausewayError::InvalidSignatureLength);
            // bytes 0..32 = r, 32..64 = s, 64 = parity ∈ {0,1}.
            let mut s = [0u8; 32];
            s.copy_from_slice(&blob[32..64]);
            if !crate::sig_verification::is_low_s(&s) {
                return err!(CausewayError::EcdsaSignatureNotLowS);
            }
            let parity = blob[64];
            require!(
                parity == 0 || parity == 1,
                CausewayError::EcdsaInvalidRecoveryParity
            );
        }
    }
    Ok(())
}

/// Validate the 3-of-5 participating bitmask and the per-slot Ed25519
/// attestation envelope. The attestation array must be `Some(_)` exactly at
/// the bitmask's `true` positions.
pub fn validate_participating_bitmask(
    participating: &[bool; 5],
    attestations: &[Option<[u8; 64]>; 5],
    expected_count: u8,
) -> Result<()> {
    let count: u8 = participating.iter().filter(|b| **b).count() as u8;
    require!(
        count == expected_count,
        CausewayError::InvalidParticipatingBitmask
    );
    for i in 0..5 {
        if participating[i] != attestations[i].is_some() {
            return err!(CausewayError::OperatorAttestationMissingForBitmaskSlot);
        }
    }
    Ok(())
}

#[derive(Accounts)]
pub struct CompleteSigning<'info> {
    #[account(
        mut,
        constraint = signing_request.vault == vault.key(),
    )]
    pub signing_request: Account<'info, SigningRequest>,

    pub vault: Account<'info, Vault>,

    /// Sysvar account exposing the current transaction's instructions. Read
    /// in subsequent commits for I1 verification.
    /// CHECK: address-checked below; manual sysvar wiring.
    #[account(address = anchor_lang::solana_program::sysvar::instructions::ID)]
    pub instructions: AccountInfo<'info>,
}

#[allow(clippy::too_many_arguments)]
pub fn handler(
    ctx: Context<CompleteSigning>,
    participating_operators: [bool; 5],
    attempt_index: u8,
    round_id: [u8; 32],
    signature_format: SignatureFormat,
    signature_blob: [u8; 80],
    signature_len: u8,
    operator_attestations: [Option<[u8; 64]>; 5],
) -> Result<()> {
    // I2 — atomic status check. The dual-coordinator race is resolved here:
    // whichever transaction lands first flips Pending → Completed; the
    // second sees Completed and fails with this error.
    require!(
        ctx.accounts.signing_request.status == RequestStatus::Pending,
        CausewayError::RequestNotPending
    );

    // Bitmask + attestation envelope.
    validate_participating_bitmask(
        &participating_operators,
        &operator_attestations,
        ctx.accounts.vault.k_sig,
    )?;

    // attempt_index ceiling.
    require!(
        attempt_index <= crate::MAX_RETRIES,
        CausewayError::AttemptIndexOutOfRange
    );

    // I7 — signature canonicality.
    validate_signature_canonicality(signature_format, &signature_blob, signature_len)?;

    // I1 — locate the three Ed25519 verification instructions immediately
    // preceding `complete_signing` in this transaction. Reading the
    // instructions sysvar guarantees that the runtime executed those
    // instructions successfully (otherwise the transaction would have
    // aborted before reaching us), so we treat the parsed pubkey/message/
    // signature triple as authoritative for the I4 check below.
    let ix_sysvar = &ctx.accounts.instructions;
    let n = sysvar_instructions::load_current_index_checked(ix_sysvar)? as i64;
    require!(n >= 3, CausewayError::Ed25519InstructionsMisplaced);

    // The 3 selected operators in ascending index order. attestations[i]
    // is Some(_) for those positions and None otherwise.
    let mut selected_indices: [usize; 3] = [0; 3];
    let mut k = 0usize;
    for (i, &b) in participating_operators.iter().enumerate() {
        if b {
            if k < 3 {
                selected_indices[k] = i;
            }
            k += 1;
        }
    }

    for j in 0..3 {
        let position = (n - 3 + j as i64) as usize;
        let ix = sysvar_instructions::load_instruction_at_checked(position, ix_sysvar)?;
        require_keys_eq!(
            ix.program_id,
            anchor_lang::solana_program::ed25519_program::ID,
            CausewayError::Ed25519InstructionsMisplaced,
        );
        let view = parse_ed25519_instruction(&ix.data)
            .map_err(|_| error!(CausewayError::Ed25519InstructionsMisplaced))?;
        let expected_signer = ctx.accounts.vault.operator_set[selected_indices[j]];
        require!(
            view.pubkey == expected_signer.as_ref(),
            CausewayError::OperatorPubkeyMismatch
        );
        // The message-equals-payload-hash check lands in the next commit
        // alongside the canonical payload_hash construction.
        let _ = view.message;
        let _ = view.signature;
    }

    // Subsequent commits layer in:
    //   * bitmask validation
    //   * attempt-index + TTL
    //   * signature canonicality
    //   * round_id binding
    //   * payload_hash + Ed25519 sysvar verification
    //   * state mutation + RequestCompleted event

    // For now stamp just enough to keep the account well-formed during the
    // incremental build-out. The state transition lands once the
    // verification pipeline is complete.
    let _ = (
        participating_operators,
        attempt_index,
        round_id,
        signature_format,
        signature_blob,
        signature_len,
        operator_attestations,
    );

    Ok(())
}

/// Helper used by future commits — assemble a populated `CompletedSignature`
/// once all checks pass.
#[allow(dead_code)]
fn build_completed_signature(
    signature_format: SignatureFormat,
    signature_blob: [u8; 80],
    signature_len: u8,
    attempt_index: u8,
    round_id: [u8; 32],
    operator_attestations: [Option<[u8; 64]>; 5],
) -> CompletedSignature {
    CompletedSignature {
        signature_format,
        signature_blob,
        signature_len,
        attempt_index,
        round_id,
        operator_attestations,
    }
}
