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

use crate::derivation_path::{compute_payload_hash, compute_round_id, CompletePayloadInputs};
use crate::errors::CausewayError;
use crate::events::RequestCompleted;
use crate::sig_verification::{
    parse_canonical_der_low_s, parse_ed25519_instruction, parse_secp256k1_instruction,
};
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
        SignatureFormat::RedJubjub64 | SignatureFormat::RedPallas64 => {
            // FROST-RedJubjub (Sapling) and FROST-RedPallas (Orchard)
            // spend-auth signatures: 64 bytes, inherently canonical.
            // R must be a non-identity point on the prime-order
            // subgroup; both Jubjub and Pallas encode the identity
            // as 32 zero bytes, so this single check suffices.
            require!(len == 64, CausewayError::InvalidSignatureLength);
            require!(
                crate::sig_verification::is_valid_reddsa64(&blob[..len_usize]),
                CausewayError::InvalidSignatureLength
            );
        }
    }
    Ok(())
}

/// Validate the 3-of-5 participating bitmask and the per-slot Ed25519
/// attestation envelope. The attestation array must be `Some(_)` exactly at
/// the bitmask's `true` positions.
pub fn validate_participating_bitmask(
    participating: &[bool; 7],
    attestations: &[Option<[u8; 64]>; 7],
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
    participating_operators: [bool; 7],
    attempt_index: u8,
    round_id: [u8; 32],
    signature_format: SignatureFormat,
    signature_blob: [u8; 80],
    signature_len: u8,
) -> Result<()> {
    // I2 — atomic status check. The dual-coordinator race is resolved here:
    // whichever transaction lands first flips Pending → Completed; the
    // second sees Completed and fails with this error.
    require!(
        ctx.accounts.signing_request.status == RequestStatus::Pending,
        CausewayError::RequestNotPending
    );

    // Bitmask cardinality check (k_sig of 7).
    let count: u8 = participating_operators.iter().filter(|b| **b).count() as u8;
    require!(
        count == ctx.accounts.vault.k_sig,
        CausewayError::InvalidParticipatingBitmask
    );

    // attempt_index ceiling.
    require!(
        attempt_index <= crate::MAX_RETRIES,
        CausewayError::AttemptIndexOutOfRange
    );

    // I7 — signature canonicality.
    validate_signature_canonicality(signature_format, &signature_blob, signature_len)?;

    // round_id binding — argument MUST equal the canonical formula over the
    // (request, attempt, bitmask, sighash, path-hash) tuple.
    let req_pda_bytes = ctx.accounts.signing_request.key().to_bytes();
    let expected_round_id = compute_round_id(
        &req_pda_bytes,
        attempt_index,
        &participating_operators,
        &ctx.accounts.signing_request.sighash_to_sign,
        &ctx.accounts.signing_request.derivation_path_hash,
    );
    require!(
        expected_round_id == round_id,
        CausewayError::RoundIdMismatch
    );

    // I4 — canonical payload_hash construction. Every operator's Ed25519
    // attestation MUST sign exactly this hash.
    let zero_dest = [0u8; 32];
    let dest_for_hash = ctx
        .accounts
        .signing_request
        .destination_address_hash
        .unwrap_or(zero_dest);
    let vault_bytes = ctx.accounts.vault.key().to_bytes();
    let tenant_bytes = ctx.accounts.signing_request.tenant.to_bytes();
    let payload_hash = compute_payload_hash(&CompletePayloadInputs {
        signing_request_pda: &req_pda_bytes,
        vault: &vault_bytes,
        tenant: &tenant_bytes,
        derivation_path_hash: &ctx.accounts.signing_request.derivation_path_hash,
        sighash_kind: ctx.accounts.signing_request.sighash_kind as u8,
        sighash_to_sign: &ctx.accounts.signing_request.sighash_to_sign,
        signature_format: signature_format as u8,
        attempt_index,
        participating: &participating_operators,
        round_id: &round_id,
        is_rotation_drain: ctx.accounts.signing_request.is_rotation_drain,
        destination_address_hash: &dest_for_hash,
        signature_blob: &signature_blob[..signature_len as usize],
    });

    // I1 — `k_sig` Ed25519 verification instructions in positions
    // n-k_sig, n-k_sig+1, …, n-1 must (a) be Ed25519Program, (b) be
    // signed by the selected operators in ascending index order, (c)
    // carry our payload_hash as their message, (d) match
    // operator_attestations[i]. With M1 frozen at 5-of-7, k_sig is
    // always 5 — but we read it from the vault for forward-compat.
    let k_sig = ctx.accounts.vault.k_sig as usize;
    let ix_sysvar = &ctx.accounts.instructions;
    let n = sysvar_instructions::load_current_index_checked(ix_sysvar)? as i64;
    require!(n >= k_sig as i64, CausewayError::Ed25519InstructionsMisplaced);

    // Ascending-index list of selected operators. Up to N_OP entries; we
    // only fill the first k_sig.
    let mut selected_indices = [0usize; crate::state::N_OP];
    let mut k = 0usize;
    for (i, &b) in participating_operators.iter().enumerate() {
        if b {
            if k < k_sig {
                selected_indices[k] = i;
            }
            k += 1;
        }
    }

    // Gather attestations from the sysvar walk. Two flavours:
    //
    //   * BTC (Schnorr64): the ed25519_program precompile is in the
    //     n-k_sig..n positions, each carrying a 32-byte operator
    //     identity pubkey + 64-byte signature over the canonical I4
    //     payload_hash. Operator identity bytes match
    //     `vault.operator_set[selected_indices[j]]`.
    //
    //   * ETH (EcdsaRecoverable65) AND ZEC-T (EcdsaDer): the
    //     secp256k1_program precompile is in those positions, each
    //     carrying a 20-byte operator identity address + 65-byte
    //     recoverable ECDSA over keccak256(payload_hash). The 20-byte
    //     address matches the low 20 bytes of
    //     `vault.operator_set[selected_indices[j]]` (we pack
    //     keccak-derived 20-byte identity addresses into the low
    //     bytes of the 32-byte Pubkey slot — see
    //     Vault::eth_operator_address). The on-chain check is
    //     identical for ETH and ZEC at this layer; the *aggregate*
    //     signature stored in `signature_blob` is what differs (65
    //     bytes for ETH, 70-72 DER for ZEC), but per-operator
    //     attestations always use recoverable ECDSA over
    //     keccak(payload_hash).
    //
    // The operator-side I4 attestation signing already produced the
    // right (sig, pubkey/eth_addr) pair for whichever asset this
    // vault holds; the precompile validates the cryptographic part
    // and we cross-check the bound identity here.
    let mut operator_attestations: [Option<[u8; 64]>; 7] = [None; 7];
    let is_secp_attestation_path = matches!(
        signature_format,
        SignatureFormat::EcdsaRecoverable65 | SignatureFormat::EcdsaDer,
    );
    for j in 0..k_sig {
        let position = (n - k_sig as i64 + j as i64) as usize;
        let ix = sysvar_instructions::load_instruction_at_checked(position, ix_sysvar)?;
        let sig_bytes;
        if is_secp_attestation_path {
            require_keys_eq!(
                ix.program_id,
                anchor_lang::solana_program::secp256k1_program::ID,
                CausewayError::Ed25519InstructionsMisplaced,
            );
            let view = parse_secp256k1_instruction(&ix.data)
                .map_err(|_| error!(CausewayError::Ed25519InstructionsMisplaced))?;
            // Compare against the low 20 bytes of operator_set[i].
            let expected = ctx.accounts.vault.eth_operator_address(selected_indices[j]);
            require!(
                view.eth_address == expected.as_ref(),
                CausewayError::OperatorPubkeyMismatch
            );
            // ETH/ZEC operator-side I4 signs over keccak256(payload_hash).
            // The secp256k1 precompile keccak256-hashes the message
            // bytes attached to this ix BEFORE verifying ECDSA
            // (libsecp256k1 expects a 32-byte digest), so the message
            // we attach has to be the raw `payload_hash` — the
            // precompile then computes keccak(payload_hash) and
            // verifies the operator's sig over that. If we passed the
            // pre-keccak value here, the precompile would double-hash.
            require!(
                view.message == payload_hash.as_ref(),
                CausewayError::AttestationPayloadMismatch
            );
            sig_bytes = view.signature;
        } else {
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
            require!(
                view.message == payload_hash.as_ref(),
                CausewayError::AttestationPayloadMismatch
            );
            sig_bytes = view.signature;
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(sig_bytes);
        operator_attestations[selected_indices[j]] = Some(sig_arr);
    }

    // All checks passed — flip Pending → Completed atomically.
    let completed_slot = Clock::get()?.slot;
    let request_pda = ctx.accounts.signing_request.key();
    let vault_pda = ctx.accounts.vault.key();
    let req = &mut ctx.accounts.signing_request;
    req.status = RequestStatus::Completed;
    req.participating_operators = participating_operators;
    req.completed_slot = Some(completed_slot);
    req.completed_signature = Some(build_completed_signature(
        signature_format,
        signature_blob,
        signature_len,
        attempt_index,
        round_id,
        operator_attestations,
    ));

    emit!(RequestCompleted {
        signing_request: request_pda,
        vault: vault_pda,
        attempt_index,
        participating_operators,
        signature_format,
        signature_blob,
        signature_len,
        completed_slot,
    });

    // Subsequent commits layer in:
    //   * bitmask validation
    //   * attempt-index + TTL
    //   * signature canonicality
    //   * round_id binding
    //   * payload_hash + Ed25519 sysvar verification
    //   * state mutation + RequestCompleted event

    Ok(())
}

/// Assemble a populated `CompletedSignature` once all checks pass.
fn build_completed_signature(
    signature_format: SignatureFormat,
    signature_blob: [u8; 80],
    signature_len: u8,
    attempt_index: u8,
    round_id: [u8; 32],
    operator_attestations: [Option<[u8; 64]>; 7],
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
