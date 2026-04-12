//! Causeway program error codes.
//!
//! Every rejection path in an instruction must surface a named variant here;
//! raw `require!` without a custom error is forbidden by the program's
//! coding standards (see ticket CWY-001 notes).

use anchor_lang::prelude::*;

#[error_code]
pub enum CausewayError {
    // ---- ProtocolConfig (CWY-001) ----
    #[msg("ProtocolConfig has already been initialized")]
    ProtocolConfigAlreadyInitialized,
    #[msg("Caller is not the recorded governance authority")]
    UnauthorizedGovernanceSigner,
    #[msg("Caller is not the recorded emergency-pause authority")]
    UnauthorizedPauseSigner,
    #[msg("Caller is not the recorded upgrade authority")]
    UnauthorizedUpgradeSigner,

    // ---- Vault initialization (CWY-001 / I9) ----
    #[msg("Operator pubkeys must be pairwise distinct")]
    OperatorPubkeyDuplicate,
    #[msg("Threshold parameters violate the M1 freeze (k_sig=3, n_op=5)")]
    InvalidThresholdParameters,
    #[msg("Threshold pubkey must be a valid 33-byte compressed secp256k1 point")]
    InvalidThresholdPubkey,
    #[msg("BTC vaults must use PathAStateless derivation mode")]
    BtcRequiresPathA,
    #[msg("Prior-epoch vault account is required for epoch >= 2")]
    PriorEpochVaultMissing,
    #[msg("Prior-epoch vault must be Paused before initializing the next epoch")]
    PriorEpochVaultNotPaused,

    // ---- Pause / unpause (CWY-006) ----
    #[msg("Vault must be Active to pause via this instruction")]
    VaultNotActive,
    #[msg("Pause reason must be EmergencyPause or GovernanceHalt")]
    InvalidPauseReason,
    #[msg("Vault is not currently paused")]
    VaultNotPaused,
    #[msg("Vault has been permanently retired by rotation and cannot be unpaused")]
    VaultPermanentlyRetired,

    // ---- Derivation path canonicalization (CWY-002) ----
    #[msg("Derivation path exceeds the M1 segment count limit (max 4)")]
    DerivationPathTooLong,
    #[msg("Derivation path segment exceeds 32 bytes")]
    DerivationPathSegmentTooLong,

    // ---- request_signing — I3 (tenant authority) ----
    #[msg("Tenant authority PDA does not match the canonical derivation")]
    TenantAuthorityMismatch,
    #[msg("Tenant program account is not executable")]
    TenantProgramNotExecutable,
    #[msg("Derivation path hash argument does not match the supplied path")]
    DerivationPathHashMismatch,

    // ---- request_signing — I5 (deadline window) ----
    #[msg("Deadline slot has already passed")]
    DeadlineExpired,
    #[msg("Deadline slot exceeds the maximum request TTL")]
    DeadlineTooFar,

    // ---- request_signing — I6 (vault status × drain matrix) ----
    #[msg("Vault is paused; no signing requests accepted")]
    VaultPaused,
    #[msg("Rotation-drain flag is only valid against a Rotating vault")]
    RotationDrainOnActiveVault,
    #[msg("Active and Paused vaults require is_rotation_drain=false and no destination hash")]
    NonDrainRequestRequiresNoDestination,
    #[msg("Drain destination hash does not match the rotation commitment")]
    DrainDestinationMismatch,
    #[msg("Rotation drain may only be initiated by the committed authority program")]
    DrainAuthorityMismatch,
    #[msg("Rotating vault only accepts is_rotation_drain=true requests")]
    RotationDrainOnlyOnRotatingVault,

    // ---- request_signing — I7/I8 (sighash compatibility) ----
    #[msg("Sighash kind is incompatible with this vault's asset")]
    SighashKindIncompatible,

    // ---- complete_signing (CWY-003) ----
    #[msg("Signing request is not in Pending state")]
    RequestNotPending,
    #[msg("Bitmask must select exactly k_sig participating operators")]
    InvalidParticipatingBitmask,
    #[msg("Operator attestation slot does not match the bitmask")]
    OperatorAttestationMissingForBitmaskSlot,
    #[msg("attempt_index exceeds MAX_RETRIES")]
    AttemptIndexOutOfRange,
    #[msg("round_id does not match the canonical formula")]
    RoundIdMismatch,
    #[msg("Ed25519 verification instructions are not in positions n-3, n-2, n-1")]
    Ed25519InstructionsMisplaced,
    #[msg("Ed25519 instruction signer pubkey does not match operator set entry")]
    OperatorPubkeyMismatch,
    #[msg("Ed25519 instruction message does not match canonical payload_hash")]
    AttestationPayloadMismatch,
    #[msg("ECDSA signature is not in low-S canonical form")]
    EcdsaSignatureNotLowS,
    #[msg("ECDSA recoverable parity byte must be 0 or 1")]
    EcdsaInvalidRecoveryParity,
    #[msg("Signature padding bytes after signature_len must be zero")]
    SignaturePaddingNotZero,
    #[msg("Signature length is invalid for the declared signature format")]
    InvalidSignatureLength,

    // ---- expire_request (CWY-004) ----
    #[msg("Signing request deadline has not yet been reached")]
    DeadlineNotReached,
    #[msg("Closing destination must equal the original rent payer")]
    RentRefundDestinationMismatch,

    // ---- begin_rotation / finalize_rotation (CWY-007 / CWY-008) ----
    #[msg("Rotation drain authority must be a Solana program account")]
    RotationDrainAuthorityMustBeProgram,
    #[msg("Vault is already in the Rotating state")]
    VaultAlreadyRotating,
    #[msg("next_epoch must equal vault.epoch + 1")]
    RotationEpochMismatch,
    #[msg("Vault must be in the Rotating state for this instruction")]
    VaultNotRotating,
}
