//! On-chain validation that runs before the operator participates in a
//! round.
//!
//! Spec §8.2 — every field the coordinator hands us must match what's
//! actually on-chain. The operator RPC-fetches the `SigningRequest`
//! account at the supplied PDA and runs the predicate below; mismatches
//! return `OnChainMismatch` to the coordinator.
//!
//! The fetch itself lives in `rpc.rs` (lands later); this module is the
//! pure-logic predicate so it can be unit-tested without a live RPC.

use crate::round::RoundId;

/// Subset of fields the operator pulls from the on-chain
/// `SigningRequest` account. Mirrored here so the predicate is decoupled
/// from anchor's own struct (which lives in a different crate that
/// transitively conflicts with our zeroize pin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnChainRequestSnapshot {
    pub status_pending: bool,
    pub vault: [u8; 32],
    pub tenant: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub sighash_to_sign: [u8; 32],
    pub sighash_kind: u8,
    pub deadline_slot: u64,
    pub is_rotation_drain: bool,
}

/// The `BeginSigningRound` request payload the operator validates.
#[derive(Debug, Clone)]
pub struct BeginSigningParams<'a> {
    pub round_id: &'a RoundId,
    pub attempt_index: u8,
    pub signing_request_pda: &'a [u8; 32],
    pub sighash_to_sign: &'a [u8; 32],
    pub derivation_path_hash: &'a [u8; 32],
    pub sighash_kind: u8,
    pub current_slot: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnChainCheckError {
    NotPending,
    DerivationPathHashMismatch,
    SighashMismatch,
    SighashKindMismatch,
    DeadlineExpired,
    AttemptIndexAboveCeiling,
}

impl std::fmt::Display for OnChainCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            OnChainCheckError::NotPending => "on-chain request is not Pending",
            OnChainCheckError::DerivationPathHashMismatch => "derivation_path_hash diverges",
            OnChainCheckError::SighashMismatch => "sighash_to_sign diverges",
            OnChainCheckError::SighashKindMismatch => "sighash_kind diverges",
            OnChainCheckError::DeadlineExpired => "request deadline has passed",
            OnChainCheckError::AttemptIndexAboveCeiling => {
                "attempt_index above MAX_RETRIES (=3)"
            }
        };
        write!(f, "{label}")
    }
}

impl std::error::Error for OnChainCheckError {}

/// Validate a `BeginSigningRound` payload against the on-chain snapshot.
///
/// Returns `Ok(())` only when every cross-checked field agrees and the
/// request is still in a state where signing makes sense. Any mismatch
/// is a structural error; the coordinator should drop the dispatch and
/// recompute from a fresh fetch.
pub fn validate_against_chain(
    params: &BeginSigningParams<'_>,
    snapshot: &OnChainRequestSnapshot,
) -> Result<(), OnChainCheckError> {
    if !snapshot.status_pending {
        return Err(OnChainCheckError::NotPending);
    }
    if snapshot.derivation_path_hash != *params.derivation_path_hash {
        return Err(OnChainCheckError::DerivationPathHashMismatch);
    }
    if snapshot.sighash_to_sign != *params.sighash_to_sign {
        return Err(OnChainCheckError::SighashMismatch);
    }
    if snapshot.sighash_kind != params.sighash_kind {
        return Err(OnChainCheckError::SighashKindMismatch);
    }
    if snapshot.deadline_slot <= params.current_slot {
        return Err(OnChainCheckError::DeadlineExpired);
    }
    // Attempt-index ceiling is part of `complete_signing`'s on-chain
    // check too; we enforce it client-side so the operator doesn't
    // burn nonces on a doomed attempt.
    const MAX_RETRIES: u8 = 3;
    if params.attempt_index > MAX_RETRIES {
        return Err(OnChainCheckError::AttemptIndexAboveCeiling);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> OnChainRequestSnapshot {
        OnChainRequestSnapshot {
            status_pending: true,
            vault: [0x11u8; 32],
            tenant: [0x22u8; 32],
            derivation_path_hash: [0x33u8; 32],
            sighash_to_sign: [0x44u8; 32],
            sighash_kind: 0, // BtcTaprootKeySpend
            deadline_slot: 5_000,
            is_rotation_drain: false,
        }
    }

    fn params<'a>(
        rid: &'a RoundId,
        pda: &'a [u8; 32],
        sighash: &'a [u8; 32],
        path_hash: &'a [u8; 32],
    ) -> BeginSigningParams<'a> {
        BeginSigningParams {
            round_id: rid,
            attempt_index: 0,
            signing_request_pda: pda,
            sighash_to_sign: sighash,
            derivation_path_hash: path_hash,
            sighash_kind: 0,
            current_slot: 100,
        }
    }

    #[test]
    fn happy_path_validates() {
        let snap = snapshot();
        let rid = [0u8; 32];
        let pda = [0u8; 32];
        let p = params(&rid, &pda, &snap.sighash_to_sign, &snap.derivation_path_hash);
        validate_against_chain(&p, &snap).expect("happy path");
    }

    #[test]
    fn rejects_when_status_not_pending() {
        let mut snap = snapshot();
        snap.status_pending = false;
        let rid = [0u8; 32];
        let pda = [0u8; 32];
        let p = params(&rid, &pda, &snap.sighash_to_sign, &snap.derivation_path_hash);
        assert_eq!(
            validate_against_chain(&p, &snap).unwrap_err(),
            OnChainCheckError::NotPending
        );
    }

    #[test]
    fn rejects_path_hash_mismatch() {
        let snap = snapshot();
        let rid = [0u8; 32];
        let pda = [0u8; 32];
        let bad_path = [0xFFu8; 32];
        let p = params(&rid, &pda, &snap.sighash_to_sign, &bad_path);
        assert_eq!(
            validate_against_chain(&p, &snap).unwrap_err(),
            OnChainCheckError::DerivationPathHashMismatch
        );
    }

    #[test]
    fn rejects_sighash_mismatch() {
        let snap = snapshot();
        let rid = [0u8; 32];
        let pda = [0u8; 32];
        let bad_sighash = [0xFFu8; 32];
        let p = params(&rid, &pda, &bad_sighash, &snap.derivation_path_hash);
        assert_eq!(
            validate_against_chain(&p, &snap).unwrap_err(),
            OnChainCheckError::SighashMismatch
        );
    }

    #[test]
    fn rejects_sighash_kind_mismatch() {
        let mut snap = snapshot();
        snap.sighash_kind = 4; // ZecTransparentZip244
        let rid = [0u8; 32];
        let pda = [0u8; 32];
        let p = params(&rid, &pda, &snap.sighash_to_sign, &snap.derivation_path_hash);
        // params.sighash_kind defaults to 0 (BTC) — mismatch.
        assert_eq!(
            validate_against_chain(&p, &snap).unwrap_err(),
            OnChainCheckError::SighashKindMismatch
        );
    }

    #[test]
    fn rejects_expired_deadline() {
        let mut snap = snapshot();
        snap.deadline_slot = 100; // == current_slot
        let rid = [0u8; 32];
        let pda = [0u8; 32];
        let p = params(&rid, &pda, &snap.sighash_to_sign, &snap.derivation_path_hash);
        assert_eq!(
            validate_against_chain(&p, &snap).unwrap_err(),
            OnChainCheckError::DeadlineExpired
        );
    }

    #[test]
    fn rejects_attempt_index_above_ceiling() {
        let snap = snapshot();
        let rid = [0u8; 32];
        let pda = [0u8; 32];
        let mut p = params(&rid, &pda, &snap.sighash_to_sign, &snap.derivation_path_hash);
        p.attempt_index = 4;
        assert_eq!(
            validate_against_chain(&p, &snap).unwrap_err(),
            OnChainCheckError::AttemptIndexAboveCeiling
        );
    }
}
