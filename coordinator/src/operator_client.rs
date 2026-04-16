//! tonic gRPC client for the operator's `OperatorSigning` service.
//!
//! Wraps the generated tonic client behind a small typed shim so the
//! rest of the coordinator doesn't deal with `tonic::Status` directly.
//!
//! Live network calls happen in `main.rs`; this module is unit-tested
//! against the request/response shapes.

use crate::dispatch::proto;
pub use proto::operator_signing_client::OperatorSigningClient;
pub use proto::{
    BeginSigningRoundOutcome, BeginSigningRoundRequest, BeginSigningRoundResponse, RoundId,
};

/// Coordinator-typed result of a `BeginSigningRound` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchOutcome {
    Accepted,
    RoundConflict {
        existing_round_id: [u8; 32],
        pre_commit_state: bool,
    },
    OnChainMismatch,
    BadAttemptIndex,
    /// Operator returned an unrecognised outcome code; coordinator
    /// treats this as a fatal protocol error.
    UnknownOutcome(i32),
}

/// Translate the tonic-generated response into the coordinator's typed
/// outcome.
pub fn classify_response(resp: &BeginSigningRoundResponse) -> DispatchOutcome {
    match resp.outcome {
        v if v == BeginSigningRoundOutcome::Accepted as i32 => DispatchOutcome::Accepted,
        v if v == BeginSigningRoundOutcome::RoundConflict as i32 => {
            let existing_bytes = resp
                .existing_round_id
                .as_ref()
                .map(|r| r.bytes.clone())
                .unwrap_or_default();
            let mut existing = [0u8; 32];
            if existing_bytes.len() == 32 {
                existing.copy_from_slice(&existing_bytes);
            }
            DispatchOutcome::RoundConflict {
                existing_round_id: existing,
                pre_commit_state: resp.pre_commit_state,
            }
        }
        v if v == BeginSigningRoundOutcome::OnChainMismatch as i32 => {
            DispatchOutcome::OnChainMismatch
        }
        v if v == BeginSigningRoundOutcome::BadAttemptIndex as i32 => {
            DispatchOutcome::BadAttemptIndex
        }
        v => DispatchOutcome::UnknownOutcome(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(outcome: BeginSigningRoundOutcome) -> BeginSigningRoundResponse {
        BeginSigningRoundResponse {
            outcome: outcome as i32,
            existing_round_id: None,
            pre_commit_state: false,
            my_round1_commitment: None,
        }
    }

    #[test]
    fn accepted_classifies_correctly() {
        assert_eq!(
            classify_response(&resp(BeginSigningRoundOutcome::Accepted)),
            DispatchOutcome::Accepted
        );
    }

    #[test]
    fn conflict_extracts_existing_round_id_and_pre_commit_flag() {
        let response = BeginSigningRoundResponse {
            outcome: BeginSigningRoundOutcome::RoundConflict as i32,
            existing_round_id: Some(RoundId {
                bytes: vec![0xAAu8; 32],
            }),
            pre_commit_state: true,
            my_round1_commitment: None,
        };
        match classify_response(&response) {
            DispatchOutcome::RoundConflict {
                existing_round_id,
                pre_commit_state,
            } => {
                assert_eq!(existing_round_id, [0xAAu8; 32]);
                assert!(pre_commit_state);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn on_chain_mismatch_classifies_correctly() {
        assert_eq!(
            classify_response(&resp(BeginSigningRoundOutcome::OnChainMismatch)),
            DispatchOutcome::OnChainMismatch
        );
    }

    #[test]
    fn bad_attempt_index_classifies_correctly() {
        assert_eq!(
            classify_response(&resp(BeginSigningRoundOutcome::BadAttemptIndex)),
            DispatchOutcome::BadAttemptIndex
        );
    }

    #[test]
    fn unknown_outcome_surfaces_raw_value() {
        let response = BeginSigningRoundResponse {
            outcome: 9999,
            existing_round_id: None,
            pre_commit_state: false,
            my_round1_commitment: None,
        };
        assert_eq!(
            classify_response(&response),
            DispatchOutcome::UnknownOutcome(9999)
        );
    }

    #[test]
    fn malformed_existing_round_id_handled_gracefully() {
        // Operator returned RoundConflict with a wrongly-sized id.
        // We zero the id rather than panic — the coordinator's
        // conflict handler can still choose to defer based on
        // pre_commit_state alone.
        let response = BeginSigningRoundResponse {
            outcome: BeginSigningRoundOutcome::RoundConflict as i32,
            existing_round_id: Some(RoundId { bytes: vec![1, 2, 3] }),
            pre_commit_state: false,
            my_round1_commitment: None,
        };
        match classify_response(&response) {
            DispatchOutcome::RoundConflict { existing_round_id, .. } => {
                assert_eq!(existing_round_id, [0u8; 32]);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}
