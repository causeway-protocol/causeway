//! Round-1/round-2 message shuttle.
//!
//! After `BeginSigningRound` is dispatched and accepted, the coordinator
//! plays a small two-phase collection role:
//!
//!   1. **Round 1 (commitments).** Collect all `k_sig` operators'
//!      round-1 commitment blobs. Once all have arrived, fan them back
//!      out so each operator can build the same `SigningPackage`.
//!
//!   2. **Round 2 (shares).** Collect all `k_sig` operators' signature
//!      share blobs. Once all have arrived, the coordinator hands the
//!      set off to the publisher (commit #136) for aggregation +
//!      `complete_signing` submission.
//!
//! The collection is a tokio task per round_id. We use a `Mutex<…>`
//! over a small per-round struct rather than per-operator channels —
//! the operator count is bounded at 7 and the message volume is
//! bounded too, so contention isn't a concern.

use std::collections::BTreeMap;

/// Opaque blob of bytes from an operator's round-1 commitment.
pub type CommitmentBlob = Vec<u8>;
/// Opaque blob of bytes from an operator's round-2 signature share.
pub type ShareBlob = Vec<u8>;

/// State of one round's message collection. The coordinator parks one
/// of these per `round_id` and waits until both phases are complete.
#[derive(Debug, Clone, Default)]
pub struct RoundCollection {
    pub commitments: BTreeMap<u8, CommitmentBlob>, // operator_index → commitment
    pub shares: BTreeMap<u8, ShareBlob>,           // operator_index → share
}

impl RoundCollection {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a round-1 commitment from operator `operator_index`.
    /// Returns `Ok(true)` if this completed the set (== `k_sig`
    /// commitments); `Ok(false)` if more are still expected.
    pub fn record_commitment(
        &mut self,
        operator_index: u8,
        blob: CommitmentBlob,
        k_sig: u8,
    ) -> Result<bool, ShuttleError> {
        if self.commitments.contains_key(&operator_index) {
            return Err(ShuttleError::DuplicateContribution {
                operator_index,
                phase: Phase::Round1,
            });
        }
        self.commitments.insert(operator_index, blob);
        if self.commitments.len() > k_sig as usize {
            return Err(ShuttleError::TooManyContributions {
                phase: Phase::Round1,
                got: self.commitments.len(),
                expected: k_sig as usize,
            });
        }
        Ok(self.commitments.len() == k_sig as usize)
    }

    /// Record a round-2 signature share from operator `operator_index`.
    pub fn record_share(
        &mut self,
        operator_index: u8,
        blob: ShareBlob,
        k_sig: u8,
    ) -> Result<bool, ShuttleError> {
        if self.shares.contains_key(&operator_index) {
            return Err(ShuttleError::DuplicateContribution {
                operator_index,
                phase: Phase::Round2,
            });
        }
        self.shares.insert(operator_index, blob);
        if self.shares.len() > k_sig as usize {
            return Err(ShuttleError::TooManyContributions {
                phase: Phase::Round2,
                got: self.shares.len(),
                expected: k_sig as usize,
            });
        }
        Ok(self.shares.len() == k_sig as usize)
    }

    pub fn round1_complete(&self, k_sig: u8) -> bool {
        self.commitments.len() == k_sig as usize
    }

    pub fn round2_complete(&self, k_sig: u8) -> bool {
        self.shares.len() == k_sig as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Round1,
    Round2,
}

#[derive(Debug, thiserror::Error)]
pub enum ShuttleError {
    #[error("operator {operator_index} contributed twice in {phase:?}")]
    DuplicateContribution { operator_index: u8, phase: Phase },
    #[error("phase {phase:?} received too many contributions ({got} > {expected})")]
    TooManyContributions {
        phase: Phase,
        got: usize,
        expected: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_blob(byte: u8) -> Vec<u8> {
        vec![byte; 32]
    }

    #[test]
    fn round1_completes_at_k_sig_contributions() {
        let mut col = RoundCollection::new();
        for i in 0u8..4 {
            assert!(!col.record_commitment(i, dummy_blob(i), 5).unwrap());
        }
        // Fifth contribution closes round 1.
        assert!(col.record_commitment(4, dummy_blob(4), 5).unwrap());
        assert!(col.round1_complete(5));
    }

    #[test]
    fn round2_completes_at_k_sig_contributions() {
        let mut col = RoundCollection::new();
        for i in 0u8..5 {
            let last = col.record_share(i, dummy_blob(i), 5).unwrap();
            assert_eq!(last, i == 4);
        }
        assert!(col.round2_complete(5));
    }

    #[test]
    fn duplicate_contribution_rejected() {
        let mut col = RoundCollection::new();
        col.record_commitment(0, dummy_blob(0), 5).unwrap();
        let err = col
            .record_commitment(0, dummy_blob(0), 5)
            .expect_err("duplicate");
        match err {
            ShuttleError::DuplicateContribution {
                operator_index,
                phase,
            } => {
                assert_eq!(operator_index, 0);
                assert_eq!(phase, Phase::Round1);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn round1_and_round2_independent() {
        let mut col = RoundCollection::new();
        for i in 0u8..5 {
            col.record_commitment(i, dummy_blob(i), 5).unwrap();
        }
        // Round 1 is complete; round 2 hasn't started.
        assert!(col.round1_complete(5));
        assert!(!col.round2_complete(5));
    }
}
