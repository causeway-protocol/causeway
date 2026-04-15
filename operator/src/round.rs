//! Round state machine for the operator-side signing flow.
//!
//! Spec §8.1 — at most one non-terminal round per `SigningRequest` PDA,
//! lexicographic tie-break before nonces are committed, hard lock once
//! cryptographic state has been entered. The state machine here owns
//! those rules; the gRPC handlers in `grpc.rs` (Day 8 evening) shuttle
//! requests through this state machine.

use std::fmt;

/// Round_id is the canonical SHA-256 of the (request, attempt, bitmask,
/// sighash, path-hash) tuple from spec §8.1. Operators and coordinators
/// agree on the bytes so concurrent dispatches collapse cleanly.
pub type RoundId = [u8; 32];

/// What happened (or didn't) at the end of a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Terminal {
    /// Final signature aggregated successfully; this operator's
    /// attestation has been written to the transcript.
    Completed,
    /// 15-second wall-clock timer fired before the round-2 shares
    /// arrived. Coordinator can dispatch the next attempt_index.
    TimedOut,
    /// FROST aggregation flagged a misbehaving participant. Their
    /// `participant_index` is recorded so the coordinator can exclude
    /// them on the next attempt.
    IdentifiableAbort { aborted_operator_index: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundState {
    /// `BeginSigningRound` was accepted; on-chain validation passed; we
    /// are waiting on round-1 commitments from peers. No nonces
    /// generated yet — pre-commit lex-tiebreak still applies.
    Initialized,
    /// Round-1 commit phase complete. Our nonces exist locally and the
    /// post-commit lock is in effect — any later `BeginSigningRound`
    /// for this PDA with a different `round_id` is rejected.
    InProgress,
    /// Round closed. `Terminal::Completed` carries our final attestation
    /// (lookup elsewhere); the other variants are bookkeeping for the
    /// next attempt.
    Terminal(Terminal),
}

impl RoundState {
    pub fn is_terminal(self) -> bool {
        matches!(self, RoundState::Terminal(_))
    }

    pub fn is_pre_commit(self) -> bool {
        matches!(self, RoundState::Initialized)
    }
}

impl fmt::Display for RoundState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RoundState::Initialized => write!(f, "Initialized"),
            RoundState::InProgress => write!(f, "InProgress"),
            RoundState::Terminal(Terminal::Completed) => write!(f, "Terminal::Completed"),
            RoundState::Terminal(Terminal::TimedOut) => write!(f, "Terminal::TimedOut"),
            RoundState::Terminal(Terminal::IdentifiableAbort { aborted_operator_index }) => {
                write!(f, "Terminal::IdentifiableAbort({aborted_operator_index})")
            }
        }
    }
}

/// Why a transition was rejected. Distinguishing the cases here is what
/// lets the gRPC layer return precise `BeginSigningRoundOutcome` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionError {
    /// Source state can't reach the target via this transition (bug or
    /// out-of-order message).
    InvalidTransition,
    /// Another non-terminal round is already locked in for this PDA.
    PdaAlreadyHasActiveRound,
    /// Post-commit lock: cryptographic state has been entered for a
    /// different `round_id`; we won't switch even on a smaller round_id.
    PostCommitLocked { active: RoundId },
    /// Pre-commit conflict: we already accepted a different `round_id`
    /// for this PDA with the same attempt_index. Resolve via lex
    /// tiebreak — caller passes the smaller of the two.
    PreCommitConflict { active: RoundId },
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransitionError::InvalidTransition => write!(f, "invalid state transition"),
            TransitionError::PdaAlreadyHasActiveRound => {
                write!(f, "PDA already has an active non-terminal round")
            }
            TransitionError::PostCommitLocked { active } => {
                write!(f, "post-commit locked on round_id {}", hex::encode(active))
            }
            TransitionError::PreCommitConflict { active } => {
                write!(
                    f,
                    "pre-commit conflict with round_id {}",
                    hex::encode(active)
                )
            }
        }
    }
}

impl std::error::Error for TransitionError {}

/// Transition: `Initialized → InProgress` once round-1 nonces are
/// generated locally. Returns `InvalidTransition` if called from any
/// other state.
pub fn enter_in_progress(state: RoundState) -> Result<RoundState, TransitionError> {
    match state {
        RoundState::Initialized => Ok(RoundState::InProgress),
        _ => Err(TransitionError::InvalidTransition),
    }
}

/// Transition: any non-terminal state → terminal. Always allowed because
/// timeouts and aborts can fire from either Initialized or InProgress.
pub fn enter_terminal(state: RoundState, terminal: Terminal) -> Result<RoundState, TransitionError> {
    match state {
        RoundState::Initialized | RoundState::InProgress => Ok(RoundState::Terminal(terminal)),
        RoundState::Terminal(_) => Err(TransitionError::InvalidTransition),
    }
}

/// Pre-commit lex tiebreak (spec §8.1).
///
/// When two coordinators concurrently dispatch different round_ids for
/// the same PDA at `attempt_index == 0`, and neither has yet committed
/// cryptographic state on this operator, the operator deterministically
/// picks the **smaller** round_id (treated as a 32-byte big-endian
/// integer). The other coordinator's request is deferred.
///
/// This is the coordinator-side helper; the operator's
/// `evaluate_dispatch` returns `PreCommitConflict { active }` and the
/// coordinator with the larger round_id sees that, defers, then retries
/// at `attempt_index = 1` once the active round terminates.
pub fn lex_tiebreak_winner(a: &RoundId, b: &RoundId) -> RoundId {
    if a < b {
        *a
    } else {
        *b
    }
}

/// Decide whether a newly-arrived `(round_id, attempt_index)` tuple may
/// supersede an existing record for the same PDA. Returns `Ok(())` when
/// the new round may be accepted; otherwise the precise rejection
/// reason. This is the single load-bearing predicate for the dual-
/// coordinator race resolution.
pub fn evaluate_dispatch(
    existing: Option<(RoundState, RoundId, u8)>, // (state, round_id, attempt_index)
    incoming: (RoundId, u8),
) -> Result<(), TransitionError> {
    let Some((state, active_round, active_attempt)) = existing else {
        // No record yet — accept.
        return Ok(());
    };
    if state.is_terminal() {
        // Previous attempt closed; the new one must strictly bump the
        // attempt index.
        if incoming.1 == active_attempt + 1 {
            Ok(())
        } else {
            Err(TransitionError::InvalidTransition)
        }
    } else if active_round == incoming.0 {
        // Same round_id arriving twice (idempotent dispatch). Accept;
        // the gRPC handler returns the cached state.
        Ok(())
    } else if state.is_pre_commit() {
        // Pre-commit conflict — caller resolves via lex tiebreak.
        Err(TransitionError::PreCommitConflict {
            active: active_round,
        })
    } else {
        // Post-commit: hard locked.
        Err(TransitionError::PostCommitLocked {
            active: active_round,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(byte: u8) -> RoundId {
        [byte; 32]
    }

    #[test]
    fn fresh_pda_accepts_any_round() {
        evaluate_dispatch(None, (rid(0xAA), 0)).expect("fresh PDA");
    }

    #[test]
    fn idempotent_resubmit_of_same_round_is_accepted() {
        let existing = Some((RoundState::Initialized, rid(0x11), 0));
        evaluate_dispatch(existing, (rid(0x11), 0)).expect("same round_id");
    }

    #[test]
    fn pre_commit_conflict_surfaces_active_round_id() {
        let existing = Some((RoundState::Initialized, rid(0x11), 0));
        let err = evaluate_dispatch(existing, (rid(0x22), 0)).unwrap_err();
        match err {
            TransitionError::PreCommitConflict { active } => assert_eq!(active, rid(0x11)),
            other => panic!("expected PreCommitConflict, got {other:?}"),
        }
    }

    #[test]
    fn post_commit_lock_rejects_smaller_round_id() {
        // Even if the incoming round_id would have won the lex tiebreak
        // pre-commit, once we've entered cryptographic state we don't
        // switch. This is the load-bearing rule for nonce-reuse safety.
        let existing = Some((RoundState::InProgress, rid(0xEE), 0));
        let err = evaluate_dispatch(existing, (rid(0x01), 0)).unwrap_err();
        match err {
            TransitionError::PostCommitLocked { active } => assert_eq!(active, rid(0xEE)),
            other => panic!("expected PostCommitLocked, got {other:?}"),
        }
    }

    #[test]
    fn terminal_state_accepts_next_attempt_index() {
        let existing = Some((RoundState::Terminal(Terminal::TimedOut), rid(0x11), 0));
        evaluate_dispatch(existing, (rid(0x99), 1)).expect("next attempt");
    }

    #[test]
    fn terminal_state_rejects_skipped_attempt_index() {
        let existing = Some((RoundState::Terminal(Terminal::TimedOut), rid(0x11), 0));
        let err = evaluate_dispatch(existing, (rid(0x99), 2)).unwrap_err();
        assert_eq!(err, TransitionError::InvalidTransition);
    }

    #[test]
    fn terminal_state_rejects_repeated_attempt_index() {
        let existing = Some((RoundState::Terminal(Terminal::Completed), rid(0x11), 0));
        let err = evaluate_dispatch(existing, (rid(0x99), 0)).unwrap_err();
        assert_eq!(err, TransitionError::InvalidTransition);
    }

    #[test]
    fn enter_in_progress_only_from_initialized() {
        assert_eq!(
            enter_in_progress(RoundState::Initialized).unwrap(),
            RoundState::InProgress
        );
        assert!(enter_in_progress(RoundState::InProgress).is_err());
        assert!(enter_in_progress(RoundState::Terminal(Terminal::Completed)).is_err());
    }

    #[test]
    fn cannot_re_terminate_a_terminal_round() {
        let s = RoundState::Terminal(Terminal::Completed);
        assert!(enter_terminal(s, Terminal::TimedOut).is_err());
    }

    #[test]
    fn lex_tiebreak_picks_smaller_big_endian() {
        let a = rid(0x01);
        let b = rid(0xFF);
        assert_eq!(lex_tiebreak_winner(&a, &b), a);
        assert_eq!(lex_tiebreak_winner(&b, &a), a, "commutative");
    }

    #[test]
    fn lex_tiebreak_treats_arrays_as_big_endian() {
        // Two ids that differ only at byte 0 — that byte dominates.
        let mut a = [0u8; 32];
        a[0] = 0x10;
        let mut b = [0u8; 32];
        b[0] = 0x20;
        b[31] = 0xFF; // smaller-significance byte; doesn't change the winner
        assert_eq!(lex_tiebreak_winner(&a, &b), a);
    }

    #[test]
    fn lex_tiebreak_equal_ids_returns_self() {
        let a = rid(0x55);
        assert_eq!(lex_tiebreak_winner(&a, &a), a);
    }

    #[test]
    fn display_renders_each_state() {
        assert_eq!(RoundState::Initialized.to_string(), "Initialized");
        assert_eq!(
            RoundState::Terminal(Terminal::IdentifiableAbort {
                aborted_operator_index: 3
            })
            .to_string(),
            "Terminal::IdentifiableAbort(3)"
        );
    }
}
