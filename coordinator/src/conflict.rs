//! Coordinator-side response to operator `RoundConflict` outcomes.
//!
//! When the operator returns `RoundConflict { existing_round_id,
//! pre_commit_state }`, the coordinator must decide:
//!
//!   * **Defer.** Another coordinator's round is locked in for this
//!     operator. Wait for it to reach a terminal state (Completed,
//!     TimedOut, IdentifiableAbort), then retry at `attempt_index + 1`.
//!
//!   * **Retry with lex tiebreak.** Both operators are in pre-commit
//!     state and our proposed `round_id` is lex-smaller than the
//!     active one. Retry once with our `round_id` — that should win
//!     the lex tiebreak and the operator will switch.
//!
//! The decision matrix:
//!
//! | active state  | our_id < active_id | our_id ≥ active_id |
//! |---------------|--------------------|--------------------|
//! | pre_commit    | RetryLexTiebreak   | Defer              |
//! | post_commit   | Defer              | Defer              |
//!
//! Spec §8.1 — "subset-failure retry" + "post-commit lock".

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictAction {
    /// Wait for the active round to reach terminal, then dispatch
    /// `attempt_index + 1`.
    Defer,
    /// The lex tiebreak says we win. Retry with our `round_id` — the
    /// operator will switch.
    RetryLexTiebreak,
}

/// Decide the response action.
///
/// `our_round_id` and `their_round_id` are 32-byte big-endian SHA-256
/// outputs; comparison is the same as numeric.
pub fn decide(
    our_round_id: &[u8; 32],
    their_round_id: &[u8; 32],
    pre_commit_state: bool,
) -> ConflictAction {
    if !pre_commit_state {
        return ConflictAction::Defer;
    }
    if our_round_id < their_round_id {
        ConflictAction::RetryLexTiebreak
    } else {
        ConflictAction::Defer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn pre_commit_with_smaller_round_id_retries_lex_tiebreak() {
        // ours = 0x01..., theirs = 0xAA...
        assert_eq!(
            decide(&rid(0x01), &rid(0xAA), true),
            ConflictAction::RetryLexTiebreak
        );
    }

    #[test]
    fn pre_commit_with_larger_round_id_defers() {
        assert_eq!(
            decide(&rid(0xFF), &rid(0x01), true),
            ConflictAction::Defer
        );
    }

    #[test]
    fn pre_commit_with_equal_round_id_defers_idempotent() {
        // Equal round_ids mean the operator already accepted ours;
        // shouldn't normally land here, but defensively defer.
        assert_eq!(
            decide(&rid(0x55), &rid(0x55), true),
            ConflictAction::Defer
        );
    }

    #[test]
    fn post_commit_always_defers_regardless_of_lex_order() {
        // Even with our round_id lex-smaller, post-commit lock holds.
        assert_eq!(
            decide(&rid(0x01), &rid(0xFF), false),
            ConflictAction::Defer
        );
    }

    #[test]
    fn lex_compare_uses_full_32_bytes() {
        // Two ids that match in first 31 bytes; differ in the last.
        let mut a = [0xAAu8; 32];
        let mut b = [0xAAu8; 32];
        a[31] = 0x10;
        b[31] = 0x20;
        assert_eq!(decide(&a, &b, true), ConflictAction::RetryLexTiebreak);
        assert_eq!(decide(&b, &a, true), ConflictAction::Defer);
    }
}
