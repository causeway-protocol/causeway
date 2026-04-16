//! T-014-* — coordinator conflict + retry matrix.

use causeway_coordinator::conflict::{decide as decide_conflict, ConflictAction};
use causeway_coordinator::retry::{
    decide_retry, exclude_byzantine_operator, plan_after_byzantine, NextDispatchPlan,
    RetryDecision, RetryReason, MAX_RETRIES,
};

fn rid(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// T-014-A — RoundConflict with smaller existing_round_id (pre-commit):
/// coordinator defers, polls for terminal, then retries with attempt+1.
/// (Spec scenario uses smaller existing_id; our `decide` accepts and
/// produces `Defer` because lex-tiebreak only fires when *our* id is
/// smaller than theirs.)
#[test]
fn t_014_a_pre_commit_existing_smaller_defers() {
    let our_rid = rid(0xCC);
    let their_rid = rid(0x11);
    assert_eq!(
        decide_conflict(&our_rid, &their_rid, true),
        ConflictAction::Defer
    );
    // After deferral, on terminal we increment attempt_index and retry.
    let next = decide_retry(0, RetryReason::Timeout);
    match next {
        RetryDecision::Retry { next_attempt_index } => assert_eq!(next_attempt_index, 1),
        other => panic!("expected Retry, got {other:?}"),
    }
}

/// T-014-B — round-timeout retry: coordinator dispatches, no completion
/// in 20s, increments attempt_index, refreshes online snapshot,
/// re-dispatches.
#[test]
fn t_014_b_timeout_increments_attempt_index() {
    for attempt in 0u8..MAX_RETRIES {
        let decision = decide_retry(attempt, RetryReason::Timeout);
        match decision {
            RetryDecision::Retry { next_attempt_index } => {
                assert_eq!(next_attempt_index, attempt + 1);
            }
            other => panic!("attempt {attempt}: expected Retry, got {other:?}"),
        }
    }
}

/// T-014-C — after MAX_RETRIES failed attempts, coordinator gives up.
/// Request stays Pending until on-chain `expire_request` cleans up.
#[test]
fn t_014_c_max_retries_gives_up() {
    let decision = decide_retry(MAX_RETRIES, RetryReason::Timeout);
    assert_eq!(decision, RetryDecision::GiveUp);
}

/// T-014-D — byzantine operator (idx=1) excluded from next subset.
#[test]
fn t_014_d_byzantine_operator_excluded_from_next_subset() {
    let online = [true; 7];
    let next = exclude_byzantine_operator(&online, 1);
    assert!(!next[1]);
    assert_eq!(next.iter().filter(|b| **b).count(), 6);

    // Full plan after a byzantine abort.
    let plan = plan_after_byzantine(&online, 0, 1, 5);
    match plan {
        NextDispatchPlan::Dispatch {
            online: post_online,
            next_attempt_index,
        } => {
            assert!(!post_online[1], "byzantine operator must be excluded");
            assert_eq!(next_attempt_index, 1);
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }
}
