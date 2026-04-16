//! Coordinator retry logic.
//!
//! Two failure modes drive retries:
//!
//!   * **Round timeout.** 20-second wall-clock timer per attempt. 5s
//!     longer than the operator-side 15s timeout to give in-flight
//!     gRPC traffic a chance to land. On firing, the coordinator bumps
//!     `attempt_index` and dispatches a fresh subset.
//!
//!   * **Byzantine identifiable abort.** FROST round-2 aggregation
//!     names a misbehaving operator. The coordinator excludes them
//!     from the next subset (treats as offline) and retries.
//!
//! `MAX_RETRIES = 3`: after the third attempt fails the coordinator
//! gives up; the request expires via `expire_request` once its
//! deadline_slot passes.

use std::time::Duration;

/// 5s longer than the operator's per-round timeout to allow in-flight
/// messages to land before we give up.
pub const COORDINATOR_ROUND_TIMEOUT: Duration = Duration::from_secs(20);

/// Mirror of `causeway::MAX_RETRIES`. Hard ceiling: attempt_index ≤ 3
/// means up to four attempts per signing request.
pub const MAX_RETRIES: u8 = 3;

/// Why a round failed and what the coordinator does about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryReason {
    /// Round-2 timer fired; some operator didn't return shares in time.
    Timeout,
    /// FROST aggregation flagged operator `aborted_operator_index` as
    /// byzantine. Exclude them from the next subset.
    IdentifiableAbort { aborted_operator_index: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// Bump `attempt_index` and dispatch again. The new subset may
    /// include or exclude operators based on the reason.
    Retry { next_attempt_index: u8 },
    /// Three attempts already burned. Caller waits for the on-chain
    /// `expire_request` to clean up.
    GiveUp,
}

/// Decide whether to retry given the current attempt and failure reason.
pub fn decide_retry(current_attempt_index: u8, _reason: RetryReason) -> RetryDecision {
    if current_attempt_index >= MAX_RETRIES {
        RetryDecision::GiveUp
    } else {
        RetryDecision::Retry {
            next_attempt_index: current_attempt_index + 1,
        }
    }
}

/// Update an `online` snapshot before retrying after a byzantine abort:
/// the named operator is treated as offline for the next subset.
pub fn exclude_byzantine_operator(online: &[bool; 7], aborted_index: u8) -> [bool; 7] {
    let mut next = *online;
    if (aborted_index as usize) < 7 {
        next[aborted_index as usize] = false;
    }
    next
}

/// Plan the next dispatch after a byzantine abort.
///
/// Returns the new `[bool; 7]` online snapshot (with the byzantine
/// operator excluded), the next `attempt_index`, and a verdict. If
/// excluding the byzantine operator drops the online count below
/// `k_sig`, we can't dispatch — caller should let the request expire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextDispatchPlan {
    Dispatch {
        online: [bool; 7],
        next_attempt_index: u8,
    },
    InsufficientOperators,
    GiveUp,
}

pub fn plan_after_byzantine(
    current_online: &[bool; 7],
    current_attempt_index: u8,
    aborted_operator_index: u8,
    k_sig: u8,
) -> NextDispatchPlan {
    let next_online = exclude_byzantine_operator(current_online, aborted_operator_index);
    let online_count: u8 = next_online.iter().filter(|b| **b).count() as u8;
    if online_count < k_sig {
        return NextDispatchPlan::InsufficientOperators;
    }
    match decide_retry(
        current_attempt_index,
        RetryReason::IdentifiableAbort {
            aborted_operator_index,
        },
    ) {
        RetryDecision::Retry { next_attempt_index } => NextDispatchPlan::Dispatch {
            online: next_online,
            next_attempt_index,
        },
        RetryDecision::GiveUp => NextDispatchPlan::GiveUp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_three_attempts_retry() {
        for attempt in 0u8..MAX_RETRIES {
            let decision = decide_retry(attempt, RetryReason::Timeout);
            match decision {
                RetryDecision::Retry { next_attempt_index } => {
                    assert_eq!(next_attempt_index, attempt + 1);
                }
                _ => panic!("expected Retry at attempt={attempt}"),
            }
        }
    }

    #[test]
    fn fourth_attempt_gives_up() {
        let decision = decide_retry(MAX_RETRIES, RetryReason::Timeout);
        assert_eq!(decision, RetryDecision::GiveUp);
    }

    #[test]
    fn give_up_applies_to_byzantine_aborts_too() {
        let decision = decide_retry(
            MAX_RETRIES,
            RetryReason::IdentifiableAbort {
                aborted_operator_index: 2,
            },
        );
        assert_eq!(decision, RetryDecision::GiveUp);
    }

    #[test]
    fn excluding_byzantine_operator_drops_them_from_online() {
        let online = [true; 7];
        let next = exclude_byzantine_operator(&online, 3);
        assert!(!next[3]);
        for i in 0..7 {
            if i != 3 {
                assert!(next[i], "operator {i} must remain online");
            }
        }
    }

    #[test]
    fn excluding_out_of_range_index_is_a_noop() {
        let online = [true; 7];
        let next = exclude_byzantine_operator(&online, 99);
        assert_eq!(next, online);
    }

    #[test]
    fn plan_after_byzantine_dispatches_with_excluded_operator() {
        let plan = plan_after_byzantine(&[true; 7], 0, 3, 5);
        match plan {
            NextDispatchPlan::Dispatch {
                online,
                next_attempt_index,
            } => {
                assert!(!online[3]);
                assert_eq!(next_attempt_index, 1);
                assert_eq!(online.iter().filter(|b| **b).count(), 6);
            }
            other => panic!("expected Dispatch, got {other:?}"),
        }
    }

    #[test]
    fn plan_after_byzantine_returns_insufficient_when_below_k() {
        // 5 online; excluding one byzantine → 4 < k_sig=5.
        let online = [true, true, false, true, false, true, true];
        let plan = plan_after_byzantine(&online, 0, 0, 5);
        assert_eq!(plan, NextDispatchPlan::InsufficientOperators);
    }

    #[test]
    fn plan_after_byzantine_gives_up_at_max_retries() {
        let plan = plan_after_byzantine(&[true; 7], MAX_RETRIES, 3, 5);
        assert_eq!(plan, NextDispatchPlan::GiveUp);
    }
}
