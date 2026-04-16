//! Operator heartbeat tracking.
//!
//! The coordinator pings each operator's `/health` gRPC endpoint at a
//! fixed interval and updates a per-operator `last_response_at`
//! timestamp. `select_subset` then sees a `[bool; 7]` snapshot derived
//! from these timestamps via the `ONLINE_THRESHOLD_MS` rule.
//!
//! Spec §8.1 — `ONLINE_THRESHOLD_MS = 2000`. An operator whose last
//! successful ping was within the last 2 seconds is considered online.
//! 2-second flicker can cause two coordinators to disagree about who's
//! online; the dual-coordinator design tolerates that via the round-id
//! conflict resolution in `round.rs`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

/// Operator counts as online if their last ping is no more than this
/// long ago.
pub const ONLINE_THRESHOLD: Duration = Duration::from_millis(2000);

/// 7-operator heartbeat snapshot.
#[derive(Clone, Debug)]
pub struct HeartbeatSnapshot {
    pub last_response_at: [Option<Instant>; 7],
}

impl HeartbeatSnapshot {
    pub fn new() -> Self {
        Self {
            last_response_at: [None; 7],
        }
    }

    /// Record a successful ping for operator `i`.
    pub fn record_success(&mut self, i: usize) {
        if i < 7 {
            self.last_response_at[i] = Some(Instant::now());
        }
    }

    /// Compute the `[bool; 7]` "online" snapshot the subset selector
    /// consumes. `now` is parameterised so tests can drive a fake clock.
    pub fn online_at(&self, now: Instant) -> [bool; 7] {
        let mut out = [false; 7];
        for (i, slot) in self.last_response_at.iter().enumerate() {
            if let Some(last) = slot {
                if now.saturating_duration_since(*last) <= ONLINE_THRESHOLD {
                    out[i] = true;
                }
            }
        }
        out
    }

    /// Convenience wrapper using `Instant::now()`.
    pub fn online(&self) -> [bool; 7] {
        self.online_at(Instant::now())
    }
}

impl Default for HeartbeatSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared, lock-protected snapshot. The coordinator's heartbeat poller
/// updates this from one task; `select_subset` callers read it from
/// another.
pub type SharedSnapshot = Arc<RwLock<HeartbeatSnapshot>>;

pub fn shared_snapshot() -> SharedSnapshot {
    Arc::new(RwLock::new(HeartbeatSnapshot::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_snapshot_is_all_offline() {
        let snap = HeartbeatSnapshot::new();
        let now = Instant::now();
        assert_eq!(snap.online_at(now), [false; 7]);
    }

    #[test]
    fn record_success_marks_operator_online_now() {
        let mut snap = HeartbeatSnapshot::new();
        snap.record_success(2);
        let online = snap.online();
        assert!(online[2]);
        for (i, &b) in online.iter().enumerate() {
            if i != 2 {
                assert!(!b);
            }
        }
    }

    #[test]
    fn operator_drops_offline_after_threshold() {
        let mut snap = HeartbeatSnapshot::new();
        snap.record_success(0);
        // Travel time forward past the threshold.
        let in_the_future = snap.last_response_at[0].unwrap() + ONLINE_THRESHOLD + Duration::from_millis(1);
        let online = snap.online_at(in_the_future);
        assert!(!online[0]);
    }

    #[test]
    fn operator_at_exactly_threshold_still_online() {
        let mut snap = HeartbeatSnapshot::new();
        snap.record_success(3);
        let at_threshold = snap.last_response_at[3].unwrap() + ONLINE_THRESHOLD;
        let online = snap.online_at(at_threshold);
        assert!(online[3], "<=2s is still online per spec");
    }

    #[test]
    fn out_of_range_record_is_silently_ignored() {
        let mut snap = HeartbeatSnapshot::new();
        snap.record_success(99);
        assert_eq!(snap.online(), [false; 7]);
    }
}
