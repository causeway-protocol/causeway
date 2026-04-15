//! Round-level timeout (spec §8.1).
//!
//! When the operator enters `InProgress` (round-1 nonces generated) it
//! arms a 15-second wall-clock timer. If round-2 shares haven't arrived
//! before the timer fires, the round transitions to `Terminal::TimedOut`
//! and the lock on this PDA is released so the coordinator can dispatch
//! `attempt_index + 1`.
//!
//! The timer is async and cancellable; cancellation happens when the
//! round reaches a terminal state via the normal completion path.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use crate::round::{RoundId, Terminal};
use crate::transcript::InMemoryTranscriptStore;

/// 15-second timer per spec §8.1. Lifted to a `Duration` constant so
/// tests can override via the public `arm_with_duration` constructor.
pub const ROUND_TIMEOUT: Duration = Duration::from_secs(15);

/// Handle to an armed round timer. Drop the handle (or call
/// `cancel`) to stop the timer; if it fires before that, the
/// transcript is transitioned to `Terminal::TimedOut`.
pub struct RoundTimeout {
    handle: Option<JoinHandle<()>>,
}

impl RoundTimeout {
    /// Arm the round-timeout timer with the spec default of 15s.
    pub fn arm(store: Arc<Mutex<InMemoryTranscriptStore>>, round_id: RoundId) -> Self {
        Self::arm_with_duration(store, round_id, ROUND_TIMEOUT)
    }

    /// Arm with a custom duration. Tests pass a sub-second value to
    /// keep the suite fast.
    pub fn arm_with_duration(
        store: Arc<Mutex<InMemoryTranscriptStore>>,
        round_id: RoundId,
        duration: Duration,
    ) -> Self {
        let handle = tokio::spawn(async move {
            sleep(duration).await;
            let mut store = store.lock().await;
            let _ = store.transition_terminal(&round_id, Terminal::TimedOut, None, None);
        });
        Self {
            handle: Some(handle),
        }
    }

    /// Cancel the timer. Idempotent.
    pub fn cancel(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

impl Drop for RoundTimeout {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::round::RoundState;

    fn rid(byte: u8) -> RoundId {
        [byte; 32]
    }

    fn pda(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[tokio::test]
    async fn timer_fires_and_transitions_to_timed_out() {
        let store = Arc::new(Mutex::new(InMemoryTranscriptStore::new()));
        {
            let mut s = store.lock().await;
            s.insert_initialized(rid(0xAA), pda(0x11), 0, 0b1010111, [0u8; 32], [0u8; 32]);
            s.mark_in_progress(&rid(0xAA));
        }
        let _timer = RoundTimeout::arm_with_duration(
            store.clone(),
            rid(0xAA),
            Duration::from_millis(50),
        );
        // Wait long enough for the timer to fire.
        sleep(Duration::from_millis(200)).await;
        let s = store.lock().await;
        let row = s.lookup_by_round_id(&rid(0xAA)).expect("row present");
        assert!(
            matches!(row.state, RoundState::Terminal(Terminal::TimedOut)),
            "expected Terminal::TimedOut, got {:?}",
            row.state
        );
    }

    #[tokio::test]
    async fn cancellation_prevents_timeout() {
        let store = Arc::new(Mutex::new(InMemoryTranscriptStore::new()));
        {
            let mut s = store.lock().await;
            s.insert_initialized(rid(0xBB), pda(0x22), 0, 0b1010111, [0u8; 32], [0u8; 32]);
            s.mark_in_progress(&rid(0xBB));
        }
        let mut timer = RoundTimeout::arm_with_duration(
            store.clone(),
            rid(0xBB),
            Duration::from_millis(50),
        );
        timer.cancel();
        sleep(Duration::from_millis(150)).await;
        let s = store.lock().await;
        let row = s.lookup_by_round_id(&rid(0xBB)).expect("row");
        assert_eq!(
            row.state,
            RoundState::InProgress,
            "cancelled timer must not flip the state"
        );
    }

    #[tokio::test]
    async fn drop_cancels_pending_timer() {
        let store = Arc::new(Mutex::new(InMemoryTranscriptStore::new()));
        {
            let mut s = store.lock().await;
            s.insert_initialized(rid(0xCC), pda(0x33), 0, 0b1010111, [0u8; 32], [0u8; 32]);
            s.mark_in_progress(&rid(0xCC));
        }
        {
            // Timer goes out of scope; Drop should cancel it.
            let _timer = RoundTimeout::arm_with_duration(
                store.clone(),
                rid(0xCC),
                Duration::from_millis(50),
            );
        }
        sleep(Duration::from_millis(150)).await;
        let s = store.lock().await;
        let row = s.lookup_by_round_id(&rid(0xCC)).expect("row");
        assert_eq!(row.state, RoundState::InProgress);
    }
}
