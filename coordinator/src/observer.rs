//! Solana log subscription + RequestCreated handler.
//!
//! The coordinator subscribes to `RpcClient::logs_subscribe` filtered to
//! the Causeway program ID. Anchor emits log lines of the form
//! `Program data: <base64>` carrying the bincode-serialised event. We
//! decode those, dispatch on event discriminator, and feed
//! `RequestCreated` events into the dispatch pipeline.
//!
//! Live RPC wiring lives in `main.rs` — this module owns the
//! event-dispatching state machine so it can be unit-tested without
//! touching the network.

use std::sync::Arc;
use tokio::sync::mpsc;

/// Domain event the coordinator acts on. Decoded from anchor's wire
/// format; only the fields the dispatcher needs are kept.
#[derive(Debug, Clone)]
pub struct RequestCreated {
    pub signing_request_pda: [u8; 32],
    pub vault: [u8; 32],
    pub tenant: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub sighash_to_sign: [u8; 32],
    pub deadline_slot: u64,
    pub is_rotation_drain: bool,
}

/// Channel through which decoded events flow from the log-subscribe
/// task to the dispatch pipeline.
pub type EventSender = mpsc::UnboundedSender<RequestCreated>;
pub type EventReceiver = mpsc::UnboundedReceiver<RequestCreated>;

pub fn channel() -> (EventSender, EventReceiver) {
    mpsc::unbounded_channel()
}

/// Trait that the live `RpcClient::logs_subscribe` implements; tests
/// substitute a mock that emits canned events.
#[async_trait::async_trait]
pub trait EventStream: Send + Sync {
    async fn next_event(&mut self) -> Option<RequestCreated>;
}

/// Pump events from `stream` into `tx` until the stream ends.
pub async fn pump_events(
    mut stream: Box<dyn EventStream>,
    tx: EventSender,
    cancel: Arc<tokio::sync::Notify>,
) {
    loop {
        tokio::select! {
            _ = cancel.notified() => break,
            evt = stream.next_event() => match evt {
                Some(e) => {
                    if tx.send(e).is_err() {
                        // Receiver dropped — coordinator shutting down.
                        break;
                    }
                }
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockStream {
        events: std::collections::VecDeque<RequestCreated>,
    }

    #[async_trait::async_trait]
    impl EventStream for MockStream {
        async fn next_event(&mut self) -> Option<RequestCreated> {
            self.events.pop_front()
        }
    }

    fn fake_event(pda_byte: u8) -> RequestCreated {
        RequestCreated {
            signing_request_pda: [pda_byte; 32],
            vault: [0u8; 32],
            tenant: [0u8; 32],
            derivation_path_hash: [0u8; 32],
            sighash_to_sign: [0u8; 32],
            deadline_slot: 4500,
            is_rotation_drain: false,
        }
    }

    #[tokio::test]
    async fn pump_forwards_every_event_in_order() {
        let (tx, mut rx) = channel();
        let mut events = std::collections::VecDeque::new();
        events.push_back(fake_event(0xAA));
        events.push_back(fake_event(0xBB));
        events.push_back(fake_event(0xCC));
        let stream = Box::new(MockStream { events });
        let cancel = Arc::new(tokio::sync::Notify::new());

        let pump = tokio::spawn(pump_events(stream, tx, cancel.clone()));
        let received = vec![
            rx.recv().await.unwrap(),
            rx.recv().await.unwrap(),
            rx.recv().await.unwrap(),
        ];
        pump.await.unwrap();
        assert_eq!(received[0].signing_request_pda[0], 0xAA);
        assert_eq!(received[1].signing_request_pda[0], 0xBB);
        assert_eq!(received[2].signing_request_pda[0], 0xCC);
    }

    #[tokio::test]
    async fn pump_terminates_when_stream_ends() {
        let (tx, _rx) = channel();
        let stream = Box::new(MockStream {
            events: std::collections::VecDeque::new(),
        });
        let cancel = Arc::new(tokio::sync::Notify::new());
        // Should return immediately because the stream has no events.
        pump_events(stream, tx, cancel).await;
    }

    #[tokio::test]
    async fn pump_terminates_when_cancelled() {
        struct InfiniteStream;
        #[async_trait::async_trait]
        impl EventStream for InfiniteStream {
            async fn next_event(&mut self) -> Option<RequestCreated> {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                None
            }
        }
        let (tx, _rx) = channel();
        let cancel = Arc::new(tokio::sync::Notify::new());
        let cancel_for_pump = cancel.clone();
        let pump = tokio::spawn(async move {
            pump_events(Box::new(InfiniteStream), tx, cancel_for_pump).await;
        });
        cancel.notify_one();
        // Pump should exit promptly.
        tokio::time::timeout(std::time::Duration::from_secs(1), pump)
            .await
            .expect("pump must exit within 1s after cancel")
            .unwrap();
    }
}
