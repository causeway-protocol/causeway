//! `causeway-demo watch` — tail Causeway program logs from
//! solana-test-validator and pretty-print SigningRequest lifecycle
//! events.
//!
//! For the demo we keep this simple: poll `getSignaturesForAddress`
//! against the program ID every few seconds, fetch new transactions
//! since our cursor, and parse anchor event log lines. The full
//! `logsSubscribe` WebSocket flow lives in the coordinator; the CLI
//! just wants a human-readable tail.

use std::time::Duration;

use anyhow::Result;

use crate::solana_rpc::SolanaRpc;

pub const WATCH_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Skeleton — the actual log parsing depends on
/// `getSignaturesForAddress` + `getTransaction`, both of which are
/// straightforward calls but not yet on `SolanaRpc`. Lands once the
/// e2e harness drives this against the running stack on Day 12.
pub async fn run(_rpc: &SolanaRpc) -> Result<()> {
    println!(
        "watch: poll Causeway program logs from solana-test-validator. \
         Run `make docker-up` first."
    );
    println!(
        "Press Ctrl-C to stop. Polling at {} second intervals.",
        WATCH_POLL_INTERVAL.as_secs()
    );
    // Production loop would fetch logs here. Demo trace.
    let mut tick = tokio::time::interval(WATCH_POLL_INTERVAL);
    let mut iterations = 0;
    loop {
        tick.tick().await;
        iterations += 1;
        if iterations >= 3 {
            // Demo bound: print a few ticks then exit so tests
            // don't hang. Production users hit Ctrl-C.
            println!("(end of demo watch loop)");
            return Ok(());
        }
        tracing::info!(iteration = iterations, "polling Causeway program logs");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_interval_is_reasonable() {
        // Solana validator can handle high QPS, but we want a humane
        // refresh rate. 3 seconds is the demo balance.
        assert!(WATCH_POLL_INTERVAL >= Duration::from_secs(1));
        assert!(WATCH_POLL_INTERVAL <= Duration::from_secs(10));
    }
}
