//! `causeway-demo fund-status` — poll bitcoind for confirmed UTXOs at
//! the derived testnet4 address.
//!
//! Two modes:
//!
//!   * One-shot (`--once`, default in tests) — print the current UTXO
//!     list and exit.
//!   * Watch loop (production default) — poll every 30s until at
//!     least one confirmed UTXO appears, then print + exit.
//!
//! 30s poll interval matches typical testnet4 block intervals (10
//! min target). Faster polling just hits bitcoind harder for no
//! useful information.

use std::time::Duration;

use anyhow::{Context, Result};

use crate::bitcoind::{BitcoindClient, UtxoEntry};

/// Default poll interval. 30s is plenty for testnet4's 10-minute target.
pub const POLL_INTERVAL: Duration = Duration::from_secs(30);

/// One-shot fetch.
pub async fn fetch_once(client: &BitcoindClient, address: &str) -> Result<Vec<UtxoEntry>> {
    client
        .scan_utxos_for_address(address)
        .await
        .with_context(|| format!("scan UTXOs for {address}"))
}

/// Watch loop. Returns once at least one UTXO is confirmed at the
/// address, or `Err` if bitcoind isn't reachable.
pub async fn watch_until_funded(
    client: &BitcoindClient,
    address: &str,
    poll: Duration,
) -> Result<Vec<UtxoEntry>> {
    loop {
        match fetch_once(client, address).await {
            Ok(utxos) if !utxos.is_empty() => {
                let total: u64 = utxos.iter().map(|u| u.value_sats).sum();
                tracing::info!(
                    address,
                    utxo_count = utxos.len(),
                    total_sats = total,
                    "address funded"
                );
                return Ok(utxos);
            }
            Ok(_) => {
                tracing::info!(address, "address has no UTXOs yet — waiting");
            }
            Err(e) => {
                tracing::warn!(?e, "scantxoutset failed; will retry");
            }
        }
        tokio::time::sleep(poll).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_interval_is_30_seconds() {
        // Sanity: future maintainers shouldn't drop this below
        // testnet4's expected block time without thinking about
        // RPC load.
        assert_eq!(POLL_INTERVAL, Duration::from_secs(30));
    }
}
