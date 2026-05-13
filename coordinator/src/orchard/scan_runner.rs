//! Long-running Orchard scanner task: pulls compact blocks from
//! lightwalletd, decrypts against the vault IVK, persists to Postgres,
//! and exposes the in-memory `OrchardScannerHandle` for synchronous
//! reads from the gRPC layer.
//!
//! Spawn via `tokio::spawn(run_persistent_scanner(...))` at coordinator
//! boot — one task per (vault_pda, epoch).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use sqlx::PgPool;
use tokio::time::sleep;

use crate::orchard::note_scanner::{run_scanner_loop, OrchardScannerHandle};
use crate::orchard::persist;

/// Run the scanner in the foreground until cancelled. Periodically
/// flushes the in-memory state to Postgres so a crash mid-stream
/// loses at most ~5 seconds of advancement.
pub async fn run_persistent_scanner(
    pool: Arc<PgPool>,
    vault_pda: [u8; 32],
    scanner: OrchardScannerHandle,
    lwd_url: String,
) -> Result<()> {
    let scan_handle = scanner.clone();
    let scan_lwd = lwd_url.clone();
    let scan_task = tokio::spawn(async move {
        if let Err(e) = run_scanner_loop(scan_handle, scan_lwd).await {
            tracing::error!(error = %e, "orchard scanner loop exited");
        }
    });

    let flush_pool = pool.clone();
    let flush_handle = scanner.clone();
    let flush_task = tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(5)).await;
            if let Err(e) =
                persist::flush_scanner_state(&flush_pool, &vault_pda, &flush_handle).await
            {
                tracing::warn!(error = %e, "orchard scanner flush failed");
            }
        }
    });

    tokio::select! {
        r = scan_task => {
            r.context("orchard scanner task panicked")?;
            Ok(())
        }
        r = flush_task => {
            r.context("orchard flush task panicked")?;
            Ok(())
        }
    }
}
