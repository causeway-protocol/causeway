//! Anchor selection for Sapling spend descriptions.
//!
//! Each Sapling spend commits to an `anchor` — a recent finalized
//! note-commitment-tree root. Consensus accepts any root from the
//! last `MaxNoteCommitmentTreeAge` blocks (~10 minutes on mainnet).
//!
//! The coordinator persists the most recent finalized root it has
//! observed via the lwd subscription, and each spend re-uses it.
//! If a re-org rolls back a block, the next scan pass marks the
//! affected witnesses as stale and the next spend re-derives.

use anyhow::{Context, Result};
use sqlx::PgPool;

/// Persist a finalized commitment-tree root for the given vault +
/// height. Coordinator updates this every block it scans.
pub async fn upsert_anchor(
    pool: &PgPool,
    vault_pda: &[u8; 32],
    height: i64,
    root: &[u8; 32],
) -> Result<()> {
    sqlx::query(
        "INSERT INTO sapling_anchor (vault_pda, height, root) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (vault_pda, height) DO UPDATE SET root = EXCLUDED.root",
    )
    .bind(&vault_pda[..])
    .bind(height)
    .bind(&root[..])
    .execute(pool)
    .await
    .context("upsert sapling_anchor")?;
    Ok(())
}

/// Pick the most recent anchor for a vault. Returns `(height, root)`.
pub async fn latest_anchor(
    pool: &PgPool,
    vault_pda: &[u8; 32],
) -> Result<Option<(i64, [u8; 32])>> {
    let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT height, root FROM sapling_anchor \
         WHERE vault_pda = $1 ORDER BY height DESC LIMIT 1",
    )
    .bind(&vault_pda[..])
    .fetch_optional(pool)
    .await
    .context("select latest sapling_anchor")?;
    Ok(row.and_then(|(h, r)| {
        if r.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&r);
            Some((h, arr))
        } else {
            None
        }
    }))
}
