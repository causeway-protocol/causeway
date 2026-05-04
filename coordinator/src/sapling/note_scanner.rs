//! Per-vault note scanner. Walks compact blocks via lightwalletd,
//! attempts trial-decryption of each Sapling output against the
//! vault's `ivk`, and persists matched notes into `sapling_note`.

use anyhow::{Context, Result};
use sqlx::PgPool;

#[derive(Debug, Clone)]
pub struct DecryptedNote {
    pub vault_pda: [u8; 32],
    pub note_cmu: [u8; 32],
    pub nullifier: [u8; 32],
    pub value_zat: i64,
    pub rcm: [u8; 32],
    pub position: i64,
    pub created_at_height: i64,
}

/// Insert a decrypted note. Idempotent on the (vault_pda, note_cmu)
/// primary key — re-scanning the same block does nothing.
pub async fn upsert_note(pool: &PgPool, n: &DecryptedNote) -> Result<()> {
    sqlx::query(
        "INSERT INTO sapling_note \
            (vault_pda, note_cmu, nullifier, value_zat, rcm, position, created_at_height) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (vault_pda, note_cmu) DO NOTHING",
    )
    .bind(&n.vault_pda[..])
    .bind(&n.note_cmu[..])
    .bind(&n.nullifier[..])
    .bind(n.value_zat)
    .bind(&n.rcm[..])
    .bind(n.position)
    .bind(n.created_at_height)
    .execute(pool)
    .await
    .context("upsert sapling_note")?;
    Ok(())
}

/// Mark a nullifier as seen on chain at the given height. If the
/// nullifier matches a known note, also flip the note's
/// `spent_at_height`.
pub async fn mark_nullifier_seen(
    pool: &PgPool,
    nullifier: &[u8; 32],
    seen_at_height: i64,
) -> Result<()> {
    let mut tx = pool.begin().await.context("begin nullifier tx")?;
    sqlx::query(
        "INSERT INTO sapling_seen_nullifier (nullifier, seen_at_height) \
         VALUES ($1, $2) ON CONFLICT (nullifier) DO NOTHING",
    )
    .bind(&nullifier[..])
    .bind(seen_at_height)
    .execute(&mut *tx)
    .await
    .context("insert sapling_seen_nullifier")?;
    sqlx::query(
        "UPDATE sapling_note SET spent_at_height = $2 \
         WHERE nullifier = $1 AND spent_at_height IS NULL",
    )
    .bind(&nullifier[..])
    .bind(seen_at_height)
    .execute(&mut *tx)
    .await
    .context("flip sapling_note spent_at_height")?;
    tx.commit().await.context("commit nullifier tx")?;
    Ok(())
}

/// Returns sum of unspent note values for a vault.
pub async fn unspent_balance(pool: &PgPool, vault_pda: &[u8; 32]) -> Result<i64> {
    let row: Option<(Option<i64>,)> = sqlx::query_as(
        "SELECT SUM(value_zat) FROM sapling_note \
         WHERE vault_pda = $1 AND spent_at_height IS NULL",
    )
    .bind(&vault_pda[..])
    .fetch_optional(pool)
    .await
    .context("select sum sapling_note")?;
    Ok(row.and_then(|(s,)| s).unwrap_or(0))
}
