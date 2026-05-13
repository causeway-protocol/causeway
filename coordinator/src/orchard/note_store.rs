//! Postgres-backed Orchard note + nullifier store.
//!
//! The in-memory scanner writes through to these tables so the
//! coordinator survives restarts without a full chain replay. The
//! schema is in `migrations/006_orchard.sql` + `007_orchard_user_partition.sql`.

use anyhow::{Context, Result};
use sqlx::PgPool;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchardNoteRow {
    pub vault_pda: [u8; 32],
    pub note_cmx: [u8; 32],
    pub nullifier: [u8; 32],
    pub value_zat: i64,
    pub rho: [u8; 32],
    pub psi: [u8; 32],
    pub rseed: [u8; 32],
    pub position: i64,
    pub created_at_height: i64,
    pub spent_at_height: Option<i64>,
    pub recipient_diversifier: Option<[u8; 11]>,
}

pub async fn upsert(pool: &PgPool, row: &OrchardNoteRow) -> Result<()> {
    sqlx::query(
        "INSERT INTO orchard_note \
            (vault_pda, note_cmx, nullifier, value_zat, rho, psi, rseed, \
             position, created_at_height, spent_at_height, recipient_diversifier) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         ON CONFLICT (vault_pda, note_cmx) DO UPDATE SET \
            nullifier = EXCLUDED.nullifier, \
            value_zat = EXCLUDED.value_zat, \
            position = EXCLUDED.position, \
            spent_at_height = EXCLUDED.spent_at_height, \
            recipient_diversifier = EXCLUDED.recipient_diversifier",
    )
    .bind(&row.vault_pda[..])
    .bind(&row.note_cmx[..])
    .bind(&row.nullifier[..])
    .bind(row.value_zat)
    .bind(&row.rho[..])
    .bind(&row.psi[..])
    .bind(&row.rseed[..])
    .bind(row.position)
    .bind(row.created_at_height)
    .bind(row.spent_at_height)
    .bind(row.recipient_diversifier.as_ref().map(|d| &d[..]))
    .execute(pool)
    .await
    .context("upsert orchard_note")?;
    Ok(())
}

pub async fn mark_spent(
    pool: &PgPool,
    nullifier: &[u8; 32],
    height: i64,
) -> Result<u64> {
    let result = sqlx::query(
        "UPDATE orchard_note SET spent_at_height = $1 \
         WHERE nullifier = $2 AND spent_at_height IS NULL",
    )
    .bind(height)
    .bind(&nullifier[..])
    .execute(pool)
    .await
    .context("update orchard_note set spent_at_height")?;
    Ok(result.rows_affected())
}

pub async fn record_seen_nullifier(
    pool: &PgPool,
    nullifier: &[u8; 32],
    height: i64,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO orchard_seen_nullifier (nullifier, seen_at_height) \
         VALUES ($1, $2) \
         ON CONFLICT (nullifier) DO NOTHING",
    )
    .bind(&nullifier[..])
    .bind(height)
    .execute(pool)
    .await
    .context("upsert orchard_seen_nullifier")?;
    Ok(())
}

pub async fn unspent_balance_for_vault(
    pool: &PgPool,
    vault_pda: &[u8; 32],
) -> Result<i64> {
    let row: Option<(Option<i64>,)> = sqlx::query_as(
        "SELECT COALESCE(SUM(value_zat), 0)::BIGINT FROM orchard_note \
         WHERE vault_pda = $1 AND spent_at_height IS NULL",
    )
    .bind(&vault_pda[..])
    .fetch_optional(pool)
    .await
    .context("sum orchard_note unspent for vault")?;
    Ok(row.and_then(|(v,)| v).unwrap_or(0))
}

pub async fn unspent_balance_for_user(
    pool: &PgPool,
    vault_pda: &[u8; 32],
    diversifier: &[u8; 11],
) -> Result<i64> {
    let row: Option<(Option<i64>,)> = sqlx::query_as(
        "SELECT COALESCE(SUM(value_zat), 0)::BIGINT FROM orchard_note \
         WHERE vault_pda = $1 \
           AND recipient_diversifier = $2 \
           AND spent_at_height IS NULL",
    )
    .bind(&vault_pda[..])
    .bind(&diversifier[..])
    .fetch_optional(pool)
    .await
    .context("sum orchard_note unspent for user")?;
    Ok(row.and_then(|(v,)| v).unwrap_or(0))
}
