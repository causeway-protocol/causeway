//! Signing-request → (note, witness, anchor) lookup for Orchard.
//!
//! When the coordinator receives a `PrepareUserOrchardSpend` /
//! `RunOrchardSigningRound` request, it pulls these inputs from the
//! in-memory scanner (`OrchardScannerHandle::pick_note_for_spend_*`).
//! For coordinator-restart resilience the same data is mirrored to
//! Postgres via `note_store` + `witness_store` + `anchor`.
//!
//! Selection policy in v0.1: pick the single largest unspent note
//! addressed to the user's diversifier that covers `(value + fee)`.

use anyhow::{anyhow, Context, Result};
use sqlx::PgPool;

use crate::orchard::{anchor, witness_store, witness_store::WitnessRecord};

#[derive(Debug, Clone)]
pub struct OrchardRoundContext {
    pub note_cmx: [u8; 32],
    pub note_value_zat: i64,
    pub note_position: i64,
    pub witness: WitnessRecord,
    pub anchor_height: i64,
    pub anchor_root: [u8; 32],
}

/// Postgres-backed: pick the largest unspent note for `vault_pda` that
/// has value ≥ `min_value_zat`. Returns `None` if no such note exists.
/// The scanner is the authoritative source at runtime; this query is
/// for the post-restart rehydrate path.
pub async fn pick_note_and_witness(
    pool: &PgPool,
    vault_pda: &[u8; 32],
    min_value_zat: i64,
) -> Result<Option<OrchardRoundContext>> {
    let row: Option<(Vec<u8>, i64, i64)> = sqlx::query_as(
        "SELECT note_cmx, value_zat, position FROM orchard_note \
         WHERE vault_pda = $1 \
           AND spent_at_height IS NULL \
           AND value_zat >= $2 \
         ORDER BY value_zat DESC LIMIT 1",
    )
    .bind(&vault_pda[..])
    .bind(min_value_zat)
    .fetch_optional(pool)
    .await
    .context("select orchard_note for spend")?;

    let (cmx_raw, value, position) = match row {
        Some(r) => r,
        None => return Ok(None),
    };
    let mut note_cmx = [0u8; 32];
    if cmx_raw.len() != 32 {
        return Err(anyhow!("note_cmx wrong size: {}", cmx_raw.len()));
    }
    note_cmx.copy_from_slice(&cmx_raw);

    let witness = witness_store::get(pool, vault_pda, &note_cmx)
        .await?
        .ok_or_else(|| anyhow!("note has no witness — coordinator scan incomplete"))?;
    let (anchor_height, anchor_root) = anchor::latest_anchor(pool, vault_pda)
        .await?
        .ok_or_else(|| anyhow!("no anchor recorded for vault"))?;

    Ok(Some(OrchardRoundContext {
        note_cmx,
        note_value_zat: value,
        note_position: position,
        witness,
        anchor_height,
        anchor_root,
    }))
}
