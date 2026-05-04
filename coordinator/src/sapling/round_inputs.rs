//! Signing-request → (note, witness) lookup.
//!
//! When the coordinator receives a `RunSigningRound` request for
//! `asset = Sapling`, it has the request's `sighash_to_sign` and
//! `vault_pda`. To build the unsigned Sapling spend bundle, it
//! needs:
//!   1. The note(s) the spend is over (from `sapling_note`).
//!   2. The matching auth-path / witness (from `sapling_witness`).
//!   3. The anchor root (from `sapling_anchor`).
//!
//! Selection policy in v0.1: pick the single largest unspent note
//! that covers `(value + fee)`. Multi-input consolidation is the
//! shielded-spike test 4 path — supported by the same primitive
//! once `sapling_note::select_for_amount` returns a Vec instead of
//! the largest single.

use anyhow::{anyhow, Context, Result};
use sqlx::PgPool;

use crate::sapling::{anchor, witness_store, witness_store::WitnessRecord};

#[derive(Debug, Clone)]
pub struct SaplingRoundContext {
    pub note_cmu: [u8; 32],
    pub note_value_zat: i64,
    pub note_position: i64,
    pub witness: WitnessRecord,
    pub anchor_height: i64,
    pub anchor_root: [u8; 32],
}

/// Pick the single largest unspent note for `vault_pda` that has
/// value ≥ `min_value_zat`. Returns `None` if no such note exists.
pub async fn pick_note_and_witness(
    pool: &PgPool,
    vault_pda: &[u8; 32],
    min_value_zat: i64,
) -> Result<Option<SaplingRoundContext>> {
    let row: Option<(Vec<u8>, i64, i64)> = sqlx::query_as(
        "SELECT note_cmu, value_zat, position FROM sapling_note \
         WHERE vault_pda = $1 \
           AND spent_at_height IS NULL \
           AND value_zat >= $2 \
         ORDER BY value_zat DESC LIMIT 1",
    )
    .bind(&vault_pda[..])
    .bind(min_value_zat)
    .fetch_optional(pool)
    .await
    .context("select sapling_note for spend")?;

    let (cmu_raw, value, position) = match row {
        Some(r) => r,
        None => return Ok(None),
    };
    let mut note_cmu = [0u8; 32];
    if cmu_raw.len() != 32 {
        return Err(anyhow!("note_cmu wrong size: {}", cmu_raw.len()));
    }
    note_cmu.copy_from_slice(&cmu_raw);

    let witness = witness_store::get(pool, vault_pda, &note_cmu)
        .await?
        .ok_or_else(|| anyhow!("note has no witness — coordinator scan incomplete"))?;
    let (anchor_height, anchor_root) = anchor::latest_anchor(pool, vault_pda)
        .await?
        .ok_or_else(|| anyhow!("no anchor recorded for vault"))?;

    Ok(Some(SaplingRoundContext {
        note_cmu,
        note_value_zat: value,
        note_position: position,
        witness,
        anchor_height,
        anchor_root,
    }))
}
