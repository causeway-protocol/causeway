//! Postgres-backed witness store.
//!
//! Per spike-G we store auth-path bytes directly (1024 bytes per
//! note) rather than the whole BridgeTree. Coordinator restart
//! rehydrates from this table — no full chain rescan needed for
//! routine reconnects. Re-orgs are detected by `anchor_root`
//! mismatch.

use anyhow::{Context, Result};
use sqlx::PgPool;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessRecord {
    pub vault_pda: [u8; 32],
    pub note_cmu: [u8; 32],
    pub auth_path: Vec<u8>,
    pub position: i64,
    pub anchor_root: [u8; 32],
    pub advanced_to_height: i64,
}

pub async fn upsert(pool: &PgPool, w: &WitnessRecord) -> Result<()> {
    sqlx::query(
        "INSERT INTO sapling_witness \
            (vault_pda, note_cmu, auth_path, position, anchor_root, advanced_to_height) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (vault_pda, note_cmu) DO UPDATE SET \
            auth_path = EXCLUDED.auth_path, \
            position = EXCLUDED.position, \
            anchor_root = EXCLUDED.anchor_root, \
            advanced_to_height = EXCLUDED.advanced_to_height",
    )
    .bind(&w.vault_pda[..])
    .bind(&w.note_cmu[..])
    .bind(&w.auth_path)
    .bind(w.position)
    .bind(&w.anchor_root[..])
    .bind(w.advanced_to_height)
    .execute(pool)
    .await
    .context("upsert sapling_witness")?;
    Ok(())
}

pub async fn get(
    pool: &PgPool,
    vault_pda: &[u8; 32],
    note_cmu: &[u8; 32],
) -> Result<Option<WitnessRecord>> {
    let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>, i64, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT vault_pda, note_cmu, auth_path, position, anchor_root, advanced_to_height \
         FROM sapling_witness WHERE vault_pda = $1 AND note_cmu = $2",
    )
    .bind(&vault_pda[..])
    .bind(&note_cmu[..])
    .fetch_optional(pool)
    .await
    .context("select sapling_witness")?;
    Ok(row.map(|(pda, cmu, ap, pos, root, adv)| {
        let mut pda_arr = [0u8; 32];
        pda_arr.copy_from_slice(&pda);
        let mut cmu_arr = [0u8; 32];
        cmu_arr.copy_from_slice(&cmu);
        let mut root_arr = [0u8; 32];
        root_arr.copy_from_slice(&root);
        WitnessRecord {
            vault_pda: pda_arr,
            note_cmu: cmu_arr,
            auth_path: ap,
            position: pos,
            anchor_root: root_arr,
            advanced_to_height: adv,
        }
    }))
}
