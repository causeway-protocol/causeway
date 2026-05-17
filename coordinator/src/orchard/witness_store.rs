//! Postgres-backed witness store for Orchard.
//!
//! Mirror of [`crate::sapling::witness_store`] against the
//! `MerkleHashOrchard` commitment-tree shape. The witness blob is the
//! `MerkleHashOrchard` auth-path; the on-disk schema lives in
//! `migrations/006_orchard.sql`.

use anyhow::{Context, Result};
use sqlx::PgPool;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessRecord {
    pub vault_pda: [u8; 32],
    pub note_cmx: [u8; 32],
    pub auth_path: Vec<u8>,
    pub position: i64,
    pub anchor_root: [u8; 32],
    pub advanced_to_height: i64,
}

pub async fn upsert(pool: &PgPool, w: &WitnessRecord) -> Result<()> {
    sqlx::query(
        "INSERT INTO orchard_witness \
            (vault_pda, note_cmx, auth_path, position, anchor_root, advanced_to_height) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (vault_pda, note_cmx) DO UPDATE SET \
            auth_path = EXCLUDED.auth_path, \
            position = EXCLUDED.position, \
            anchor_root = EXCLUDED.anchor_root, \
            advanced_to_height = EXCLUDED.advanced_to_height",
    )
    .bind(&w.vault_pda[..])
    .bind(&w.note_cmx[..])
    .bind(&w.auth_path)
    .bind(w.position)
    .bind(&w.anchor_root[..])
    .bind(w.advanced_to_height)
    .execute(pool)
    .await
    .context("upsert orchard_witness")?;
    Ok(())
}

pub async fn get(
    pool: &PgPool,
    vault_pda: &[u8; 32],
    note_cmx: &[u8; 32],
) -> Result<Option<WitnessRecord>> {
    let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>, i64, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT vault_pda, note_cmx, auth_path, position, anchor_root, advanced_to_height \
         FROM orchard_witness WHERE vault_pda = $1 AND note_cmx = $2",
    )
    .bind(&vault_pda[..])
    .bind(&note_cmx[..])
    .fetch_optional(pool)
    .await
    .context("select orchard_witness")?;
    Ok(row.map(|(pda, cmx, ap, pos, root, adv)| {
        let mut pda_arr = [0u8; 32];
        pda_arr.copy_from_slice(&pda);
        let mut cmx_arr = [0u8; 32];
        cmx_arr.copy_from_slice(&cmx);
        let mut root_arr = [0u8; 32];
        root_arr.copy_from_slice(&root);
        WitnessRecord {
            vault_pda: pda_arr,
            note_cmx: cmx_arr,
            auth_path: ap,
            position: pos,
            anchor_root: root_arr,
            advanced_to_height: adv,
        }
    }))
}
