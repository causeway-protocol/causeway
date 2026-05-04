//! Per-vault state for shielded Sapling vaults.
//!
//! The `SaplingVault` struct lives in memory and is rehydrated from
//! Postgres at coordinator boot. The FVK material is encrypted at
//! rest (chacha20poly1305 with a key derived from the coordinator's
//! identity keystore) — only this process ever sees it in clear.

use anyhow::{anyhow, Context, Result};
use sqlx::PgPool;

#[derive(Debug, Clone)]
pub struct SaplingVaultRow {
    pub vault_pda: [u8; 32],
    pub epoch: i64,
    pub ak_bytes: [u8; 32],
    pub fvk_blob_encrypted: Vec<u8>,
    pub network: String,
}

pub async fn upsert(pool: &PgPool, row: &SaplingVaultRow) -> Result<()> {
    sqlx::query(
        "INSERT INTO sapling_vault \
            (vault_pda, epoch, ak_bytes, fvk_blob_encrypted, network) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (vault_pda, epoch) DO UPDATE SET \
            ak_bytes = EXCLUDED.ak_bytes, \
            fvk_blob_encrypted = EXCLUDED.fvk_blob_encrypted, \
            network = EXCLUDED.network",
    )
    .bind(&row.vault_pda[..])
    .bind(row.epoch)
    .bind(&row.ak_bytes[..])
    .bind(&row.fvk_blob_encrypted[..])
    .bind(&row.network)
    .execute(pool)
    .await
    .context("upsert sapling_vault")?;
    Ok(())
}

pub async fn get(
    pool: &PgPool,
    vault_pda: &[u8; 32],
    epoch: i64,
) -> Result<Option<SaplingVaultRow>> {
    let row: Option<(Vec<u8>, i64, Vec<u8>, Vec<u8>, String)> = sqlx::query_as(
        "SELECT vault_pda, epoch, ak_bytes, fvk_blob_encrypted, network \
         FROM sapling_vault WHERE vault_pda = $1 AND epoch = $2",
    )
    .bind(&vault_pda[..])
    .bind(epoch)
    .fetch_optional(pool)
    .await
    .context("select sapling_vault")?;
    row.map(|(pda, epoch, ak, fvk, network)| {
        let mut pda_arr = [0u8; 32];
        if pda.len() != 32 {
            return Err(anyhow!("vault_pda not 32 bytes: {}", pda.len()));
        }
        pda_arr.copy_from_slice(&pda);
        let mut ak_arr = [0u8; 32];
        if ak.len() != 32 {
            return Err(anyhow!("ak_bytes not 32 bytes: {}", ak.len()));
        }
        ak_arr.copy_from_slice(&ak);
        Ok(SaplingVaultRow {
            vault_pda: pda_arr,
            epoch,
            ak_bytes: ak_arr,
            fvk_blob_encrypted: fvk,
            network,
        })
    })
    .transpose()
}
