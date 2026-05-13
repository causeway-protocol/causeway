//! Per-vault state for shielded Orchard vaults.
//!
//! Mirror of [`crate::sapling::vault`]. The `OrchardVault` struct lives
//! in memory and is rehydrated from Postgres at coordinator boot. The
//! FVK material (Orchard's `(ak, nk, rivk)` triple, where the FROST
//! group public key IS `ak`) is encrypted at rest with
//! chacha20poly1305 keyed off the coordinator's identity keystore.

use anyhow::{anyhow, Context, Result};
use sqlx::PgPool;

#[derive(Debug, Clone)]
pub struct OrchardVaultRow {
    pub vault_pda: [u8; 32],
    pub epoch: i64,
    /// FROST-RedPallas group public key (the operator-side `ak`).
    pub ak_bytes: [u8; 32],
    /// Encrypted blob containing `(nk, rivk)` — coordinator-only.
    pub fvk_blob_encrypted: Vec<u8>,
    pub network: String,
}

pub async fn upsert(pool: &PgPool, row: &OrchardVaultRow) -> Result<()> {
    sqlx::query(
        "INSERT INTO orchard_vault \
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
    .context("upsert orchard_vault")?;
    Ok(())
}

pub async fn get(
    pool: &PgPool,
    vault_pda: &[u8; 32],
    epoch: i64,
) -> Result<Option<OrchardVaultRow>> {
    let row: Option<(Vec<u8>, i64, Vec<u8>, Vec<u8>, String)> = sqlx::query_as(
        "SELECT vault_pda, epoch, ak_bytes, fvk_blob_encrypted, network \
         FROM orchard_vault WHERE vault_pda = $1 AND epoch = $2",
    )
    .bind(&vault_pda[..])
    .bind(epoch)
    .fetch_optional(pool)
    .await
    .context("select orchard_vault")?;
    row.map(|(pda, epoch, ak, fvk, network)| {
        if pda.len() != 32 {
            return Err(anyhow!("vault_pda not 32 bytes: {}", pda.len()));
        }
        if ak.len() != 32 {
            return Err(anyhow!("ak_bytes not 32 bytes: {}", ak.len()));
        }
        let mut pda_arr = [0u8; 32];
        pda_arr.copy_from_slice(&pda);
        let mut ak_arr = [0u8; 32];
        ak_arr.copy_from_slice(&ak);
        Ok(OrchardVaultRow {
            vault_pda: pda_arr,
            epoch,
            ak_bytes: ak_arr,
            fvk_blob_encrypted: fvk,
            network,
        })
    })
    .transpose()
}
