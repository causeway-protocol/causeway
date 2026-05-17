//! Coordinator-side runtime state for the Orchard vault.
//!
//! Loads the FullViewingKey from `orchard-vault-fvk.json` (which
//! carries `ak ‖ nk ‖ rivk` as 3 × 32-byte hex strings — the format
//! the bootstrap CLI writes), the FROST PublicKeyPackage from
//! `orchard-public-key-package.json`, and the Halo 2 ProvingKey. The
//! scanner starts pinned to the vault's IVK.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use causeway_reddsa::orchard as reddsa_orchard;
use frost_rerandomized::frost_core::{
    frost::keys::{PublicKeyPackage, VerifyingShare},
    VerifyingKey,
};
use orchard::keys::{Diversifier, FullViewingKey, Scope};
use orchard::Address as OrchardAddress;
use serde::Deserialize;

use crate::orchard::note_scanner::OrchardScannerHandle;
use crate::orchard::prover::OrchardProverHost;

#[derive(Deserialize)]
struct PublicKeyPackageJson {
    group_pubkey_hex: String,
    group_verifying_shares: HashMap<u16, String>,
}

#[derive(Deserialize)]
struct OrchardVaultFvkJson {
    /// 32-byte hex. The FROST-RedPallas group pubkey (also the
    /// orchard FVK's `ak` byte slice after rejection sampling).
    ak_hex: String,
    /// 32-byte hex. Coordinator-held nullifier-deriving key.
    nk_hex: String,
    /// 32-byte hex. Coordinator-held random-IVK component.
    rivk_hex: String,
    diversifier_hex: String,
    payment_address_bech32: String,
    payment_address_raw_hex: String,
    network: String,
}

/// Maximum blocks the anchor selected for a spend can lag behind scanner
/// tip. Orchard consensus accepts roots from the last 100 blocks
/// (`zcash_protocol::consensus::MAX_NOTE_COMMITMENT_TREE_AGE`); we cap
/// at 80 to leave room for: FROST round (~30s), lwd send_transaction
/// (~1s), and zcashd mempool acceptance + first-block inclusion
/// (~75-150s). At 75s/block, 20 blocks of margin = ~25 minutes — enough
/// to absorb a momentarily-slow operator without losing the session.
///
/// Enforced at Prepare (control handler before spawn_blocking prove)
/// and at Run (re-checked from the cached `OrchardSession.anchor_height`).
pub const MAX_ANCHOR_AGE_BLOCKS: u64 = 80;

/// Concurrency cap on Halo 2 prove tasks. Each prove ~12s release and
/// ~400 MB peak heap; 4 simultaneous proves ≈ 1.6 GB and keeps the
/// blocking pool free for tokio's other tenants.
pub const PROVER_PERMITS: usize = 4;

pub struct OrchardRuntimeState {
    pub vault_fvk: FullViewingKey,
    pub vault_payment_address: OrchardAddress,
    pub diversifier: Diversifier,
    pub nk_bytes: [u8; 32],
    pub rivk_bytes: [u8; 32],
    pub pubkey_package: reddsa_orchard::PublicKeyPackage,
    pub scanner: OrchardScannerHandle,
    pub prover: Arc<OrchardProverHost>,
    pub prover_pool: Arc<crate::orchard::prover::OrchardProverPool>,
    pub network: String,
    pub lwd_url: String,
}

impl OrchardRuntimeState {
    pub async fn load_from_disk(
        fvk_path: &Path,
        pkp_path: &Path,
        lwd_url: String,
    ) -> Result<Self> {
        let fvk_raw = std::fs::read_to_string(fvk_path)
            .with_context(|| format!("read orchard-vault-fvk.json at {}", fvk_path.display()))?;
        let fvk_json: OrchardVaultFvkJson =
            serde_json::from_str(&fvk_raw).context("parse orchard-vault-fvk.json")?;
        let ak_bytes: [u8; 32] = decode_hex32(&fvk_json.ak_hex, "ak_hex")?;
        let nk_bytes: [u8; 32] = decode_hex32(&fvk_json.nk_hex, "nk_hex")?;
        let rivk_bytes: [u8; 32] = decode_hex32(&fvk_json.rivk_hex, "rivk_hex")?;
        let mut diversifier_bytes = [0u8; 11];
        let diversifier_raw =
            hex::decode(&fvk_json.diversifier_hex).context("decode diversifier hex")?;
        if diversifier_raw.len() != 11 {
            return Err(anyhow!("diversifier_hex not 11 bytes"));
        }
        diversifier_bytes.copy_from_slice(&diversifier_raw);

        // Reconstruct the FullViewingKey from (ak, nk, rivk) bytes.
        // orchard 0.13 exposes `FullViewingKey::from_bytes(&[u8; 96])`
        // — bootstrap rejection-sampled (nk, rivk) until the FVK was
        // valid, so this should succeed on the persisted blob.
        let mut fvk_bytes = [0u8; 96];
        fvk_bytes[..32].copy_from_slice(&ak_bytes);
        fvk_bytes[32..64].copy_from_slice(&nk_bytes);
        fvk_bytes[64..96].copy_from_slice(&rivk_bytes);
        let vault_fvk = FullViewingKey::from_bytes(&fvk_bytes)
            .ok_or_else(|| anyhow!("orchard FullViewingKey::from_bytes rejected vault triple"))?;

        let diversifier = Diversifier::from_bytes(diversifier_bytes);
        let vault_payment_address = vault_fvk.address(diversifier, Scope::External);
        let raw43 = vault_payment_address.to_raw_address_bytes();
        let raw43_hex = hex::encode(raw43);
        if raw43_hex != fvk_json.payment_address_raw_hex {
            return Err(anyhow!(
                "orchard FVK doesn't reproduce the recorded payment address (raw_hex mismatch)"
            ));
        }

        let pkp_raw = std::fs::read_to_string(pkp_path)
            .with_context(|| format!("read {}", pkp_path.display()))?;
        let pkp_json: PublicKeyPackageJson =
            serde_json::from_str(&pkp_raw).context("parse orchard pkp json")?;
        let group_pubkey_bytes: [u8; 32] =
            decode_hex32(&pkp_json.group_pubkey_hex, "group_pubkey_hex")?;
        if group_pubkey_bytes != ak_bytes {
            return Err(anyhow!(
                "orchard pkp group_pubkey != FVK ak (vault state inconsistent)"
            ));
        }
        let group_public = VerifyingKey::deserialize(group_pubkey_bytes)
            .map_err(|e| anyhow!("VerifyingKey::deserialize: {e}"))?;
        let mut signer_pubkeys = HashMap::new();
        for (id_u16, vs_hex) in &pkp_json.group_verifying_shares {
            let id = causeway_reddsa::orchard_share::identifier_from_u16(*id_u16)
                .map_err(|e| anyhow!("identifier_from_u16({id_u16}): {e}"))?;
            let vs_bytes: [u8; 32] = decode_hex32(vs_hex, "verifying share")?;
            let vs = VerifyingShare::deserialize(vs_bytes)
                .map_err(|e| anyhow!("VerifyingShare::deserialize: {e}"))?;
            signer_pubkeys.insert(id, vs);
        }
        let pubkey_package = PublicKeyPackage::new(signer_pubkeys, group_public);

        let prover = Arc::new(OrchardProverHost::build().await?);
        let prover_pool = Arc::new(crate::orchard::prover::OrchardProverPool::new(
            PROVER_PERMITS,
        ));

        let ivk = vault_fvk.to_ivk(Scope::External);
        let scanner = OrchardScannerHandle::new(ivk, vault_fvk.clone());

        let _ = fvk_json.payment_address_bech32;
        Ok(Self {
            vault_fvk,
            vault_payment_address,
            diversifier,
            nk_bytes,
            rivk_bytes,
            pubkey_package,
            scanner,
            prover,
            prover_pool,
            network: fvk_json.network,
            lwd_url,
        })
    }
}

fn decode_hex32(s: &str, label: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(s).with_context(|| format!("decode hex for {label}"))?;
    if raw.len() != 32 {
        return Err(anyhow!("{label} not 32 bytes (got {})", raw.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}
