//! Coordinator-side runtime state for the Sapling vault.
//!
//! Loads the FullViewingKey + payment address from
//! `sapling-vault-fvk.json`, the FROST PublicKeyPackage from
//! `sapling-public-key-package.json`, and the Groth16 prover params.
//! Spawns the note-scanner background task pinned to the vault IVK.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use causeway_reddsa::sapling;
use frost_rerandomized::frost_core::{
    frost::keys::{PublicKeyPackage, VerifyingShare},
    VerifyingKey,
};
use sapling_crypto::{
    keys::{FullViewingKey, NullifierDerivingKey, OutgoingViewingKey, SpendValidatingKey, ViewingKey},
    Diversifier, PaymentAddress,
};
use serde::Deserialize;

use crate::sapling::note_scanner::SaplingScannerHandle;
use crate::sapling::prover::SaplingProverHost;

#[derive(Deserialize)]
struct PublicKeyPackageJson {
    group_pubkey_hex: String,
    group_verifying_shares: HashMap<u16, String>,
}

#[derive(Deserialize)]
struct SaplingVaultFvkJson {
    ak_hex: String,
    nsk_hex: String,
    ovk_hex: String,
    diversifier_hex: String,
    payment_address_bech32: String,
    payment_address_raw_hex: String,
    network: String,
}

pub struct SaplingRuntimeState {
    pub vault_fvk: FullViewingKey,
    pub vault_payment_address: PaymentAddress,
    pub diversifier: Diversifier,
    pub nsk_bytes: [u8; 32],
    pub pubkey_package: sapling::PublicKeyPackage,
    pub scanner: SaplingScannerHandle,
    pub prover: Arc<SaplingProverHost>,
    pub network: String,
}

impl SaplingRuntimeState {
    pub async fn load_from_disk(
        fvk_path: &Path,
        pkp_path: &Path,
        spend_params: &Path,
        output_params: &Path,
    ) -> Result<Self> {
        let fvk_raw = std::fs::read_to_string(fvk_path)
            .with_context(|| format!("read sapling-vault-fvk.json at {}", fvk_path.display()))?;
        let fvk_json: SaplingVaultFvkJson = serde_json::from_str(&fvk_raw)
            .context("parse sapling-vault-fvk.json")?;
        let ak_bytes: [u8; 32] = decode_hex32(&fvk_json.ak_hex, "ak_hex")?;
        let nsk_bytes: [u8; 32] = decode_hex32(&fvk_json.nsk_hex, "nsk_hex")?;
        let ovk_bytes: [u8; 32] = decode_hex32(&fvk_json.ovk_hex, "ovk_hex")?;
        let mut diversifier_bytes = [0u8; 11];
        let diversifier_raw = hex::decode(&fvk_json.diversifier_hex)
            .context("decode diversifier hex")?;
        if diversifier_raw.len() != 11 {
            return Err(anyhow!("diversifier_hex not 11 bytes"));
        }
        diversifier_bytes.copy_from_slice(&diversifier_raw);

        let ak = SpendValidatingKey::temporary_zcash_from_bytes(&ak_bytes)
            .ok_or_else(|| anyhow!("ak bytes not in jubjub prime-order subgroup"))?;
        let nsk = jubjub_scalar_from_bytes(&nsk_bytes)
            .ok_or_else(|| anyhow!("nsk bytes not a valid jubjub scalar"))?;
        let pgk = sapling_crypto::keys::ProofGenerationKey { ak: ak.clone(), nsk };
        let viewing_key = pgk.to_viewing_key();
        let nk_inner = viewing_key.nk;
        let vk = ViewingKey { ak, nk: nk_inner };
        let vault_fvk = FullViewingKey {
            vk,
            ovk: OutgoingViewingKey(ovk_bytes),
        };

        let diversifier = Diversifier(diversifier_bytes);
        let vault_payment_address = vault_fvk
            .vk
            .to_payment_address(diversifier)
            .ok_or_else(|| anyhow!("FVK to_payment_address rejected diversifier"))?;
        let raw43 = vault_payment_address.to_bytes();
        let raw43_hex = hex::encode(raw43);
        if raw43_hex != fvk_json.payment_address_raw_hex {
            return Err(anyhow!(
                "vault FVK doesn't reproduce the recorded payment address (raw_hex mismatch)"
            ));
        }

        let pkp_raw = std::fs::read_to_string(pkp_path)
            .with_context(|| format!("read {}", pkp_path.display()))?;
        let pkp_json: PublicKeyPackageJson =
            serde_json::from_str(&pkp_raw).context("parse sapling pkp json")?;
        let group_pubkey_bytes: [u8; 32] = decode_hex32(&pkp_json.group_pubkey_hex, "group_pubkey_hex")?;
        if group_pubkey_bytes != ak_bytes {
            return Err(anyhow!(
                "sapling pkp group_pubkey != FVK ak (vault state inconsistent)"
            ));
        }
        let group_public = VerifyingKey::deserialize(group_pubkey_bytes)
            .map_err(|e| anyhow!("VerifyingKey::deserialize: {e}"))?;
        let mut signer_pubkeys = HashMap::new();
        for (id_u16, vs_hex) in &pkp_json.group_verifying_shares {
            let id = causeway_reddsa::share::identifier_from_u16(*id_u16)
                .map_err(|e| anyhow!("identifier_from_u16({id_u16}): {e}"))?;
            let vs_bytes: [u8; 32] = decode_hex32(vs_hex, "verifying share")?;
            let vs = VerifyingShare::deserialize(vs_bytes)
                .map_err(|e| anyhow!("VerifyingShare::deserialize: {e}"))?;
            signer_pubkeys.insert(id, vs);
        }
        let pubkey_package = PublicKeyPackage::new(signer_pubkeys, group_public);

        let prover =
            Arc::new(SaplingProverHost::load_from_paths(spend_params, output_params).await?);

        let scanner = SaplingScannerHandle::new(vault_fvk.vk.ivk());

        Ok(Self {
            vault_fvk,
            vault_payment_address,
            diversifier,
            nsk_bytes,
            pubkey_package,
            scanner,
            prover,
            network: fvk_json.network,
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

fn jubjub_scalar_from_bytes(bytes: &[u8; 32]) -> Option<jubjub::Scalar> {
    use ff::PrimeField;
    let opt = jubjub::Scalar::from_repr(*bytes);
    if opt.is_some().into() {
        Some(opt.unwrap())
    } else {
        None
    }
}

/// Suppress unused warning for `NullifierDerivingKey` import — keeping
/// the import explicit so future spend-side nullifier handling has the
/// type already in scope.
#[allow(dead_code)]
fn _touch_nk(_n: NullifierDerivingKey) {}
