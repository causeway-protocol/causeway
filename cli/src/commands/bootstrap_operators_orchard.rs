//! `causeway-demo bootstrap-operators-orchard` — generate per-operator
//! Orchard FROST-RedPallas shares, derive a vault FullViewingKey
//! anchored to the FROST group public key, and persist everything to
//! disk for the coordinator + operator mounts.
//!
//! Outputs (all under `<output_dir>`):
//!   - orchard-shares/operator-{0..6}.json   per-operator FROST shares
//!   - orchard-public-key-package.hex        32-byte FROST group public key
//!   - orchard-public-key-package.json       full PublicKeyPackage (coordinator)
//!   - orchard-vault-fvk.json                coordinator-only FVK + zaddr
//!
//! FVK construction pattern (matches the spike's test 23): the FROST
//! DKG produces `ak` (group pubkey). We rejection-sample random
//! `(nk, rivk)` candidates until `FullViewingKey::from_bytes(&[ak ‖ nk
//! ‖ rivk])` accepts. Empirically the first candidate succeeds ~99%
//! of the time; with a fresh FROST keygen each outer loop we converge
//! in ≤2 outer attempts.
//!
//! The dealer ceremony is single-process v0.1; production replaces it
//! with cross-operator DKG.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use causeway_reddsa::{orchard as reddsa_orchard, orchard_share::OrchardShareFile};
use ff::{Field, PrimeField};
use orchard::keys::{Diversifier, FullViewingKey, Scope};
use pasta_curves::pallas;
use rand::rngs::OsRng;
use rand::thread_rng;
use reddsa::frost::redpallas::keys;
use serde::Serialize;

const N_OP: u16 = 7;
const K_SIG: u16 = 5;
const MAX_OUTER_ATTEMPTS: u32 = 32;
const MAX_INNER_ATTEMPTS: u32 = 256;

#[derive(Serialize)]
struct PublicKeyPackageJson {
    group_pubkey_hex: String,
    /// participant_id (1..=N_OP) → 32-byte VerifyingShare hex
    group_verifying_shares: HashMap<u16, String>,
}

#[derive(Serialize)]
struct OrchardVaultFvkJson {
    /// 32-byte hex; the FROST-RedPallas group public key (== orchard `ak`).
    ak_hex: String,
    /// 32-byte hex; coordinator-chosen `nk` (Pallas base element).
    nk_hex: String,
    /// 32-byte hex; coordinator-chosen `rivk` (Pallas scalar).
    rivk_hex: String,
    /// 11-byte hex.
    diversifier_hex: String,
    /// `uorchard{main,test,reg}` bech32m encoding of the raw 43-byte
    /// address. Not a canonical Unified Address — see control.rs for
    /// the encoding rationale.
    payment_address_bech32: String,
    /// Raw 43-byte payload (diversifier(11) ‖ pk_d(32)).
    payment_address_raw_hex: String,
    /// Network: "regtest" | "testnet" | "mainnet".
    network: String,
}

pub fn run(output_dir: &Path, network: &str) -> Result<()> {
    let (hrp, network_label) = match network {
        "mainnet" => ("uorchardmain", "mainnet"),
        "testnet" => ("uorchardtest", "testnet"),
        "regtest" | "" => ("uorchardreg", "regtest"),
        other => anyhow::bail!(
            "unknown orchard network '{other}'; expected regtest|testnet|mainnet"
        ),
    };
    let mut sys_rng = thread_rng();

    // ---- Outer loop: re-run FROST DKG until we find an `ak` that
    // pairs with valid (nk, rivk) for a usable FVK.
    let mut fvk_opt: Option<FullViewingKey> = None;
    let mut frost_state: Option<(
        HashMap<reddsa_orchard::Identifier, reddsa_orchard::KeyPackage>,
        reddsa_orchard::PublicKeyPackage,
        [u8; 32], // nk
        [u8; 32], // rivk
        [u8; 32], // ak
    )> = None;

    for outer in 0..MAX_OUTER_ATTEMPTS {
        let (shares, pubkey_package) = keys::generate_with_dealer(
            N_OP,
            K_SIG,
            keys::IdentifierList::Default,
            &mut sys_rng,
        )
        .context("dealer keygen for Orchard")?;
        let kps: HashMap<reddsa_orchard::Identifier, reddsa_orchard::KeyPackage> = shares
            .into_iter()
            .map(|(id, s)| {
                Ok::<_, anyhow::Error>((id, reddsa_orchard::KeyPackage::try_from(s)?))
            })
            .collect::<Result<_>>()?;
        let ak_bytes: [u8; 32] = pubkey_package.group_public().serialize();

        // (nk, rivk) are the nullifier-deriving key and IVK randomizer of
        // the vault FVK. Sample them from OsRng directly — XorShift seeded
        // from 16 bytes would reduce key-material strength to 128 bits.
        let mut key_rng = OsRng;
        for _ in 0..MAX_INNER_ATTEMPTS {
            let mut bytes = [0u8; 96];
            bytes[..32].copy_from_slice(&ak_bytes);
            bytes[32..64].copy_from_slice(&pallas::Base::random(&mut key_rng).to_repr());
            bytes[64..96].copy_from_slice(&pallas::Scalar::random(&mut key_rng).to_repr());
            if let Some(v) = FullViewingKey::from_bytes(&bytes) {
                let mut nk_bytes = [0u8; 32];
                nk_bytes.copy_from_slice(&bytes[32..64]);
                let mut rivk_bytes = [0u8; 32];
                rivk_bytes.copy_from_slice(&bytes[64..96]);
                fvk_opt = Some(v);
                frost_state = Some((kps, pubkey_package, nk_bytes, rivk_bytes, ak_bytes));
                eprintln!(
                    "  ✓ Orchard FVK constructed (outer attempt {})",
                    outer + 1
                );
                break;
            }
        }
        if fvk_opt.is_some() {
            break;
        }
    }
    let (key_packages, pubkey_package, nk_bytes, rivk_bytes, ak_bytes) =
        frost_state.ok_or_else(|| {
            anyhow!("FROST DKG + FVK rejection sampling exhausted attempts")
        })?;
    let fvk = fvk_opt.expect("frost_state Some implies fvk_opt Some");

    let shares_dir = output_dir.join("orchard-shares");
    std::fs::create_dir_all(&shares_dir)
        .with_context(|| format!("mkdir {}", shares_dir.display()))?;

    let group_pubkey_hex = hex::encode(ak_bytes);
    let mut group_verifying_shares = HashMap::new();
    for (id, vs) in pubkey_package.signer_pubkeys().iter() {
        let id_u16 = causeway_reddsa::orchard_share::identifier_to_u16(id)
            .context("decode FROST identifier as u16")?;
        group_verifying_shares.insert(id_u16, hex::encode(vs.serialize()));
    }

    for (id, kp) in key_packages.iter() {
        let participant_id = causeway_reddsa::orchard_share::identifier_to_u16(id)
            .context("decode FROST identifier as u16")?;
        let envelope = OrchardShareFile::from_packages(participant_id, kp, &pubkey_package)
            .map_err(|e| anyhow!("build OrchardShareFile: {e}"))?;
        let operator_index = participant_id
            .checked_sub(1)
            .ok_or_else(|| anyhow!("participant_id 0 not allowed"))?;
        let path = shares_dir.join(format!("operator-{operator_index}.json"));
        let json =
            serde_json::to_string_pretty(&envelope).context("serialize OrchardShareFile")?;
        std::fs::write(&path, json).with_context(|| format!("write {}", path.display()))?;
    }

    std::fs::write(
        output_dir.join("orchard-public-key-package.hex"),
        &group_pubkey_hex,
    )
    .context("write orchard-public-key-package.hex")?;

    let pkp_json = PublicKeyPackageJson {
        group_pubkey_hex: group_pubkey_hex.clone(),
        group_verifying_shares,
    };
    std::fs::write(
        output_dir.join("orchard-public-key-package.json"),
        serde_json::to_string_pretty(&pkp_json).context("serialize PublicKeyPackageJson")?,
    )
    .context("write orchard-public-key-package.json")?;

    // ---- Default diversifier: zeros. Per-user addresses derive at
    //      runtime via crate::orchard::diversifier in the coordinator.
    let div = Diversifier::from_bytes([0u8; 11]);
    let addr = fvk.address(div, Scope::External);
    let raw43 = addr.to_raw_address_bytes();
    let bech32_addr = bech32::encode::<bech32::Bech32m>(
        bech32::Hrp::parse(hrp).map_err(|e| anyhow!("hrp: {e}"))?,
        &raw43,
    )
    .map_err(|e| anyhow!("bech32m encode: {e}"))?;

    let fvk_json = OrchardVaultFvkJson {
        ak_hex: group_pubkey_hex.clone(),
        nk_hex: hex::encode(nk_bytes),
        rivk_hex: hex::encode(rivk_bytes),
        diversifier_hex: hex::encode(div.as_array()),
        payment_address_bech32: bech32_addr.clone(),
        payment_address_raw_hex: hex::encode(raw43),
        network: network_label.to_string(),
    };
    std::fs::write(
        output_dir.join("orchard-vault-fvk.json"),
        serde_json::to_string_pretty(&fvk_json).context("serialize OrchardVaultFvkJson")?,
    )
    .context("write orchard-vault-fvk.json")?;

    println!("  ✓ wrote 7 Orchard shares to {}", shares_dir.display());
    println!(
        "  ✓ group_pubkey_hex {}…{}",
        &group_pubkey_hex[..8],
        &group_pubkey_hex[56..]
    );
    println!("  ✓ vault uorchard   {}", bech32_addr);
    Ok(())
}
