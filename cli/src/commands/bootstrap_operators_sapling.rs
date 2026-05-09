//! `causeway-demo bootstrap-operators-sapling` — generate
//! per-operator Sapling FROST shares, derive the vault FullViewingKey
//! + payment address, and persist everything to disk for the
//! coordinator + operator daemon mounts.
//!
//! Outputs (all under `<output_dir>`):
//!   - sapling-shares/operator-{0..6}.json      per-operator FROST shares
//!   - sapling-public-key-package.hex           32-byte group public key (ak)
//!   - sapling-public-key-package.json          full PublicKeyPackage (coordinator)
//!   - sapling-vault-fvk.json                   coordinator-only FVK + zaddr
//!
//! The dealer ceremony is single-process v0.1; production replaces it
//! with cross-operator DKG.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use causeway_reddsa::{sapling, share::SaplingShareFile};
use ff::Field;
use rand::{thread_rng, RngCore};
use rand_xorshift::XorShiftRng;
use rand_core::SeedableRng;
use reddsa::frost::redjubjub::keys;
use sapling_crypto::{keys::SpendValidatingKey, Diversifier};
use serde::Serialize;

const N_OP: u16 = 7;
const K_SIG: u16 = 5;

#[derive(Serialize)]
struct PublicKeyPackageJson {
    group_pubkey_hex: String,
    /// participant_id (1..=N_OP) → 32-byte VerifyingShare hex
    group_verifying_shares: HashMap<u16, String>,
}

#[derive(Serialize)]
struct SaplingVaultFvkJson {
    /// 32-byte hex; equal to the FROST group public key.
    ak_hex: String,
    /// 32-byte hex; coordinator-chosen nsk (jubjub::Fr).
    nsk_hex: String,
    /// 32-byte hex; coordinator-chosen ovk.
    ovk_hex: String,
    /// 11-byte hex.
    diversifier_hex: String,
    /// bech32 zregtestsapling/zsapling/ztestsapling encoding.
    payment_address_bech32: String,
    /// Raw 43-byte payload of the bech32 above.
    payment_address_raw_hex: String,
    /// Network: "regtest" | "testnet" | "mainnet".
    network: String,
}

pub fn run(output_dir: &Path, network: &str) -> Result<()> {
    let (hrp, network_label) = match network {
        "mainnet" => ("zs", "mainnet"),
        "testnet" => ("ztestsapling", "testnet"),
        "regtest" | "" => ("zregtestsapling", "regtest"),
        other => anyhow::bail!(
            "unknown sapling network '{other}'; expected regtest|testnet|mainnet"
        ),
    };
    let mut rng = thread_rng();
    let (shares, pubkey_package) = keys::generate_with_dealer(
        N_OP,
        K_SIG,
        keys::IdentifierList::Default,
        &mut rng,
    )
    .context("dealer keygen for Sapling")?;

    let shares_dir = output_dir.join("sapling-shares");
    std::fs::create_dir_all(&shares_dir).with_context(|| format!("mkdir {}", shares_dir.display()))?;

    let group_pubkey: [u8; 32] = pubkey_package.group_public().serialize();
    let group_pubkey_hex = hex::encode(group_pubkey);

    let mut group_verifying_shares = HashMap::new();
    for (id, vs) in pubkey_package.signer_pubkeys().iter() {
        let id_u16 = causeway_reddsa::share::identifier_to_u16(id)
            .context("decode FROST identifier as u16")?;
        group_verifying_shares.insert(id_u16, hex::encode(vs.serialize()));
    }

    for (id, share) in shares {
        let kp = sapling::KeyPackage::try_from(share).context("validate share")?;
        let participant_id = causeway_reddsa::share::identifier_to_u16(&id)
            .context("decode FROST identifier as u16")?;
        let envelope = SaplingShareFile::from_packages(participant_id, &kp, &pubkey_package)
            .map_err(|e| anyhow!("build SaplingShareFile: {e}"))?;
        // Operator daemons read by 0-based index (`operator-{index}.json`)
        // while FROST identifiers run 1..=N. Map participant_id N → file
        // operator-(N-1) so operator-0 picks up the share whose FROST
        // identifier is 1.
        let operator_index = participant_id
            .checked_sub(1)
            .ok_or_else(|| anyhow!("participant_id 0 not allowed"))?;
        let path = shares_dir.join(format!("operator-{operator_index}.json"));
        let json = serde_json::to_string_pretty(&envelope).context("serialize SaplingShareFile")?;
        std::fs::write(&path, json).with_context(|| format!("write {}", path.display()))?;
    }

    std::fs::write(output_dir.join("sapling-public-key-package.hex"), &group_pubkey_hex)
        .context("write sapling-public-key-package.hex")?;

    let pkp_json = PublicKeyPackageJson {
        group_pubkey_hex: group_pubkey_hex.clone(),
        group_verifying_shares,
    };
    std::fs::write(
        output_dir.join("sapling-public-key-package.json"),
        serde_json::to_string_pretty(&pkp_json).context("serialize PublicKeyPackageJson")?,
    )
    .context("write sapling-public-key-package.json")?;

    // ---- Vault FVK + payment address derivation ----
    // ak = FROST group public key. nsk + ovk are coordinator-chosen
    // (uniformly random). Diversifier is rejection-sampled until
    // to_payment_address succeeds.
    let ak = SpendValidatingKey::temporary_zcash_from_bytes(&group_pubkey)
        .ok_or_else(|| anyhow!("temporary_zcash_from_bytes rejected ak (not in prime-order subgroup)"))?;

    let mut seed = [0u8; 16];
    rng.fill_bytes(&mut seed);
    let mut xrng = XorShiftRng::from_seed(seed);
    let nsk = jubjub::Fr::random(&mut xrng);
    let nsk_bytes_repr = jubjub::Fr::to_bytes(&nsk);
    let nsk_hex = hex::encode(nsk_bytes_repr);

    let pgk = sapling_crypto::keys::ProofGenerationKey { ak: ak.clone(), nsk };
    let viewing_key = pgk.to_viewing_key();

    let mut ovk_bytes = [0u8; 32];
    xrng.fill_bytes(&mut ovk_bytes);
    let ovk_hex = hex::encode(ovk_bytes);

    let (diversifier, payment_address) = loop {
        let mut d = [0u8; 11];
        xrng.fill_bytes(&mut d);
        let div = Diversifier(d);
        if let Some(p) = viewing_key.to_payment_address(div) {
            break (div, p);
        }
    };
    let raw43: [u8; 43] = payment_address.to_bytes();
    let bech32_addr = bech32::encode::<bech32::Bech32>(
        bech32::Hrp::parse(hrp).map_err(|e| anyhow!("hrp: {e}"))?,
        &raw43,
    )
    .map_err(|e| anyhow!("bech32 encode: {e}"))?;

    let fvk_json = SaplingVaultFvkJson {
        ak_hex: group_pubkey_hex.clone(),
        nsk_hex,
        ovk_hex,
        diversifier_hex: hex::encode(diversifier.0),
        payment_address_bech32: bech32_addr.clone(),
        payment_address_raw_hex: hex::encode(raw43),
        network: network_label.to_string(),
    };
    std::fs::write(
        output_dir.join("sapling-vault-fvk.json"),
        serde_json::to_string_pretty(&fvk_json).context("serialize SaplingVaultFvkJson")?,
    )
    .context("write sapling-vault-fvk.json")?;

    println!("  ✓ wrote 7 Sapling shares to {}", shares_dir.display());
    println!("  ✓ group_pubkey_hex {}…{}", &group_pubkey_hex[..8], &group_pubkey_hex[56..]);
    println!("  ✓ vault zaddr      {}", bech32_addr);
    Ok(())
}
