//! `causeway-demo bootstrap-operators-sapling` — generate
//! per-operator Sapling FROST shares + persist them to disk for the
//! operator-daemon mounts.
//!
//! Mirrors `bootstrap_operators` (BTC) and `bootstrap_operators_eth`
//! / `bootstrap_operators_zec`. v0.1 uses the trusted-dealer path so
//! the bootstrap CLI is single-process; production deployments would
//! drive a real DKG through the operator gRPC channel (the spike
//! `causeway-research/sdk-spike/cross-proc-frost/` proved that path
//! works end-to-end at <100ms median per round).

use std::path::Path;

use anyhow::{Context, Result};
use causeway_reddsa::{sapling, share::SaplingShareFile};
use rand::thread_rng;
use reddsa::frost::redjubjub::keys;

const N_OP: u16 = 7;
const K_SIG: u16 = 5;

pub fn run(output_dir: &Path) -> Result<()> {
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

    let group_pubkey = pubkey_package.group_public().serialize();
    let group_pubkey_hex = hex::encode(group_pubkey);
    std::fs::write(output_dir.join("public-key-sapling.hex"), &group_pubkey_hex)
        .context("write public-key-sapling.hex")?;

    for (id, share) in shares {
        let kp = sapling::KeyPackage::try_from(share).context("validate share")?;
        let participant_id = causeway_reddsa::share::identifier_to_u16(&id)
            .context("decode FROST identifier as u16")?;
        let envelope = SaplingShareFile::from_packages(participant_id, &kp, &pubkey_package)
            .context("build SaplingShareFile")?;
        let path = shares_dir.join(format!("operator-{participant_id}.json"));
        let json = serde_json::to_string_pretty(&envelope).context("serialize SaplingShareFile")?;
        std::fs::write(&path, json).with_context(|| format!("write {}", path.display()))?;
    }

    println!(
        "  ✓ wrote 7 Sapling shares to {} (group_pubkey {}…)",
        shares_dir.display(),
        &group_pubkey_hex[..16]
    );
    Ok(())
}
