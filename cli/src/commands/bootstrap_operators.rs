//! `causeway-demo bootstrap-operators` — run DKG + persist per-operator
//! shares + identities to disk so the operator daemons can boot.
//!
//! Output layout (under `--output-dir`):
//!
//! ```text
//! <output-dir>/
//!   public-key-package.hex            (vault verifying-key bundle)
//!   roster.json                       (operator-index → identity pubkey hex)
//!   shares/operator-{i}.json          (per-op KeyPackage + PublicKeyPackage)
//!   identities/operator-{i}.key       (32-byte raw ed25519 secret)
//! ```
//!
//! The operator Dockerfile mounts `<output-dir>/shares/operator-{i}.json`
//! and `<output-dir>/identities/operator-{i}.key` at the conventional
//! container paths.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use causeway_frost_btc::dkg::run_in_process_dkg;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct OperatorShareFile {
    pub participant_index: u16,
    pub key_package_hex: String,
    pub public_key_package_hex: String,
    pub asset: String,
    pub epoch: u32,
    pub k_sig: u8,
    pub n_op: u8,
    pub vault_pubkey_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RosterEntry {
    pub operator_index: u8,
    pub participant_index: u16,
    pub identity_pubkey_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Roster {
    pub asset: String,
    pub epoch: u32,
    pub k_sig: u8,
    pub n_op: u8,
    pub vault_pubkey_hex: String,
    pub operators: Vec<RosterEntry>,
}

pub fn run(asset: &str, epoch: u32, k_sig: u16, n_op: u16, output_dir: &Path) -> Result<()> {
    if k_sig != 5 || n_op != 7 {
        anyhow::bail!("M1 freeze: only k_sig=5, n_op=7 supported (got {k_sig}-of-{n_op})");
    }
    let outcome = run_in_process_dkg(asset, epoch, k_sig, n_op).context("DKG ceremony failed")?;
    let pkp_bytes = outcome
        .public_key_package
        .serialize()
        .context("serialize PublicKeyPackage")?;
    let pkp_hex = hex::encode(&pkp_bytes);
    let vault_pubkey_hex = outcome.transcript.verifying_key_hex.clone();

    let shares_dir = output_dir.join("shares");
    let identities_dir = output_dir.join("identities");
    std::fs::create_dir_all(&shares_dir)?;
    std::fs::create_dir_all(&identities_dir)?;

    std::fs::write(output_dir.join("public-key-package.hex"), &pkp_hex)
        .context("write public-key-package.hex")?;

    let mut roster = Roster {
        asset: asset.to_string(),
        epoch,
        k_sig: k_sig as u8,
        n_op: n_op as u8,
        vault_pubkey_hex: vault_pubkey_hex.clone(),
        operators: Vec::new(),
    };

    let mut rng = OsRng;
    for (op_idx, share) in outcome.shares.iter().enumerate() {
        let kp_bytes = share
            .key_package
            .serialize()
            .context("serialize KeyPackage")?;
        let share_file = OperatorShareFile {
            participant_index: share.participant_index,
            key_package_hex: hex::encode(&kp_bytes),
            public_key_package_hex: pkp_hex.clone(),
            asset: asset.to_string(),
            epoch,
            k_sig: k_sig as u8,
            n_op: n_op as u8,
            vault_pubkey_hex: vault_pubkey_hex.clone(),
        };
        let share_path = shares_dir.join(format!("operator-{op_idx}.json"));
        std::fs::write(&share_path, serde_json::to_string_pretty(&share_file)?)
            .with_context(|| format!("write {}", share_path.display()))?;

        // Generate or reuse identity key.
        let identity_path = identities_dir.join(format!("operator-{op_idx}.key"));
        let identity = if identity_path.exists() {
            let bytes = std::fs::read(&identity_path)?;
            if bytes.len() != 32 {
                anyhow::bail!("existing identity has wrong length: {}", bytes.len());
            }
            let mut secret = [0u8; 32];
            secret.copy_from_slice(&bytes);
            SigningKey::from_bytes(&secret)
        } else {
            let mut secret = [0u8; 32];
            rng.fill_bytes(&mut secret);
            std::fs::write(&identity_path, secret).with_context(|| {
                format!("write identity to {}", identity_path.display())
            })?;
            SigningKey::from_bytes(&secret)
        };

        roster.operators.push(RosterEntry {
            operator_index: op_idx as u8,
            participant_index: share.participant_index,
            identity_pubkey_hex: hex::encode(identity.verifying_key().to_bytes()),
        });
    }

    let roster_path = output_dir.join("roster.json");
    std::fs::write(&roster_path, serde_json::to_string_pretty(&roster)?)
        .context("write roster.json")?;

    println!("bootstrap complete:");
    println!("  vault pubkey: {vault_pubkey_hex}");
    println!("  shares written: {}", shares_dir.display());
    println!("  identities written: {}", identities_dir.display());
    println!("  roster: {}", roster_path.display());
    Ok(())
}

pub fn output_root() -> PathBuf {
    PathBuf::from(
        std::env::var("CAUSEWAY_BOOTSTRAP_OUTPUT").unwrap_or_else(|_| "./bootstrap".into()),
    )
}
