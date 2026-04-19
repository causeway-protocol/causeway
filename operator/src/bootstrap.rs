//! Operator share + identity bootstrap.
//!
//! At startup the operator reads two files:
//!
//! * `CAUSEWAY_OPERATOR_SHARE_PATH` — a JSON blob containing the
//!   serialized FROST `KeyPackage` + `PublicKeyPackage` and the
//!   operator's 1..=7 participant index.
//! * `CAUSEWAY_OPERATOR_IDENTITY_PATH` — a 32-byte raw Ed25519 secret
//!   key (binary, no encoding).
//!
//! For the M1 local-stack demo, both files are produced by the
//! `causeway-demo bootstrap-operators` CLI command, which runs DKG
//! in-process and writes per-operator share files into a directory
//! the compose stack mounts.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use causeway_frost_btc::frost;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::state::SigningState;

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

/// Load the share + identity from disk and return a fully-populated
/// `SigningState`. Both files must exist; missing files are a fatal
/// boot error.
pub fn load_signing_state(share_path: &Path, identity_path: &Path) -> Result<Arc<SigningState>> {
    let share_raw = std::fs::read_to_string(share_path)
        .with_context(|| format!("read share file at {}", share_path.display()))?;
    let share: OperatorShareFile =
        serde_json::from_str(&share_raw).context("parse share file JSON")?;

    let kp_bytes = hex::decode(&share.key_package_hex).context("decode key_package hex")?;
    let key_package =
        frost::keys::KeyPackage::deserialize(&kp_bytes).context("deserialize KeyPackage")?;
    let pkp_bytes =
        hex::decode(&share.public_key_package_hex).context("decode public_key_package hex")?;
    let public_key_package = frost::keys::PublicKeyPackage::deserialize(&pkp_bytes)
        .context("deserialize PublicKeyPackage")?;

    let identity_bytes = std::fs::read(identity_path)
        .with_context(|| format!("read identity file at {}", identity_path.display()))?;
    if identity_bytes.len() != 32 {
        anyhow::bail!(
            "identity file at {} has wrong length: {} (want 32)",
            identity_path.display(),
            identity_bytes.len()
        );
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&identity_bytes);
    let identity = SigningKey::from_bytes(&secret);

    Ok(Arc::new(SigningState::new(
        key_package,
        public_key_package,
        share.participant_index,
        identity,
    )))
}

/// Write a share file. Used by the `bootstrap-operators` CLI to populate
/// the operators' mounted share directories.
pub fn write_share_file(path: &Path, share: &OperatorShareFile) -> Result<()> {
    let json = serde_json::to_string_pretty(share)?;
    std::fs::write(path, json).with_context(|| format!("write share to {}", path.display()))?;
    Ok(())
}

/// Write a 32-byte raw Ed25519 secret key.
pub fn write_identity(path: &Path, secret: &[u8; 32]) -> Result<()> {
    std::fs::write(path, secret)
        .with_context(|| format!("write identity to {}", path.display()))?;
    Ok(())
}
