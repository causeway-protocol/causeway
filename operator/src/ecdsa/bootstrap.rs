//! Load ETH share + secp256k1 identity from disk at boot.
//!
//! Two on-disk artefacts are read:
//!
//!   `<share_path>` — JSON file with this operator's cait-sith
//!     `KeygenOutput` (private_share + public_key) plus participant
//!     index. Produced by the `bootstrap-operators-eth` CLI.
//!
//!   `<eth_identity_path>` — 32-byte raw secp256k1 secret used for
//!     the per-operator ETH address that lands in
//!     `vault.eth_operator_addresses`. Different from the Ed25519
//!     identity (which signs the I4 attestation); same operator,
//!     two key types.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use cait_sith::KeygenOutput;
use ed25519_dalek::SigningKey;
use k256::elliptic_curve::scalar::FromUintUnchecked;
use k256::{ProjectivePoint, Scalar, Secp256k1, SecretKey, U256};
use serde::Deserialize;

use super::state::EcdsaState;

#[derive(Debug, Deserialize)]
pub struct EthShareFile {
    pub participant_index: u16,
    /// 32-byte private share, hex-encoded big-endian.
    pub private_share_hex: String,
    /// 33-byte compressed public key, hex-encoded.
    pub public_key_hex: String,
    pub asset: String,
    pub epoch: u32,
    pub k_sig: u8,
    pub n_op: u8,
    pub vault_pubkey_hex: String,
}

/// Read an ETH share + secp256k1 identity from disk; reuse the
/// supplied Ed25519 identity (same per-operator process).
pub fn load_ecdsa_state(
    share_path: &Path,
    eth_identity_path: &Path,
    ed25519_identity: Arc<SigningKey>,
) -> Result<Arc<EcdsaState>> {
    let raw = std::fs::read_to_string(share_path)
        .with_context(|| format!("read ETH share file at {}", share_path.display()))?;
    let share: EthShareFile = serde_json::from_str(&raw).context("parse ETH share JSON")?;

    let private_bytes = hex::decode(&share.private_share_hex).context("decode private_share")?;
    if private_bytes.len() != 32 {
        anyhow::bail!("private_share must be 32 bytes, got {}", private_bytes.len());
    }
    let private_share = Scalar::from_uint_unchecked(U256::from_be_slice(&private_bytes));

    let pk_bytes = hex::decode(&share.public_key_hex).context("decode public_key")?;
    if pk_bytes.len() != 33 {
        anyhow::bail!("public_key must be 33 bytes (compressed), got {}", pk_bytes.len());
    }
    let public_key = decode_affine_compressed(&pk_bytes)?;

    let key_package = KeygenOutput::<Secp256k1> {
        private_share,
        public_key,
    };

    let identity_bytes = std::fs::read(eth_identity_path).with_context(|| {
        format!("read ETH identity at {}", eth_identity_path.display())
    })?;
    if identity_bytes.len() != 32 {
        anyhow::bail!(
            "ETH identity must be 32 bytes, got {}",
            identity_bytes.len()
        );
    }
    let mut secret_arr = [0u8; 32];
    secret_arr.copy_from_slice(&identity_bytes);
    let secret_key =
        SecretKey::from_bytes(&secret_arr.into()).context("invalid secp256k1 secret")?;

    Ok(Arc::new(EcdsaState {
        key_package,
        participant_index: share.participant_index,
        identity: ed25519_identity,
        eth_identity_secret: Arc::new(secret_key),
    }))
}

fn decode_affine_compressed(bytes: &[u8]) -> Result<k256::AffinePoint> {
    use k256::elliptic_curve::sec1::FromEncodedPoint;
    use k256::{EncodedPoint, PublicKey};

    let encoded = EncodedPoint::from_bytes(bytes).context("invalid SEC1 encoding")?;
    let pk: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .context("decompressed point not on curve")?;
    Ok(ProjectivePoint::from(pk).to_affine())
}

/// Derive the 20-byte EIP-55 (lowercase, no checksum here — UI does
/// casing) Ethereum address from a secp256k1 public key.
pub fn eth_address_from_pubkey(pk: &k256::AffinePoint) -> [u8; 20] {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use sha3::{Digest, Keccak256};
    let encoded = pk.to_encoded_point(false); // uncompressed: 0x04 || X || Y
    let xy = &encoded.as_bytes()[1..];
    let mut hasher = Keccak256::new();
    hasher.update(xy);
    let h = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..]);
    out
}
