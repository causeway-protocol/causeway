//! Per-user ETH address derivation.
//!
//! Inputs:
//!   * vault threshold pubkey (33-byte compressed secp256k1) — read
//!     from `bootstrap/public-key-eth.hex`
//!   * tenant program id (32 bytes) — committed `tenant-demo` program ID
//!   * derivation path canonical bytes — for the per-user demo this is
//!     `[0x01, 0x20, ...alice.pubkey]` (single-segment user pubkey)
//!
//! Output: 20-byte ETH address with EIP-55 checksum casing.
//!
//! Math (mirrors `coordinator::compute_tweaked_eth_pubkey`):
//!
//!     P_int = vault_pk + t_causeway · G
//!         where t_causeway = SHA256("causeway:tweak:v1" || 0x01
//!                                    || tenant_program_id
//!                                    || derivation_path_canonical) mod n
//!     addr  = keccak256(uncompressed(P_int))[12..]
//!
//! Note: ETH does NOT apply BIP-341 TapTweak — the chain stops at
//! the Causeway tweak. The 20-byte address is what users send funds
//! to and what `vault.eth_operator_addresses` will check against on
//! chain.

use std::path::Path;

use anyhow::{Context, Result};
use k256::elliptic_curve::scalar::FromUintUnchecked;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{EncodedPoint, ProjectivePoint, PublicKey, Scalar, U256};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::solana_tx::tenant_demo_program_id;

/// Derive the per-user ETH vault address for `(vault_pubkey, tenant,
/// path_canonical)`. Returns the 20-byte address and the EIP-55
/// checksummed `0x...` string.
pub fn derive_user_eth_address(
    bootstrap_dir: &Path,
    user_pubkey: &solana_sdk::pubkey::Pubkey,
) -> Result<([u8; 20], String, [u8; 33])> {
    let vault_pk = read_eth_vault_pubkey(bootstrap_dir)?;
    let tenant_id = tenant_demo_program_id()?.to_bytes();

    let user_bytes: [u8; 32] = user_pubkey.to_bytes();
    let mut path_canonical = Vec::with_capacity(2 + 32);
    path_canonical.push(0x01u8);
    path_canonical.push(32u8);
    path_canonical.extend_from_slice(&user_bytes);

    let tweaked = compute_tweaked(&vault_pk, &tenant_id, &path_canonical)?;
    let addr_bytes = eth_address_from_compressed_pubkey(&tweaked)?;
    let addr_str = eip55_checksum(&addr_bytes);
    Ok((addr_bytes, addr_str, tweaked))
}

pub fn read_eth_vault_pubkey(bootstrap_dir: &Path) -> Result<[u8; 33]> {
    let path = bootstrap_dir.join("public-key-eth.hex");
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("read {}", path.display()))?;
    let bytes = hex::decode(raw.trim()).context("decode public-key-eth hex")?;
    if bytes.len() != 33 {
        anyhow::bail!("public-key-eth.hex must be 33 bytes, got {}", bytes.len());
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn compute_tweaked(
    vault_pubkey: &[u8; 33],
    tenant_program_id: &[u8; 32],
    derivation_path_canonical: &[u8],
) -> Result<[u8; 33]> {
    let mut hasher = Sha256::new();
    hasher.update(b"causeway:tweak:v1");
    hasher.update([1u8]); // AssetId::Eth
    hasher.update(tenant_program_id);
    hasher.update(derivation_path_canonical);
    let tweak_bytes = hasher.finalize();
    let tweak = Scalar::from_uint_unchecked(U256::from_be_slice(&tweak_bytes));

    let encoded =
        EncodedPoint::from_bytes(vault_pubkey).context("decode vault pubkey")?;
    let pk: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .context("invalid vault pubkey on curve")?;
    let tweaked_point = (ProjectivePoint::from(pk) + ProjectivePoint::GENERATOR * tweak).to_affine();
    let tweaked_encoded = tweaked_point.to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(tweaked_encoded.as_bytes());
    Ok(out)
}

fn eth_address_from_compressed_pubkey(compressed: &[u8; 33]) -> Result<[u8; 20]> {
    let encoded = EncodedPoint::from_bytes(compressed).context("decode pubkey")?;
    let pk: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .context("invalid pubkey")?;
    let uncompressed = pk.to_encoded_point(false);
    let xy = &uncompressed.as_bytes()[1..];
    use sha3::Digest;
    let mut hasher = Keccak256::new();
    hasher.update(xy);
    let h = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..]);
    Ok(out)
}

/// EIP-55 checksum casing for a 20-byte ETH address.
pub fn eip55_checksum(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    use sha3::Digest;
    let mut hasher = Keccak256::new();
    hasher.update(lower.as_bytes());
    let hash = hasher.finalize();
    let hash_hex = hex::encode(hash);

    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        if c.is_ascii_alphabetic() {
            let nibble = u8::from_str_radix(&hash_hex[i..i + 1], 16).unwrap_or(0);
            if nibble >= 8 {
                out.push(c.to_ascii_uppercase());
            } else {
                out.push(c);
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_checksum_matches_known_vector() {
        // From EIP-55 spec — known test vector for a sample address.
        let bytes = hex::decode("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&bytes);
        let s = eip55_checksum(&arr);
        assert_eq!(s, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
    }
}
