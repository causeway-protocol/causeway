//! Causeway tweak applied to a Sapling FROST group public key.
//!
//! Per spec §6.2 the per-(tenant, derivation_path) tweak `t` is
//! `SHA256("causeway:tweak:v1" || asset_byte || tenant || path)`.
//! For Sapling the asset byte is the new `AssetId::Sapling` (3); for
//! Orchard it'll be 4. The tweaked group public key becomes the
//! per-user vault's `ak` — the `SpendValidatingKey` in Sapling
//! notation. Off-chain, the coordinator stores the same scalar
//! alongside `nsk`/`nk`/`rivk` to derive the per-user FullViewingKey.
//!
//! NOTE: this is the *signature-side* tweak. The SNARK witness sees
//! the post-tweak `ak`; the FROST signers never need to know about
//! the tweak — they sign with their pre-tweak shares against a
//! sighash whose verifying key has been locally tweaked at the
//! coordinator.

use group::{Group, GroupEncoding};
use jubjub::{Fr, SubgroupPoint};
use sha2::{Digest, Sha256};

/// Asset byte for Sapling spend-auth. Mirrors the on-chain
/// `AssetId::Sapling` discriminant we'll add in M2.0 day 4.
pub const ASSET_SAPLING: u8 = 3;

/// Compute the 32-byte SHA-256-mod-r tweak scalar.
pub fn compute_tweak_bytes(
    asset_byte: u8,
    tenant: &[u8; 32],
    derivation_path: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"causeway:tweak:v1");
    hasher.update([asset_byte]);
    hasher.update(tenant);
    hasher.update(derivation_path);
    let hash = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

/// Apply the Causeway tweak to a 32-byte Sapling `ak` (group public
/// verifying key on the Jubjub subgroup). Returns the byte form of
/// the post-tweak `ak'`.
pub fn apply_sapling_tweak(
    ak_bytes: [u8; 32],
    asset_byte: u8,
    tenant: &[u8; 32],
    derivation_path: &[u8],
) -> Result<[u8; 32], &'static str> {
    // Decode `ak` as a Jubjub subgroup point. `SubgroupPoint`
    // implements `GroupEncoding` whose `from_bytes` returns
    // `CtOption<Self>` after the prime-order subgroup check.
    let ak_opt = SubgroupPoint::from_bytes(&ak_bytes);
    if bool::from(ak_opt.is_none()) {
        return Err("invalid ak bytes (not on Jubjub subgroup)");
    }
    let ak = ak_opt.unwrap();

    // Tweak scalar: SHA-256 hash, reduced mod r. We need a constant-
    // time reduction; jubjub's `Fr::from_bytes_wide` does that with a
    // 64-byte input (treated as little-endian). Since our hash is 32
    // bytes, zero-pad the high half to embed it as a 64-byte LE int
    // before the wide reduction.
    let tweak_bytes = compute_tweak_bytes(asset_byte, tenant, derivation_path);
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&tweak_bytes);
    let t = Fr::from_bytes_wide(&wide);

    // ak' = ak + t · G
    let g = SubgroupPoint::generator();
    let new_ak = ak + g * t;
    let bytes = new_ak.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes.as_ref());
    Ok(out)
}
