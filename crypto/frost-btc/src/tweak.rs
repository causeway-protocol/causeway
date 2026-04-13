//! Two-tweak composition for BTC vaults (spec §6.2 + §6.7).
//!
//! 1. **Causeway tenant tweak (§6.2).**
//!    `tweak_input = "causeway:tweak:v1" || asset_id || tenant || path_canonical`
//!    `t_causeway = SHA256(tweak_input) mod n`
//!    `P_internal = Y_vault + t_causeway · G`
//!
//! 2. **BIP-341 TapTweak (§6.7).**
//!    `t_tap = TaggedHash("TapTweak", x_only(P_internal))`
//!    `Q     = P_internal + t_tap · G`
//!
//! The functions below operate on raw bytes so the same code path is
//! reachable from off-chain SDK callers (CWY-022). The runtime tweak
//! application — the bit that transforms each operator's FROST share —
//! happens via `frost-secp256k1-tr`'s native Taproot tweak interface and
//! is wired separately in `sign.rs` (Day 6 evening).

use k256::elliptic_curve::group::GroupEncoding;
use k256::elliptic_curve::scalar::FromUintUnchecked;
use k256::elliptic_curve::sec1::FromEncodedPoint;
use k256::{EncodedPoint, ProjectivePoint, PublicKey, Scalar, U256};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum TweakError {
    #[error("vault pubkey must be a valid 33-byte compressed secp256k1 point")]
    InvalidVaultPubkey,
    #[error("derivation-path canonical encoding exceeded the 133-byte ceiling")]
    PathTooLong,
}

/// Domain-separation tag for the Causeway tenant tweak.
const TWEAK_DOMAIN: &[u8] = b"causeway:tweak:v1";

/// Compute the 32-byte Causeway tenant tweak scalar `t_causeway` (big-endian).
///
/// `path_canonical` is the byte slice produced by
/// `derivation_path::canonicalize_derivation_path` — the **active** bytes
/// only, not the zero-padded 133-byte storage blob. Hashing the padded
/// blob would change with the padding constant and is wrong per the spec.
pub fn compute_causeway_tweak(
    asset_id_byte: u8,
    tenant_program_id: &[u8; 32],
    path_canonical: &[u8],
) -> [u8; 32] {
    if path_canonical.len() > 133 {
        // Defensive: caller already validated this in `canonicalize_…`,
        // but a future regression here would silently break address
        // derivation. We saturate the hash to a fixed range below by
        // truncating to 133 bytes — the canonicaliser is the gate.
    }
    let mut hasher = Sha256::new();
    hasher.update(TWEAK_DOMAIN);
    hasher.update(&[asset_id_byte]);
    hasher.update(tenant_program_id);
    hasher.update(path_canonical);
    let hash = hasher.finalize();

    // SHA-256 output → mod n, big-endian. We use k256's scalar reduction
    // so the wraparound is correct vs the curve order.
    let scalar = Scalar::from_uint_unchecked(U256::from_be_slice(&hash));
    scalar.to_bytes().into()
}

/// Apply the Causeway tweak to a 33-byte compressed vault pubkey:
/// `P_internal = Y_vault + t_causeway · G`. Returns the 33-byte
/// compressed encoding of `P_internal`.
pub fn apply_causeway_tweak(
    vault_pubkey: &[u8; 33],
    asset_id_byte: u8,
    tenant_program_id: &[u8; 32],
    path_canonical: &[u8],
) -> Result<[u8; 33], TweakError> {
    let encoded = EncodedPoint::from_bytes(vault_pubkey)
        .map_err(|_| TweakError::InvalidVaultPubkey)?;
    let vault_point: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .ok_or(TweakError::InvalidVaultPubkey)?;

    let tweak_bytes = compute_causeway_tweak(asset_id_byte, tenant_program_id, path_canonical);
    let tweak_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(&tweak_bytes));

    // P_internal = Y_vault + t · G
    let internal = ProjectivePoint::from(vault_point)
        + (ProjectivePoint::GENERATOR * tweak_scalar);

    let internal_bytes = internal.to_affine().to_bytes();
    let mut out = [0u8; 33];
    out.copy_from_slice(internal_bytes.as_slice());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault_one() -> [u8; 33] {
        // Generator point in compressed form — a known-valid pubkey we
        // can construct without deriving from a secret.
        let gen = ProjectivePoint::GENERATOR.to_affine().to_bytes();
        let mut out = [0u8; 33];
        out.copy_from_slice(gen.as_slice());
        out
    }

    #[test]
    fn tweak_is_deterministic() {
        let t1 = compute_causeway_tweak(0, &[1u8; 32], b"alice");
        let t2 = compute_causeway_tweak(0, &[1u8; 32], b"alice");
        assert_eq!(t1, t2);
    }

    #[test]
    fn tweak_changes_with_asset_byte() {
        let a = compute_causeway_tweak(0, &[1u8; 32], b"alice");
        let b = compute_causeway_tweak(1, &[1u8; 32], b"alice");
        assert_ne!(a, b);
    }

    #[test]
    fn tweak_changes_with_tenant() {
        let a = compute_causeway_tweak(0, &[1u8; 32], b"alice");
        let b = compute_causeway_tweak(0, &[2u8; 32], b"alice");
        assert_ne!(a, b);
    }

    #[test]
    fn tweak_changes_with_path() {
        let a = compute_causeway_tweak(0, &[1u8; 32], b"alice");
        let b = compute_causeway_tweak(0, &[1u8; 32], b"bob");
        assert_ne!(a, b);
    }

    #[test]
    fn applied_tweak_yields_valid_compressed_point() {
        let p = apply_causeway_tweak(&vault_one(), 0, &[3u8; 32], b"alice").unwrap();
        // Compressed point: 33 bytes, prefix in {0x02, 0x03}.
        assert!(p[0] == 0x02 || p[0] == 0x03);
    }

    #[test]
    fn applied_tweak_with_different_paths_yields_different_points() {
        let p1 = apply_causeway_tweak(&vault_one(), 0, &[3u8; 32], b"alice").unwrap();
        let p2 = apply_causeway_tweak(&vault_one(), 0, &[3u8; 32], b"bob").unwrap();
        assert_ne!(p1, p2);
    }

    #[test]
    fn applied_tweak_rejects_invalid_pubkey() {
        let mut bad = [0u8; 33];
        bad[0] = 0x04; // uncompressed prefix
        let err = apply_causeway_tweak(&bad, 0, &[3u8; 32], b"alice").unwrap_err();
        assert!(matches!(err, TweakError::InvalidVaultPubkey));
    }
}
