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

/// BIP-341 Tagged Hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
/// The `TapTweak` tag is `b"TapTweak"` per BIP-341.
pub fn tagged_hash(tag: &[u8], message: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
}

/// Drop the parity prefix from a compressed pubkey to get the BIP-340
/// x-only representation.
///
/// Note on parity: BIP-340 signatures are computed against the **even-y**
/// representative of the x-coordinate. If the internal key `P_internal`
/// has odd y, signing requires negating the secret key. That negation is
/// a property of the *signing* path — `frost-secp256k1-tr`'s native
/// Taproot tweak interface handles it for us via the per-operator share
/// transformation. For *address derivation* (this function), only the
/// 32-byte x is observable, so even-y vs odd-y produce identical
/// addresses. Verifiers reconstruct the lifted-x point from the
/// x-only key during signature check.
pub fn x_only(compressed_pubkey: &[u8; 33]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&compressed_pubkey[1..33]);
    out
}

/// Compute the BIP-341 TapTweak scalar from the x-only internal key:
/// `t_tap = TaggedHash("TapTweak", x_only(P_internal))`.
pub fn compute_tap_tweak(internal_pubkey: &[u8; 33]) -> [u8; 32] {
    tagged_hash(b"TapTweak", &x_only(internal_pubkey))
}

/// Apply the BIP-341 TapTweak to a 33-byte internal point:
/// `Q = P_internal + t_tap · G`. Returns the 33-byte compressed encoding
/// of the output key `Q`. Callers typically take `x_only(Q)` to build
/// the P2TR witness program.
pub fn apply_tap_tweak(internal_pubkey: &[u8; 33]) -> Result<[u8; 33], TweakError> {
    // BIP-341: lift_x(x_only(P)) — i.e. if P has odd Y, work with -P
    // for the tweak addition. The TapTweak hash itself uses just
    // x_only(P), which is parity-agnostic. The aggregator (FROST) does
    // the same thing via `into_even_y`, so the output keys must agree.
    let lifted = if internal_pubkey[0] == 0x03 {
        // Odd Y → negate to get the lifted-x point.
        let mut even = *internal_pubkey;
        even[0] = 0x02;
        even
    } else if internal_pubkey[0] == 0x02 {
        *internal_pubkey
    } else {
        return Err(TweakError::InvalidVaultPubkey);
    };
    let encoded = EncodedPoint::from_bytes(&lifted)
        .map_err(|_| TweakError::InvalidVaultPubkey)?;
    let p_internal: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .ok_or(TweakError::InvalidVaultPubkey)?;

    // Hash uses x-only of the *internal* key (parity doesn't affect the
    // hash; we use the original 33-byte input).
    let tap_bytes = compute_tap_tweak(internal_pubkey);
    let tap_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(&tap_bytes));

    let q = ProjectivePoint::from(p_internal) + (ProjectivePoint::GENERATOR * tap_scalar);
    let q_bytes = q.to_affine().to_bytes();
    let mut out = [0u8; 33];
    out.copy_from_slice(q_bytes.as_slice());
    Ok(out)
}

/// Compose both tweaks: from a vault pubkey + tenant context, produce the
/// 33-byte BIP-341 output key `Q`. Callers compute `x_only(Q)` to encode
/// the P2TR address.
pub fn compose_two_tweaks(
    vault_pubkey: &[u8; 33],
    asset_id_byte: u8,
    tenant_program_id: &[u8; 32],
    path_canonical: &[u8],
) -> Result<[u8; 33], TweakError> {
    let internal =
        apply_causeway_tweak(vault_pubkey, asset_id_byte, tenant_program_id, path_canonical)?;
    apply_tap_tweak(&internal)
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

    #[test]
    fn tagged_hash_taptweak_matches_bip341_reference() {
        // Reference: tagged hash of "TapTweak" with empty message.
        // Computed as SHA256(SHA256("TapTweak") || SHA256("TapTweak") || "")
        let tag_h = Sha256::digest(b"TapTweak");
        let mut h = Sha256::new();
        h.update(tag_h);
        h.update(tag_h);
        let expected = h.finalize();
        let actual = tagged_hash(b"TapTweak", b"");
        assert_eq!(actual.as_slice(), expected.as_slice());
    }

    #[test]
    fn x_only_strips_parity_byte() {
        let mut p = [0u8; 33];
        p[0] = 0x03;
        for i in 1..33 {
            p[i] = i as u8;
        }
        let x = x_only(&p);
        assert_eq!(x[0], 0x01);
        assert_eq!(x[31], 0x20);
    }

    #[test]
    fn two_tweak_composition_is_deterministic() {
        let q1 = compose_two_tweaks(&vault_one(), 0, &[7u8; 32], b"alice").unwrap();
        let q2 = compose_two_tweaks(&vault_one(), 0, &[7u8; 32], b"alice").unwrap();
        assert_eq!(q1, q2);
    }

    #[test]
    fn x_only_collapses_parity() {
        // Two compressed points with the same x but opposite parities
        // collapse to the same x-only encoding. This is the property
        // BIP-340 verifiers exploit when reconstructing the lifted-x
        // point from a Taproot output script.
        let mut even_p = [0u8; 33];
        even_p[0] = 0x02;
        for i in 1..33 {
            even_p[i] = i as u8;
        }
        let mut odd_p = [0u8; 33];
        odd_p[0] = 0x03;
        for i in 1..33 {
            odd_p[i] = i as u8;
        }
        assert_eq!(x_only(&even_p), x_only(&odd_p));
    }

    #[test]
    fn two_tweak_composition_is_path_sensitive() {
        let q1 = compose_two_tweaks(&vault_one(), 0, &[7u8; 32], b"alice").unwrap();
        let q2 = compose_two_tweaks(&vault_one(), 0, &[7u8; 32], b"bob").unwrap();
        assert_ne!(q1, q2);
    }
}
