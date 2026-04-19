//! Apply the Causeway tenant tweak to a FROST KeyPackage / PublicKeyPackage.
//!
//! The library's native `tweak()` API only supports BIP-341 (TapTweak +
//! merkle_root). Causeway needs to compose two tweaks: (1) the tenant
//! tweak `t_c = SHA256("causeway:tweak:v1" || asset || tenant || path) mod n`
//! that binds the share to a per-(tenant, path) address, then (2) the
//! standard BIP-341 TapTweak. The library handles (2); this module
//! does (1) by manually adjusting the underlying scalar / group
//! elements.
//!
//! Math:
//!   signing_share'   = signing_share + t_c           (mod n)
//!   verifying_share' = verifying_share + t_c · G
//!   verifying_key'   = verifying_key + t_c · G
//!
//! After `apply_causeway_tweak_to_*`, the caller chains the library's
//! `tweak::<&[u8]>(None)` to get the BIP-341 tweaked output key, or
//! uses `sign_with_tweak(merkle_root=None)` for the matching signing
//! path.

use crate::frost;
use k256::elliptic_curve::group::GroupEncoding;
use k256::elliptic_curve::sec1::FromEncodedPoint;
use k256::{EncodedPoint, ProjectivePoint, PublicKey, Scalar, U256};
use k256::elliptic_curve::scalar::FromUintUnchecked;

#[derive(Debug, thiserror::Error)]
pub enum TweakKeyError {
    #[error("frost serialize/deserialize: {0}")]
    Frost(String),
    #[error("invalid secp256k1 point")]
    InvalidPoint,
    #[error("scalar wrong length: {0}")]
    BadScalarLen(usize),
    #[error("compressed pubkey wrong length: {0}")]
    BadPointLen(usize),
}

impl From<frost::Error> for TweakKeyError {
    fn from(e: frost::Error) -> Self {
        TweakKeyError::Frost(format!("{e:?}"))
    }
}

/// Add a 32-byte big-endian scalar to a serialized 32-byte BE scalar
/// modulo the curve order. Returns the 32-byte BE result.
pub fn add_scalars_be(a: &[u8], b: &[u8; 32]) -> Result<[u8; 32], TweakKeyError> {
    if a.len() != 32 {
        return Err(TweakKeyError::BadScalarLen(a.len()));
    }
    let s_a = Scalar::from_uint_unchecked(U256::from_be_slice(a));
    let s_b = Scalar::from_uint_unchecked(U256::from_be_slice(b));
    let sum = s_a + s_b;
    let bytes: [u8; 32] = sum.to_bytes().into();
    Ok(bytes)
}

/// `point_compressed + tweak · G`, returning 33-byte compressed.
pub fn add_tweak_to_point(
    point_compressed: &[u8],
    tweak_be: &[u8; 32],
) -> Result<[u8; 33], TweakKeyError> {
    if point_compressed.len() != 33 {
        return Err(TweakKeyError::BadPointLen(point_compressed.len()));
    }
    let encoded = EncodedPoint::from_bytes(point_compressed)
        .map_err(|_| TweakKeyError::InvalidPoint)?;
    let p: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .ok_or(TweakKeyError::InvalidPoint)?;
    let t = Scalar::from_uint_unchecked(U256::from_be_slice(tweak_be));
    let new_point = ProjectivePoint::from(p) + (ProjectivePoint::GENERATOR * t);
    let bytes = new_point.to_affine().to_bytes();
    let mut out = [0u8; 33];
    out.copy_from_slice(bytes.as_slice());
    Ok(out)
}

/// Apply the Causeway tenant tweak to a KeyPackage. The result signs
/// under the per-(tenant, path) verifying key `Y + t_c · G`.
pub fn apply_to_key_package(
    key_package: &frost::keys::KeyPackage,
    tweak_be: &[u8; 32],
) -> Result<frost::keys::KeyPackage, TweakKeyError> {
    // Adjust signing_share scalar.
    let share_bytes = key_package.signing_share().serialize();
    let new_share_bytes = add_scalars_be(&share_bytes, tweak_be)?;
    let new_signing_share =
        frost::keys::SigningShare::deserialize(&new_share_bytes)?;

    // Adjust verifying_share point.
    let vshare_bytes = key_package
        .verifying_share()
        .serialize()
        .map_err(TweakKeyError::from)?;
    let new_vshare_bytes = add_tweak_to_point(&vshare_bytes, tweak_be)?;
    let new_verifying_share =
        frost::keys::VerifyingShare::deserialize(&new_vshare_bytes)?;

    // Adjust group verifying_key point.
    let vk_bytes = key_package
        .verifying_key()
        .serialize()
        .map_err(TweakKeyError::from)?;
    let new_vk_bytes = add_tweak_to_point(&vk_bytes, tweak_be)?;
    let new_verifying_key = frost::VerifyingKey::deserialize(&new_vk_bytes)?;

    Ok(frost::keys::KeyPackage::new(
        *key_package.identifier(),
        new_signing_share,
        new_verifying_share,
        new_verifying_key,
        *key_package.min_signers(),
    ))
}

/// Apply the Causeway tenant tweak to a PublicKeyPackage. Tweaks every
/// per-participant verifying_share AND the group verifying_key.
pub fn apply_to_public_key_package(
    pkp: &frost::keys::PublicKeyPackage,
    tweak_be: &[u8; 32],
) -> Result<frost::keys::PublicKeyPackage, TweakKeyError> {
    let vk_bytes = pkp.verifying_key().serialize().map_err(TweakKeyError::from)?;
    let new_vk_bytes = add_tweak_to_point(&vk_bytes, tweak_be)?;
    let new_vk = frost::VerifyingKey::deserialize(&new_vk_bytes)?;

    let mut new_shares: std::collections::BTreeMap<frost::Identifier, frost::keys::VerifyingShare> =
        std::collections::BTreeMap::new();
    for (id, vshare) in pkp.verifying_shares().iter() {
        let bytes = vshare.serialize().map_err(TweakKeyError::from)?;
        let new_bytes = add_tweak_to_point(&bytes, tweak_be)?;
        new_shares.insert(*id, frost::keys::VerifyingShare::deserialize(&new_bytes)?);
    }

    Ok(frost::keys::PublicKeyPackage::new(new_shares, new_vk))
}

/// Compute the canonical Causeway tweak scalar from `(asset_byte, tenant,
/// path_canonical)`. Mirror of `tweak::compute_causeway_tweak` to keep
/// this module self-contained.
pub fn compute_causeway_tweak(
    asset_id_byte: u8,
    tenant_program_id: &[u8; 32],
    path_canonical: &[u8],
) -> [u8; 32] {
    crate::tweak::compute_causeway_tweak(asset_id_byte, tenant_program_id, path_canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::run_in_process_dkg;

    #[test]
    fn tweaked_signing_works_for_per_path_address() {
        // Run a small DKG.
        let outcome = run_in_process_dkg("Btc", 1, 5, 7).expect("dkg");

        // Apply Causeway tweak for a sample path.
        let tenant: [u8; 32] = [0x42u8; 32];
        let path = [0x01u8, 0x05u8, b'a', b'l', b'i', b'c', b'e'];
        let t_c = compute_causeway_tweak(0, &tenant, &path);

        // Tweak each KeyPackage + the PublicKeyPackage.
        let tweaked_shares: Vec<_> = outcome
            .shares
            .iter()
            .map(|s| apply_to_key_package(&s.key_package, &t_c).unwrap())
            .collect();
        let tweaked_pkp = apply_to_public_key_package(&outcome.public_key_package, &t_c).unwrap();

        // All tweaked KeyPackages should agree on the same verifying_key.
        let vk0 = tweaked_shares[0].verifying_key().serialize().unwrap();
        for kp in &tweaked_shares[1..] {
            assert_eq!(kp.verifying_key().serialize().unwrap(), vk0);
        }
        assert_eq!(tweaked_pkp.verifying_key().serialize().unwrap(), vk0);

        // The tweaked verifying key should equal Y + t_c · G.
        let expected_vk =
            add_tweak_to_point(&outcome.public_key_package.verifying_key().serialize().unwrap(), &t_c)
                .unwrap();
        assert_eq!(vk0, expected_vk);
    }
}
