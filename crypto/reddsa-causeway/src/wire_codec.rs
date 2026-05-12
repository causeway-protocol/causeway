//! Byte-level wire codec for FROST round messages.
//!
//! `SigningCommitments` exposes its `hiding()` and `binding()`
//! `NonceCommitment` accessors via `derive(Getters)`, and each
//! `NonceCommitment` has a public `serialize()` returning the
//! 32-byte ciphersuite encoding. Two 32-byte points = 64-byte wire.
//!
//! `SignatureShare` exposes `serialize()` returning a 32-byte scalar.
//!
//! `SigningPackage` is reconstructable on the receiving side from
//! `(commitments_map, message)` since it has a public
//! `SigningPackage::new` constructor.

use std::collections::BTreeMap;

use frost_rerandomized::frost_core::frost::round1::NonceCommitment;
use reddsa::frost::redjubjub::JubjubBlake2b512;
use reddsa::frost::redpallas::PallasBlake2b512;

use crate::{orchard, sapling};

pub const SAPLING_COMMITMENT_WIRE_LEN: usize = 64;
pub const SAPLING_SHARE_WIRE_LEN: usize = 32;
pub const ORCHARD_COMMITMENT_WIRE_LEN: usize = 64;
pub const ORCHARD_SHARE_WIRE_LEN: usize = 32;
pub const RANDOMIZER_WIRE_LEN: usize = 32;

/// Encode a Sapling SigningCommitments as 64 bytes: hiding || binding.
pub fn encode_sapling_commitment(c: &sapling::SigningCommitments) -> [u8; SAPLING_COMMITMENT_WIRE_LEN] {
    let h: [u8; 32] = c.hiding().serialize();
    let b: [u8; 32] = c.binding().serialize();
    let mut out = [0u8; SAPLING_COMMITMENT_WIRE_LEN];
    out[..32].copy_from_slice(&h);
    out[32..].copy_from_slice(&b);
    out
}

/// Decode 64-byte wire form back into a SigningCommitments.
pub fn decode_sapling_commitment(bytes: &[u8]) -> Result<sapling::SigningCommitments, String> {
    if bytes.len() != SAPLING_COMMITMENT_WIRE_LEN {
        return Err(format!(
            "sapling commitment wire form must be {SAPLING_COMMITMENT_WIRE_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    let mut hiding = [0u8; 32];
    hiding.copy_from_slice(&bytes[..32]);
    let mut binding = [0u8; 32];
    binding.copy_from_slice(&bytes[32..]);
    let hiding_nc = NonceCommitment::<JubjubBlake2b512>::deserialize(hiding)
        .map_err(|e| format!("decode hiding NonceCommitment: {e}"))?;
    let binding_nc = NonceCommitment::<JubjubBlake2b512>::deserialize(binding)
        .map_err(|e| format!("decode binding NonceCommitment: {e}"))?;
    Ok(sapling::SigningCommitments::new(hiding_nc, binding_nc))
}

/// Encode a Sapling SignatureShare as 32 bytes.
pub fn encode_sapling_signature_share(s: &sapling::SignatureShare) -> [u8; SAPLING_SHARE_WIRE_LEN] {
    s.serialize()
}

pub fn decode_sapling_signature_share(bytes: &[u8]) -> Result<sapling::SignatureShare, String> {
    if bytes.len() != SAPLING_SHARE_WIRE_LEN {
        return Err(format!(
            "sapling signature share must be {SAPLING_SHARE_WIRE_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    let mut arr = [0u8; SAPLING_SHARE_WIRE_LEN];
    arr.copy_from_slice(bytes);
    sapling::SignatureShare::deserialize(arr)
        .map_err(|e| format!("decode SignatureShare: {e}"))
}

/// Build a SigningPackage on the receiving side from collected
/// commitments + the round message. Mirrors how the BTC FROST
/// path reconstructs from wire.
pub fn build_sapling_signing_package(
    commitments_by_id: BTreeMap<sapling::Identifier, sapling::SigningCommitments>,
    message: &[u8],
) -> sapling::SigningPackage {
    reddsa::frost::redjubjub::SigningPackage::new(commitments_by_id, message)
}

// ─────────────────────────── Orchard ───────────────────────────

/// Encode an Orchard SigningCommitments as 64 bytes: hiding || binding.
pub fn encode_orchard_commitment(
    c: &orchard::SigningCommitments,
) -> [u8; ORCHARD_COMMITMENT_WIRE_LEN] {
    let h: [u8; 32] = c.hiding().serialize();
    let b: [u8; 32] = c.binding().serialize();
    let mut out = [0u8; ORCHARD_COMMITMENT_WIRE_LEN];
    out[..32].copy_from_slice(&h);
    out[32..].copy_from_slice(&b);
    out
}

/// Decode 64-byte wire form back into a SigningCommitments.
pub fn decode_orchard_commitment(bytes: &[u8]) -> Result<orchard::SigningCommitments, String> {
    if bytes.len() != ORCHARD_COMMITMENT_WIRE_LEN {
        return Err(format!(
            "orchard commitment wire form must be {ORCHARD_COMMITMENT_WIRE_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    let mut hiding = [0u8; 32];
    hiding.copy_from_slice(&bytes[..32]);
    let mut binding = [0u8; 32];
    binding.copy_from_slice(&bytes[32..]);
    let hiding_nc = NonceCommitment::<PallasBlake2b512>::deserialize(hiding)
        .map_err(|e| format!("decode hiding NonceCommitment: {e}"))?;
    let binding_nc = NonceCommitment::<PallasBlake2b512>::deserialize(binding)
        .map_err(|e| format!("decode binding NonceCommitment: {e}"))?;
    Ok(orchard::SigningCommitments::new(hiding_nc, binding_nc))
}

/// Encode an Orchard SignatureShare as 32 bytes.
pub fn encode_orchard_signature_share(
    s: &orchard::SignatureShare,
) -> [u8; ORCHARD_SHARE_WIRE_LEN] {
    s.serialize()
}

pub fn decode_orchard_signature_share(bytes: &[u8]) -> Result<orchard::SignatureShare, String> {
    if bytes.len() != ORCHARD_SHARE_WIRE_LEN {
        return Err(format!(
            "orchard signature share must be {ORCHARD_SHARE_WIRE_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    let mut arr = [0u8; ORCHARD_SHARE_WIRE_LEN];
    arr.copy_from_slice(bytes);
    orchard::SignatureShare::deserialize(arr)
        .map_err(|e| format!("decode SignatureShare: {e}"))
}

/// Build an Orchard SigningPackage from collected commitments + round message.
pub fn build_orchard_signing_package(
    commitments_by_id: BTreeMap<orchard::Identifier, orchard::SigningCommitments>,
    message: &[u8],
) -> orchard::SigningPackage {
    reddsa::frost::redpallas::SigningPackage::new(commitments_by_id, message)
}
