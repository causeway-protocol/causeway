//! Sign session driver — wraps the cait-sith sign Protocol.
//!
//! Phase B of the two-phase session pattern. By the time this runs,
//! the operator has already produced a `PresignOutput` (Phase A) and
//! stashed it locally. Phase B inputs are: the stashed PresignOutput,
//! the message hash, and the tweaked vault verifying key. The
//! protocol output is a `FullSignature { big_r, s }` — the
//! coordinator collects these and they are byte-identical across
//! all participants in the subset.
//!
//! No tweak math here — the tweak was applied in Phase A's
//! `keygen_out` and the resulting `PresignOutput` already encodes
//! it. We just pass through to cait-sith with the same tweaked
//! verifying key.

use cait_sith::protocol::{InitializationError, Participant, Protocol};
use cait_sith::{sign, FullSignature, PresignOutput};
use k256::{AffinePoint, Scalar, Secp256k1};

/// Construct a sign protocol bound to a stashed PresignOutput, the
/// message hash to sign, and the (already-tweaked) public key.
pub fn build_sign_driver(
    participants: &[Participant],
    me: Participant,
    tweaked_pk: AffinePoint,
    presign_output: PresignOutput<Secp256k1>,
    msg_hash: Scalar,
) -> Result<Box<dyn Protocol<Output = FullSignature<Secp256k1>> + Send>, InitializationError> {
    let proto = sign::<Secp256k1>(participants, me, tweaked_pk, presign_output, msg_hash)?;
    Ok(Box::new(proto))
}

/// Decode a 32-byte big-endian buffer into a Scalar. Used to feed
/// the keccak256 message hash from the wire into cait-sith.
pub fn scalar_from_be_bytes(bytes: &[u8]) -> Result<Scalar, &'static str> {
    use k256::elliptic_curve::scalar::FromUintUnchecked;
    use k256::U256;
    if bytes.len() != 32 {
        return Err("scalar must be 32 bytes");
    }
    Ok(Scalar::from_uint_unchecked(U256::from_be_slice(bytes)))
}
