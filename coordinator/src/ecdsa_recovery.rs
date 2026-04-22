//! Recovery byte computation for cait-sith ECDSA signatures.
//!
//! The trial discovered (and §2.4 of the spec encodes): cait-sith
//! normalizes `s` to low-s before returning, which can flip the
//! parity of the signature. Naively reading `big_r.y_is_odd()` and
//! using that as `v` will be wrong half the time.
//!
//! Correct approach: try `v ∈ {0, 1}`; whichever recovers the
//! expected verifying key is the one to broadcast. This is fast (two
//! point-recovery operations) and unambiguous.

use ecdsa::{RecoveryId, Signature};
use k256::ecdsa::VerifyingKey;
use k256::elliptic_curve::scalar::FromUintUnchecked;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{EncodedPoint, PublicKey, Scalar, Secp256k1, U256};

/// Try both candidate recovery bytes and return the one that
/// recovers `expected_pk` from the signature over `msg_hash`.
/// Returns None when neither candidate matches (indicates a bug
/// somewhere upstream — a valid (r, s) pair always recovers some
/// public key).
pub fn compute_recovery_byte(
    expected_pk_compressed: &[u8; 33],
    msg_hash: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
) -> Option<u8> {
    let r_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(r));
    let s_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(s));
    let signature: Signature<Secp256k1> = Signature::from_scalars(r_scalar, s_scalar).ok()?;

    let expected_encoded = EncodedPoint::from_bytes(expected_pk_compressed).ok()?;
    let expected_pk: PublicKey = PublicKey::from_encoded_point(&expected_encoded).into_option()?;
    let expected_uncompressed = expected_pk.to_encoded_point(false);

    for v in 0u8..=1 {
        let recovery_id = RecoveryId::from_byte(v)?;
        if let Ok(recovered) = VerifyingKey::recover_from_prehash(msg_hash, &signature, recovery_id) {
            let recovered_uncompressed = recovered.to_encoded_point(false);
            if recovered_uncompressed.as_bytes() == expected_uncompressed.as_bytes() {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ecdsa::signature::hazmat::PrehashSigner;
    use k256::ecdsa::SigningKey as EcdsaSigningKey;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use rand_core::OsRng;
    use sha2::{Digest, Sha256};

    #[test]
    fn round_trip_recovers_expected_pk() {
        let signing_key = EcdsaSigningKey::random(&mut OsRng);
        let pk = signing_key.verifying_key();
        let pk_compressed = pk.to_encoded_point(true);
        let mut pk_arr = [0u8; 33];
        pk_arr.copy_from_slice(pk_compressed.as_bytes());

        let mut msg_hash = [0u8; 32];
        let mut h = Sha256::new();
        h.update(b"recovery test message");
        msg_hash.copy_from_slice(&h.finalize());

        let signature: Signature<Secp256k1> = signing_key.sign_prehash(&msg_hash).unwrap();
        let bytes = signature.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..]);

        let v = compute_recovery_byte(&pk_arr, &msg_hash, &r, &s)
            .expect("must recover under one of {0, 1}");
        assert!(v <= 1);
    }

    #[test]
    fn returns_none_for_invalid_signature() {
        let pk_arr = [0u8; 33];
        let msg = [0u8; 32];
        let r = [0u8; 32];
        let s = [0u8; 32];
        // All-zero pk is invalid; should return None.
        assert!(compute_recovery_byte(&pk_arr, &msg, &r, &s).is_none());
    }
}
