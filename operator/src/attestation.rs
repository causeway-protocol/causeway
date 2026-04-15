//! Operator attestation builder (spec §I4).
//!
//! After a FROST or CGGMP21 round closes successfully, the operator
//! computes the canonical I4 payload_hash and signs it with its
//! identity Ed25519 key. The resulting 64-byte signature is what the
//! coordinator collects from `k_sig` operators and feeds into the
//! Solana `complete_signing` instruction.
//!
//! The byte layout below MUST match `causeway::derivation_path::compute_payload_hash`
//! verbatim. Any drift breaks every downstream attestation check.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

/// Inputs to the canonical I4 `payload_hash`. Mirrored from the on-chain
/// program; we deliberately don't import the program crate (anchor's
/// transitive zeroize pin conflicts with operator's), so this struct
/// gets a parity test against the program-side fixture in commit #124.
pub struct AttestationInputs<'a> {
    pub signing_request_pda: &'a [u8; 32],
    pub vault: &'a [u8; 32],
    pub tenant: &'a [u8; 32],
    pub derivation_path_hash: &'a [u8; 32],
    pub sighash_kind: u8,
    pub sighash_to_sign: &'a [u8; 32],
    pub signature_format: u8,
    pub attempt_index: u8,
    pub participating: &'a [bool; 7],
    pub round_id: &'a [u8; 32],
    pub is_rotation_drain: bool,
    pub destination_address_hash: &'a [u8; 32],
    pub signature_blob: &'a [u8],
}

/// Pack a 7-bool participating bitmask into the low 7 bits of a byte.
/// Mirror of `causeway::derivation_path::participating_operators_to_byte`.
pub fn participating_byte(bits: &[bool; 7]) -> u8 {
    let mut byte = 0u8;
    for (i, &b) in bits.iter().enumerate() {
        if b {
            byte |= 1 << i;
        }
    }
    byte
}

/// SHA-256 over the canonical concatenation defined in spec §I4.
pub fn build_payload_hash(inputs: &AttestationInputs<'_>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"causeway:complete:v1");
    hasher.update(inputs.signing_request_pda);
    hasher.update(inputs.vault);
    hasher.update(inputs.tenant);
    hasher.update(inputs.derivation_path_hash);
    hasher.update([inputs.sighash_kind]);
    hasher.update(inputs.sighash_to_sign);
    hasher.update([inputs.signature_format]);
    hasher.update([inputs.attempt_index]);
    hasher.update([participating_byte(inputs.participating)]);
    hasher.update(inputs.round_id);
    hasher.update([inputs.is_rotation_drain as u8]);
    hasher.update(inputs.destination_address_hash);
    hasher.update(inputs.signature_blob);
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// Sign the canonical payload with the operator's identity Ed25519 key.
/// Returns the 64-byte raw signature.
pub fn sign_payload(identity: &SigningKey, inputs: &AttestationInputs<'_>) -> [u8; 64] {
    let payload = build_payload_hash(inputs);
    let signature = identity.sign(&payload);
    signature.to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, Verifier, VerifyingKey};
    use rand::rngs::OsRng;

    fn sample_inputs<'a>(
        pda: &'a [u8; 32],
        vault: &'a [u8; 32],
        tenant: &'a [u8; 32],
        path: &'a [u8; 32],
        sighash: &'a [u8; 32],
        round: &'a [u8; 32],
        dest: &'a [u8; 32],
        bitmask: &'a [bool; 7],
        blob: &'a [u8],
    ) -> AttestationInputs<'a> {
        AttestationInputs {
            signing_request_pda: pda,
            vault,
            tenant,
            derivation_path_hash: path,
            sighash_kind: 0,
            sighash_to_sign: sighash,
            signature_format: 0,
            attempt_index: 0,
            participating: bitmask,
            round_id: round,
            is_rotation_drain: false,
            destination_address_hash: dest,
            signature_blob: blob,
        }
    }

    #[test]
    fn participating_byte_packs_lsb_first() {
        assert_eq!(participating_byte(&[false; 7]), 0);
        assert_eq!(
            participating_byte(&[true, false, false, false, false, false, false]),
            0b0000001
        );
        assert_eq!(participating_byte(&[true; 7]), 0b1111111);
    }

    #[test]
    fn payload_hash_is_deterministic_and_input_sensitive() {
        let pda = [1u8; 32];
        let vault = [2u8; 32];
        let tenant = [3u8; 32];
        let path = [4u8; 32];
        let sighash = [5u8; 32];
        let round = [6u8; 32];
        let dest = [0u8; 32];
        let bitmask = [true, false, true, false, true, true, true];
        let blob = [0xAAu8; 64];

        let h1 = build_payload_hash(&sample_inputs(
            &pda, &vault, &tenant, &path, &sighash, &round, &dest, &bitmask, &blob,
        ));
        let h2 = build_payload_hash(&sample_inputs(
            &pda, &vault, &tenant, &path, &sighash, &round, &dest, &bitmask, &blob,
        ));
        assert_eq!(h1, h2);

        let blob_2 = [0xBBu8; 64];
        let h3 = build_payload_hash(&sample_inputs(
            &pda, &vault, &tenant, &path, &sighash, &round, &dest, &bitmask, &blob_2,
        ));
        assert_ne!(h1, h3);
    }

    #[test]
    fn signed_payload_verifies_under_identity_key() {
        let mut rng = OsRng;
        let identity = SigningKey::generate(&mut rng);
        let verifier: VerifyingKey = identity.verifying_key();

        let pda = [1u8; 32];
        let vault = [2u8; 32];
        let tenant = [3u8; 32];
        let path = [4u8; 32];
        let sighash = [5u8; 32];
        let round = [6u8; 32];
        let dest = [0u8; 32];
        let bitmask = [true, true, true, true, true, false, false];
        let blob = [0xAAu8; 64];

        let inputs = sample_inputs(
            &pda, &vault, &tenant, &path, &sighash, &round, &dest, &bitmask, &blob,
        );
        let signature_bytes = sign_payload(&identity, &inputs);
        let payload = build_payload_hash(&inputs);
        let sig = ed25519_dalek::Signature::from_bytes(&signature_bytes);
        verifier.verify(&payload, &sig).expect("verifies");
    }

    #[test]
    fn distinct_identities_produce_distinct_signatures() {
        let mut rng = OsRng;
        let alice = SigningKey::generate(&mut rng);
        let bob = SigningKey::generate(&mut rng);

        let pda = [1u8; 32];
        let vault = [2u8; 32];
        let tenant = [3u8; 32];
        let path = [4u8; 32];
        let sighash = [5u8; 32];
        let round = [6u8; 32];
        let dest = [0u8; 32];
        let bitmask = [true, true, true, true, true, false, false];
        let blob = [0xAAu8; 64];

        let inputs = sample_inputs(
            &pda, &vault, &tenant, &path, &sighash, &round, &dest, &bitmask, &blob,
        );
        let alice_sig = sign_payload(&alice, &inputs);
        let bob_sig = sign_payload(&bob, &inputs);
        assert_ne!(alice_sig, bob_sig);
    }
}
