//! Derivation-path canonicalization (spec §6.5).
//!
//! The encoding is:
//!   `len_u8 || (seg_len_u8 || seg_bytes)*`
//!
//! Constraints (M1):
//!   * at most 4 segments
//!   * at most 32 bytes per segment
//!
//! This module is shared by the on-chain handler and the off-chain SDK
//! (CWY-022 / CWY-023). The two MUST stay byte-identical or address
//! derivation diverges and tenants lose funds.

use anchor_lang::prelude::*;

use crate::errors::CausewayError;
use crate::state::{
    DERIVATION_PATH_MAX_LEN, DERIVATION_PATH_MAX_SEGMENTS, DERIVATION_PATH_MAX_SEGMENT_LEN,
};

/// Output of `canonicalize_derivation_path`.
#[derive(Debug, Clone, Copy)]
pub struct Canonical {
    pub bytes: [u8; DERIVATION_PATH_MAX_LEN],
    pub len: u8,
}

/// Encode a derivation path into the canonical form.
///
/// Rejects with the documented error variants if the path violates the M1
/// shape constraints. The output is zero-padded to `DERIVATION_PATH_MAX_LEN`
/// so it fits a fixed-size on-chain blob; consumers must read only the first
/// `len` bytes.
pub fn canonicalize_derivation_path(segments: &[Vec<u8>]) -> Result<Canonical> {
    require!(
        segments.len() <= DERIVATION_PATH_MAX_SEGMENTS,
        CausewayError::DerivationPathTooLong
    );

    let mut out = [0u8; DERIVATION_PATH_MAX_LEN];
    let mut cursor = 0usize;

    out[cursor] = segments.len() as u8;
    cursor += 1;

    for segment in segments {
        require!(
            segment.len() <= DERIVATION_PATH_MAX_SEGMENT_LEN,
            CausewayError::DerivationPathSegmentTooLong
        );
        out[cursor] = segment.len() as u8;
        cursor += 1;
        out[cursor..cursor + segment.len()].copy_from_slice(segment);
        cursor += segment.len();
    }

    Ok(Canonical {
        bytes: out,
        len: cursor as u8,
    })
}

/// SHA-256 of the canonical encoding restricted to its actual length.
///
/// This is the value bound into PDA seeds and into `round_id` /
/// `payload_hash`. Hashing the *padded* bytes would change with the padding
/// constant and is not what the spec specifies.
pub fn derivation_path_hash(canonical: &Canonical) -> [u8; 32] {
    use anchor_lang::solana_program::hash::hash;
    hash(&canonical.bytes[..canonical.len as usize]).to_bytes()
}

/// Encode the 7-bool participating-operators bitmask as a single byte.
///
/// Bit `i` (LSB-first) is set iff operator `i` participates. Coordinator
/// and program agree on this layout because the byte is a load-bearing
/// input to `round_id` and `payload_hash` and must be byte-identical
/// across every implementation. The high bit (bit 7) is always zero in
/// the M1 5-of-7 freeze; reserved for future relaxation in M5+.
pub fn participating_operators_to_byte(bits: &[bool; 7]) -> u8 {
    let mut byte = 0u8;
    for (i, &b) in bits.iter().enumerate() {
        if b {
            byte |= 1 << i;
        }
    }
    byte
}

/// Inputs to the canonical I4 `payload_hash`. Pulled out as a struct so the
/// argument list isn't a horror to call.
pub struct CompletePayloadInputs<'a> {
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

/// Canonical `payload_hash` per spec §7.2 / Invariant I4.
///
/// This is the message every operator's Ed25519 attestation MUST cover.
/// Coordinator and program agree on the byte layout below; any drift
/// breaks all four `attestation == hash(payload)` checks in I1.
pub fn compute_payload_hash(inputs: &CompletePayloadInputs<'_>) -> [u8; 32] {
    use anchor_lang::solana_program::hash::Hasher;
    let mut hasher = Hasher::default();
    hasher.hash(b"causeway:complete:v1");
    hasher.hash(inputs.signing_request_pda);
    hasher.hash(inputs.vault);
    hasher.hash(inputs.tenant);
    hasher.hash(inputs.derivation_path_hash);
    hasher.hash(&[inputs.sighash_kind]);
    hasher.hash(inputs.sighash_to_sign);
    hasher.hash(&[inputs.signature_format]);
    hasher.hash(&[inputs.attempt_index]);
    hasher.hash(&[participating_operators_to_byte(inputs.participating)]);
    hasher.hash(inputs.round_id);
    hasher.hash(&[inputs.is_rotation_drain as u8]);
    hasher.hash(inputs.destination_address_hash);
    hasher.hash(inputs.signature_blob);
    hasher.result().to_bytes()
}

/// Canonical `round_id` per spec §8.1.
///
/// Inputs:
///   * `signing_request_pda`  — full 32-byte account address
///   * `attempt_index`        — `u8`, 0..MAX_RETRIES
///   * `participating`        — 5-bool bitmask
///   * `sighash_to_sign`      — 32 bytes from the signing request
///   * `derivation_path_hash` — 32 bytes from the signing request
pub fn compute_round_id(
    signing_request_pda: &[u8; 32],
    attempt_index: u8,
    participating: &[bool; 7],
    sighash_to_sign: &[u8; 32],
    derivation_path_hash: &[u8; 32],
) -> [u8; 32] {
    use anchor_lang::solana_program::hash::Hasher;
    let mut hasher = Hasher::default();
    hasher.hash(b"causeway:round:v1");
    hasher.hash(signing_request_pda);
    hasher.hash(&[attempt_index]);
    hasher.hash(&[participating_operators_to_byte(participating)]);
    hasher.hash(sighash_to_sign);
    hasher.hash(derivation_path_hash);
    hasher.result().to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_path_canonicalizes_to_single_zero_byte() {
        let c = canonicalize_derivation_path(&[]).unwrap();
        assert_eq!(c.len, 1);
        assert_eq!(c.bytes[0], 0);
    }

    #[test]
    fn one_segment_path() {
        let c = canonicalize_derivation_path(&[b"alice".to_vec()]).unwrap();
        assert_eq!(c.len, 1 + 1 + 5);
        assert_eq!(c.bytes[0], 1); // segment count
        assert_eq!(c.bytes[1], 5); // segment length
        assert_eq!(&c.bytes[2..7], b"alice");
    }

    #[test]
    fn four_segments_max_length() {
        let segs = vec![
            vec![0xAAu8; 32],
            vec![0xBBu8; 32],
            vec![0xCCu8; 32],
            vec![0xDDu8; 32],
        ];
        let c = canonicalize_derivation_path(&segs).unwrap();
        assert_eq!(c.len as usize, 1 + 4 * (1 + 32));
        assert_eq!(c.len as usize, DERIVATION_PATH_MAX_LEN);
    }

    #[test]
    fn five_segments_rejected() {
        let segs = vec![vec![0u8; 4]; 5];
        let err = canonicalize_derivation_path(&segs).unwrap_err();
        match err {
            anchor_lang::error::Error::AnchorError(ae) => {
                assert_eq!(ae.error_code_number, 6000 + 14, "expected DerivationPathTooLong");
            }
            other => panic!("expected AnchorError, got {other:?}"),
        }
    }

    #[test]
    fn segment_over_32_bytes_rejected() {
        let segs = vec![vec![0u8; 33]];
        let err = canonicalize_derivation_path(&segs).unwrap_err();
        match err {
            anchor_lang::error::Error::AnchorError(ae) => {
                assert_eq!(
                    ae.error_code_number,
                    6000 + 15,
                    "expected DerivationPathSegmentTooLong"
                );
            }
            other => panic!("expected AnchorError, got {other:?}"),
        }
    }

    #[test]
    fn hash_uses_only_active_bytes_not_padding() {
        let c1 = canonicalize_derivation_path(&[b"a".to_vec()]).unwrap();
        let mut c2 = canonicalize_derivation_path(&[b"a".to_vec()]).unwrap();
        // Tamper with the padding region — hash must NOT change.
        c2.bytes[10] = 0xff;
        c2.bytes[100] = 0xff;
        assert_eq!(derivation_path_hash(&c1), derivation_path_hash(&c2));
    }

    #[test]
    fn participating_byte_packs_lsb_first() {
        assert_eq!(participating_operators_to_byte(&[false; 7]), 0);
        assert_eq!(
            participating_operators_to_byte(&[true, false, false, false, false, false, false]),
            0b0000001
        );
        assert_eq!(
            participating_operators_to_byte(&[false, false, false, false, false, false, true]),
            0b1000000
        );
        assert_eq!(
            participating_operators_to_byte(&[true, false, true, false, true, false, true]),
            0b1010101
        );
        assert_eq!(participating_operators_to_byte(&[true; 7]), 0b1111111);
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
        let blob = [0xAAu8; 64];
        let bitmask = [true, true, true, true, true, false, false];

        let mk = |attempt: u8, drain: bool| {
            let inputs = CompletePayloadInputs {
                signing_request_pda: &pda,
                vault: &vault,
                tenant: &tenant,
                derivation_path_hash: &path,
                sighash_kind: 0,
                sighash_to_sign: &sighash,
                signature_format: 0,
                attempt_index: attempt,
                participating: &bitmask,
                round_id: &round,
                is_rotation_drain: drain,
                destination_address_hash: &dest,
                signature_blob: &blob,
            };
            compute_payload_hash(&inputs)
        };

        assert_eq!(mk(0, false), mk(0, false), "deterministic");
        assert_ne!(mk(0, false), mk(1, false), "attempt_index sensitive");
        assert_ne!(mk(0, false), mk(0, true), "drain flag sensitive");
    }

    #[test]
    fn round_id_is_deterministic_and_input_sensitive() {
        let pda = [0x11u8; 32];
        let bitmask = [true, false, true, true, false, true, true];
        let sighash = [0x22u8; 32];
        let path_hash = [0x33u8; 32];

        let a = compute_round_id(&pda, 0, &bitmask, &sighash, &path_hash);
        let b = compute_round_id(&pda, 0, &bitmask, &sighash, &path_hash);
        assert_eq!(a, b, "deterministic");

        let c = compute_round_id(&pda, 1, &bitmask, &sighash, &path_hash);
        assert_ne!(a, c, "attempt_index input-sensitive");

        let mut bitmask2 = bitmask;
        bitmask2[1] = true;
        let d = compute_round_id(&pda, 0, &bitmask2, &sighash, &path_hash);
        assert_ne!(a, d, "bitmask input-sensitive");
    }
}
