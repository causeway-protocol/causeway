//! Dispatch — compute `round_id` and fan out `BeginSigningRound` to the
//! selected operators over gRPC.
//!
//! Mirror of the operator-side `compute_round_id` (operator's
//! `causeway::derivation_path::compute_round_id`); both must produce the
//! same 32 bytes for the same inputs or the dual-coordinator design
//! breaks.

use sha2::{Digest, Sha256};

pub mod proto {
    tonic::include_proto!("causeway.frost_btc.v1");
}

/// Pack a 7-bool participating bitmask into the low 7 bits of a byte.
/// Mirror of the operator's `attestation::participating_byte`.
pub fn participating_byte(bits: &[bool; 7]) -> u8 {
    let mut byte = 0u8;
    for (i, &b) in bits.iter().enumerate() {
        if b {
            byte |= 1 << i;
        }
    }
    byte
}

/// Bitmask byte → `[bool; 7]` for cases where the coordinator received
/// the bitmask byte from `select_subset` and needs the array form.
pub fn bitmask_to_bools(byte: u8) -> [bool; 7] {
    let mut out = [false; 7];
    for i in 0..7 {
        out[i] = (byte & (1 << i)) != 0;
    }
    out
}

/// Canonical `round_id` per spec §8.1.
///
/// Inputs:
///   * `signing_request_pda` — 32 bytes, the request's account address;
///   * `attempt_index` — `u8`, 0..=MAX_RETRIES;
///   * `participating` — 7-bool subset bitmask;
///   * `sighash_to_sign` — 32 bytes;
///   * `derivation_path_hash` — 32 bytes.
pub fn compute_round_id(
    signing_request_pda: &[u8; 32],
    attempt_index: u8,
    participating: &[bool; 7],
    sighash_to_sign: &[u8; 32],
    derivation_path_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"causeway:round:v1");
    hasher.update(signing_request_pda);
    hasher.update([attempt_index]);
    hasher.update([participating_byte(participating)]);
    hasher.update(sighash_to_sign);
    hasher.update(derivation_path_hash);
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// Inputs to a `BeginSigningRound` dispatch. Carries everything the
/// operator needs to recompute `round_id` locally and validate the
/// dispatch against on-chain state.
#[derive(Clone, Debug)]
pub struct DispatchPayload<'a> {
    pub signing_request_pda: &'a [u8; 32],
    pub attempt_index: u8,
    pub participating: &'a [bool; 7],
    pub sighash_to_sign: &'a [u8; 32],
    pub derivation_path_canonical: &'a [u8],
    pub derivation_path_hash: &'a [u8; 32],
    pub asset: &'a str,
    pub sighash_kind: u8,
}

/// Build the protobuf `BeginSigningRoundRequest` for the operator gRPC call.
pub fn build_begin_request(payload: &DispatchPayload<'_>) -> proto::BeginSigningRoundRequest {
    let round_id = compute_round_id(
        payload.signing_request_pda,
        payload.attempt_index,
        payload.participating,
        payload.sighash_to_sign,
        payload.derivation_path_hash,
    );
    proto::BeginSigningRoundRequest {
        round_id: Some(proto::RoundId {
            bytes: round_id.to_vec(),
        }),
        attempt_index: payload.attempt_index as u32,
        signing_request_pda: payload.signing_request_pda.to_vec(),
        participating_operators_bitmask: participating_byte(payload.participating) as u32,
        sighash_to_sign: payload.sighash_to_sign.to_vec(),
        derivation_path_canonical: payload.derivation_path_canonical.to_vec(),
        asset: payload.asset.to_string(),
        sighash_kind: payload.sighash_kind as u32,
        tenant_program_id: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pda() -> [u8; 32] {
        [0x11u8; 32]
    }

    #[test]
    fn round_id_is_deterministic() {
        let bitmask = [true, false, true, false, true, true, true];
        let rid1 = compute_round_id(&pda(), 0, &bitmask, &[0x22; 32], &[0x33; 32]);
        let rid2 = compute_round_id(&pda(), 0, &bitmask, &[0x22; 32], &[0x33; 32]);
        assert_eq!(rid1, rid2);
    }

    #[test]
    fn round_id_changes_with_attempt_index() {
        let bitmask = [true, false, true, false, true, true, true];
        let rid0 = compute_round_id(&pda(), 0, &bitmask, &[0x22; 32], &[0x33; 32]);
        let rid1 = compute_round_id(&pda(), 1, &bitmask, &[0x22; 32], &[0x33; 32]);
        assert_ne!(rid0, rid1);
    }

    #[test]
    fn round_id_changes_with_bitmask() {
        let mut a = [true, false, true, false, true, true, true];
        let mut b = a;
        b[1] = true;
        b[2] = false;
        let rid_a = compute_round_id(&pda(), 0, &a, &[0x22; 32], &[0x33; 32]);
        let rid_b = compute_round_id(&pda(), 0, &b, &[0x22; 32], &[0x33; 32]);
        assert_ne!(rid_a, rid_b);
        // Sanity: the two bitmasks pack to different bytes.
        assert_ne!(participating_byte(&a), participating_byte(&b));
    }

    #[test]
    fn participating_byte_round_trips() {
        for byte in 0u8..=0b0111_1111 {
            let bools = bitmask_to_bools(byte);
            assert_eq!(participating_byte(&bools), byte);
        }
    }

    #[test]
    fn build_begin_request_carries_correct_round_id() {
        let pda = [0x11u8; 32];
        let bitmask = [true, false, true, false, true, true, true];
        let sighash = [0x22u8; 32];
        let path_hash = [0x33u8; 32];
        let path_canonical = vec![0x01, 0x05, b'a', b'l', b'i', b'c', b'e'];
        let payload = DispatchPayload {
            signing_request_pda: &pda,
            attempt_index: 0,
            participating: &bitmask,
            sighash_to_sign: &sighash,
            derivation_path_canonical: &path_canonical,
            derivation_path_hash: &path_hash,
            asset: "Btc",
            sighash_kind: 0,
        };
        let req = build_begin_request(&payload);
        let expected = compute_round_id(&pda, 0, &bitmask, &sighash, &path_hash);
        assert_eq!(req.round_id.unwrap().bytes, expected.to_vec());
        assert_eq!(req.attempt_index, 0);
        assert_eq!(req.participating_operators_bitmask, participating_byte(&bitmask) as u32);
    }
}
