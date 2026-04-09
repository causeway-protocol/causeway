//! Signature- and key-format verification helpers.
//!
//! Pure functions consumed by instruction handlers. Lives at the program
//! crate root rather than under `instructions/` because Day 4's
//! `complete_signing` work will land DER parsing and Ed25519 sysvar parsing
//! into the same module.

/// Validate a 33-byte compressed secp256k1 point.
///
/// We do **not** do a full curve-equation check on-chain — that's expensive
/// and the consumers (FROST/CGGMP21 libraries) reject invalid points during
/// signing anyway. We enforce the cheap structural invariants:
///   * prefix byte is 0x02 or 0x03 (even/odd parity tag),
///   * x-coordinate is strictly less than the secp256k1 field prime p.
///
/// Rejecting `0x04` (uncompressed) and rejecting an x-coordinate at or above
/// `p` are the two checks the spec calls out explicitly (CWY-001 T-001-D).
pub fn is_valid_compressed_secp256k1(point: &[u8; 33]) -> bool {
    let prefix = point[0];
    if prefix != 0x02 && prefix != 0x03 {
        return false;
    }
    // secp256k1 field prime p = 2^256 − 2^32 − 977.
    // Big-endian byte representation of p:
    const SECP256K1_P: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
    ];
    let x = &point[1..33];
    // Lexicographic compare of fixed-length big-endian integers is the same
    // as numeric compare. We need x < p strictly.
    for i in 0..32 {
        if x[i] < SECP256K1_P[i] {
            return true;
        }
        if x[i] > SECP256K1_P[i] {
            return false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_uncompressed_prefix() {
        let mut point = [0u8; 33];
        point[0] = 0x04;
        point[1] = 0x01;
        assert!(!is_valid_compressed_secp256k1(&point));
    }

    #[test]
    fn rejects_invalid_prefix_bytes() {
        for bad in [0x00u8, 0x01, 0x05, 0xff] {
            let mut point = [0u8; 33];
            point[0] = bad;
            point[1] = 0x01;
            assert!(!is_valid_compressed_secp256k1(&point));
        }
    }

    #[test]
    fn accepts_canonical_compressed_point_even_parity() {
        let mut point = [0u8; 33];
        point[0] = 0x02;
        point[32] = 0x01;
        assert!(is_valid_compressed_secp256k1(&point));
    }

    #[test]
    fn accepts_canonical_compressed_point_odd_parity() {
        let mut point = [0u8; 33];
        point[0] = 0x03;
        point[32] = 0x01;
        assert!(is_valid_compressed_secp256k1(&point));
    }

    #[test]
    fn rejects_x_coord_at_field_prime() {
        let mut point = [0u8; 33];
        point[0] = 0x02;
        // x = p (mod p), invalid as a field element representative.
        point[1..].copy_from_slice(&[
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
        ]);
        assert!(!is_valid_compressed_secp256k1(&point));
    }

    #[test]
    fn rejects_x_coord_above_field_prime() {
        let mut point = [0u8; 33];
        point[0] = 0x02;
        point[1..].fill(0xff);
        assert!(!is_valid_compressed_secp256k1(&point));
    }
}
