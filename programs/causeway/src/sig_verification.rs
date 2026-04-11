//! Signature- and key-format verification helpers.
//!
//! Pure functions consumed by instruction handlers. Holds:
//!   * Compressed-secp256k1 point format check (used by `initialize_vault`).
//!   * Ed25519 sysvar instruction parser (used by `complete_signing` for I1).
//!   * DER ECDSA parser with low-S enforcement (used by `complete_signing`
//!     for I7).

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

/// Parsed view of a single-signature Ed25519 verification instruction.
///
/// Spec layout (`solana-program/src/ed25519_program.rs`):
///   byte 0     = num_signatures: u8 (must be 1 for our use)
///   byte 1     = padding: u8 (zero)
///   bytes 2..16 = Ed25519SignatureOffsets {
///       signature_offset:                u16 LE,
///       signature_instruction_index:     u16 LE,
///       public_key_offset:               u16 LE,
///       public_key_instruction_index:    u16 LE,
///       message_data_offset:             u16 LE,
///       message_data_size:               u16 LE,
///       message_instruction_index:       u16 LE,
///   }
///   then the pubkey / message / signature blobs at the indicated offsets,
///   typically with `*_instruction_index = 0xFFFF` (= "same instruction").
///
/// We only support the same-instruction layout — that's how the coordinator
/// builds these and how I1 is specified to be checked.
#[derive(Debug, Clone, Copy)]
pub struct Ed25519View<'a> {
    pub num_signatures: u8,
    pub pubkey: &'a [u8],
    pub signature: &'a [u8],
    pub message: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Ed25519ParseError {
    /// Header missing or `num_signatures != 1`.
    BadHeader,
    /// Offsets table truncated.
    OffsetsTruncated,
    /// One of the `*_instruction_index` fields was not 0xFFFF.
    CrossInstructionRefUnsupported,
    /// An offset/size combination ran past the end of the instruction data.
    OffsetOutOfBounds,
    /// `public_key_offset` slice is not 32 bytes.
    PubkeySizeWrong,
    /// `signature_offset` slice is not 64 bytes.
    SignatureSizeWrong,
}

const ED25519_OFFSETS_LEN: usize = 14;
const ED25519_HEADER_LEN: usize = 2;
const ED25519_SAME_INSTRUCTION: u16 = u16::MAX;

/// Parse a single Ed25519 verification instruction's data field.
///
/// Returns a non-owning view into the same buffer. Caller is responsible for
/// invoking the actual signature check via the runtime — the Solana
/// `Ed25519Program` ID having executed successfully (which is implicit if
/// the transaction landed) means the signature is already valid; we only
/// extract pubkey/message/signature so we can compare them to expected
/// values from the canonical `payload_hash` and the operator set.
pub fn parse_ed25519_instruction(data: &[u8]) -> Result<Ed25519View<'_>, Ed25519ParseError> {
    if data.len() < ED25519_HEADER_LEN {
        return Err(Ed25519ParseError::BadHeader);
    }
    let num_signatures = data[0];
    if num_signatures != 1 {
        return Err(Ed25519ParseError::BadHeader);
    }
    // padding byte at data[1] is intentionally not asserted; some libs set
    // it to zero, others don't bother. The Solana runtime tolerates either.

    let offsets_start = ED25519_HEADER_LEN;
    let offsets_end = offsets_start + ED25519_OFFSETS_LEN;
    if data.len() < offsets_end {
        return Err(Ed25519ParseError::OffsetsTruncated);
    }
    let off = &data[offsets_start..offsets_end];
    let read_u16 = |i: usize| u16::from_le_bytes([off[i], off[i + 1]]);

    let signature_offset = read_u16(0) as usize;
    let signature_instruction_index = read_u16(2);
    let public_key_offset = read_u16(4) as usize;
    let public_key_instruction_index = read_u16(6);
    let message_data_offset = read_u16(8) as usize;
    let message_data_size = read_u16(10) as usize;
    let message_instruction_index = read_u16(12);

    if signature_instruction_index != ED25519_SAME_INSTRUCTION
        || public_key_instruction_index != ED25519_SAME_INSTRUCTION
        || message_instruction_index != ED25519_SAME_INSTRUCTION
    {
        return Err(Ed25519ParseError::CrossInstructionRefUnsupported);
    }

    let signature_end = signature_offset
        .checked_add(64)
        .ok_or(Ed25519ParseError::OffsetOutOfBounds)?;
    let public_key_end = public_key_offset
        .checked_add(32)
        .ok_or(Ed25519ParseError::OffsetOutOfBounds)?;
    let message_end = message_data_offset
        .checked_add(message_data_size)
        .ok_or(Ed25519ParseError::OffsetOutOfBounds)?;
    if signature_end > data.len()
        || public_key_end > data.len()
        || message_end > data.len()
    {
        return Err(Ed25519ParseError::OffsetOutOfBounds);
    }

    let pubkey = &data[public_key_offset..public_key_end];
    let signature = &data[signature_offset..signature_end];
    let message = &data[message_data_offset..message_end];

    if pubkey.len() != 32 {
        return Err(Ed25519ParseError::PubkeySizeWrong);
    }
    if signature.len() != 64 {
        return Err(Ed25519ParseError::SignatureSizeWrong);
    }

    Ok(Ed25519View {
        num_signatures,
        pubkey,
        signature,
        message,
    })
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
