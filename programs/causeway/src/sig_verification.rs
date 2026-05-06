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

/// View into a parsed secp256k1 verification instruction. Mirrors
/// `Ed25519View` but uses ETH's 20-byte `eth_address` instead of a
/// 32-byte pubkey, per the `secp256k1_program` precompile spec.
#[derive(Debug)]
pub struct Secp256k1View<'a> {
    pub num_signatures: u8,
    pub eth_address: &'a [u8],
    pub signature: &'a [u8],
    pub message: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Secp256k1ParseError {
    /// Header missing or `num_signatures != 1`.
    BadHeader,
    /// Offsets table truncated.
    OffsetsTruncated,
    /// One of the `*_instruction_index` fields was not 0xFF.
    CrossInstructionRefUnsupported,
    /// An offset/size combination ran past the end of the instruction data.
    OffsetOutOfBounds,
    /// `eth_address_offset` slice is not 20 bytes.
    EthAddressSizeWrong,
    /// `signature_offset` slice is not 64 bytes.
    SignatureSizeWrong,
}

const SECP256K1_OFFSETS_LEN: usize = 11;
const SECP256K1_HEADER_LEN: usize = 1;
/// `0xFF` for secp256k1 — *not* `0xFFFF` like Ed25519 — because the
/// instruction-index fields are u8 here (single-byte) rather than u16.
const SECP256K1_SAME_INSTRUCTION: u8 = u8::MAX;

/// Parse one `secp256k1_program` verification instruction's data.
///
/// Layout (matches Solana runtime + the precompile docs):
///
///   byte 0:    num_signatures (u8) = 1
///   bytes 1..12: SecpSignatureOffsets (11 bytes)
///       signature_offset             u16 LE
///       signature_instruction_index  u8  (= 0xFF, "same instruction")
///       eth_address_offset           u16 LE
///       eth_address_instruction_index u8 (= 0xFF)
///       message_data_offset          u16 LE
///       message_data_size            u16 LE
///       message_instruction_index    u8  (= 0xFF)
///   then payload bytes at the offsets above.
pub fn parse_secp256k1_instruction(data: &[u8]) -> Result<Secp256k1View<'_>, Secp256k1ParseError> {
    if data.len() < SECP256K1_HEADER_LEN {
        return Err(Secp256k1ParseError::BadHeader);
    }
    let num_signatures = data[0];
    if num_signatures != 1 {
        return Err(Secp256k1ParseError::BadHeader);
    }

    let offsets_start = SECP256K1_HEADER_LEN;
    let offsets_end = offsets_start + SECP256K1_OFFSETS_LEN;
    if data.len() < offsets_end {
        return Err(Secp256k1ParseError::OffsetsTruncated);
    }
    let off = &data[offsets_start..offsets_end];

    let signature_offset = u16::from_le_bytes([off[0], off[1]]) as usize;
    let signature_instruction_index = off[2];
    let eth_address_offset = u16::from_le_bytes([off[3], off[4]]) as usize;
    let eth_address_instruction_index = off[5];
    let message_data_offset = u16::from_le_bytes([off[6], off[7]]) as usize;
    let message_data_size = u16::from_le_bytes([off[8], off[9]]) as usize;
    let message_instruction_index = off[10];

    // The Solana secp256k1 precompile treats instruction_index as an
    // absolute tx-position and rejects u8::MAX, so we can't use the
    // "same instruction" sentinel pattern Ed25519 has. The CLI writes
    // the actual tx-position of THIS verify ix into all three fields
    // and points the offsets at this ix's own data. We only enforce
    // that the three fields agree — if they did differ, the offsets
    // would be reading from different ixs and the eth_address /
    // message bytes we extract below wouldn't be from this verify ix.
    if signature_instruction_index != eth_address_instruction_index
        || signature_instruction_index != message_instruction_index
    {
        return Err(Secp256k1ParseError::CrossInstructionRefUnsupported);
    }
    let _ = SECP256K1_SAME_INSTRUCTION;

    let signature_end = signature_offset
        .checked_add(64)
        .ok_or(Secp256k1ParseError::OffsetOutOfBounds)?;
    let eth_address_end = eth_address_offset
        .checked_add(20)
        .ok_or(Secp256k1ParseError::OffsetOutOfBounds)?;
    let message_end = message_data_offset
        .checked_add(message_data_size)
        .ok_or(Secp256k1ParseError::OffsetOutOfBounds)?;
    if signature_end > data.len()
        || eth_address_end > data.len()
        || message_end > data.len()
    {
        return Err(Secp256k1ParseError::OffsetOutOfBounds);
    }

    let eth_address = &data[eth_address_offset..eth_address_end];
    let signature = &data[signature_offset..signature_end];
    let message = &data[message_data_offset..message_end];

    if eth_address.len() != 20 {
        return Err(Secp256k1ParseError::EthAddressSizeWrong);
    }
    if signature.len() != 64 {
        return Err(Secp256k1ParseError::SignatureSizeWrong);
    }

    Ok(Secp256k1View {
        num_signatures,
        eth_address,
        signature,
        message,
    })
}

/// Half the secp256k1 group order, big-endian. A signature is "low-S" iff
/// `s <= n/2` where `n` is the curve's group order. Modern Bitcoin and
/// Ethereum chains reject high-S signatures as a malleability defence.
///
/// `n     = 0xFFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141`
/// `n / 2 = 0x7FFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 5D576E73 57A4501D DFE92F46 681B20A0`
const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
    0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

#[derive(Debug, PartialEq, Eq)]
pub enum DerParseError {
    /// Length outside the [70, 72] range we accept on-chain.
    BadLength,
    /// Missing the leading SEQUENCE tag (0x30).
    MissingSequenceTag,
    /// Declared SEQUENCE length doesn't match the slice we were handed.
    SequenceLengthMismatch,
    /// Missing one of the two INTEGER tags (0x02).
    MissingIntegerTag,
    /// Either `r` or `s` had an out-of-range length (must be 32 bytes after
    /// stripping any leading zero pad).
    BadIntegerLength,
    /// `r` or `s` was zero, negative, or had an unnecessary leading zero.
    NonCanonicalInteger,
    /// `s` is larger than `n / 2`.
    HighSNotAccepted,
}

/// Parse a DER-encoded ECDSA signature and enforce the canonical form
/// + low-S rule. Returns the 32-byte big-endian `r` and `s` values on
/// success. On-chain we don't actually need them — we only assert the
/// signature is canonical and low-S — but extracting them lets tests
/// double-check the parser behaviour.
pub fn parse_canonical_der_low_s(sig: &[u8]) -> Result<([u8; 32], [u8; 32]), DerParseError> {
    if !(70..=72).contains(&sig.len()) {
        return Err(DerParseError::BadLength);
    }
    if sig[0] != 0x30 {
        return Err(DerParseError::MissingSequenceTag);
    }
    let declared_len = sig[1] as usize;
    if declared_len + 2 != sig.len() {
        return Err(DerParseError::SequenceLengthMismatch);
    }
    if sig[2] != 0x02 {
        return Err(DerParseError::MissingIntegerTag);
    }
    let r_len = sig[3] as usize;
    if r_len == 0 || r_len > 33 {
        return Err(DerParseError::BadIntegerLength);
    }
    let r_start = 4usize;
    let r_end = r_start + r_len;
    if r_end + 2 > sig.len() {
        return Err(DerParseError::BadIntegerLength);
    }
    if sig[r_end] != 0x02 {
        return Err(DerParseError::MissingIntegerTag);
    }
    let s_len = sig[r_end + 1] as usize;
    if s_len == 0 || s_len > 33 {
        return Err(DerParseError::BadIntegerLength);
    }
    let s_start = r_end + 2;
    let s_end = s_start + s_len;
    if s_end != sig.len() {
        return Err(DerParseError::BadIntegerLength);
    }

    let r = canonicalise_der_integer(&sig[r_start..r_end])?;
    let s = canonicalise_der_integer(&sig[s_start..s_end])?;

    if !is_low_s(&s) {
        return Err(DerParseError::HighSNotAccepted);
    }
    Ok((r, s))
}

/// Strip the leading zero (if any) and return the 32-byte big-endian value.
/// Rejects zero, negative (high bit set without leading zero), and
/// non-canonical leading-zero forms.
fn canonicalise_der_integer(bytes: &[u8]) -> Result<[u8; 32], DerParseError> {
    if bytes.is_empty() {
        return Err(DerParseError::NonCanonicalInteger);
    }
    let stripped = if bytes[0] == 0x00 {
        // Leading zero is only canonical when the next byte's high bit is set
        // (otherwise the value would be interpreted as negative without it).
        if bytes.len() == 1 {
            return Err(DerParseError::NonCanonicalInteger);
        }
        if bytes[1] & 0x80 == 0 {
            return Err(DerParseError::NonCanonicalInteger);
        }
        &bytes[1..]
    } else {
        // High bit unset means positive without padding — what we want.
        if bytes[0] & 0x80 != 0 {
            return Err(DerParseError::NonCanonicalInteger);
        }
        bytes
    };
    if stripped.len() > 32 {
        return Err(DerParseError::BadIntegerLength);
    }
    if stripped.iter().all(|&b| b == 0) {
        return Err(DerParseError::NonCanonicalInteger);
    }
    let mut out = [0u8; 32];
    out[32 - stripped.len()..].copy_from_slice(stripped);
    Ok(out)
}

/// `s <= n/2` in big-endian byte comparison.
pub fn is_low_s(s: &[u8; 32]) -> bool {
    for i in 0..32 {
        if s[i] < SECP256K1_HALF_N[i] {
            return true;
        }
        if s[i] > SECP256K1_HALF_N[i] {
            return false;
        }
    }
    // Equal: s == n/2 is still canonical low-S by convention.
    true
}

/// Canonicality + length check for a 64-byte FROST-RedJubjub /
/// FROST-RedPallas Schnorr signature. RedDSA signatures are
/// inherently canonical: the signing equation pins `s`, and `R`
/// must be a non-identity point on the prime-order subgroup.
///
/// On-chain we check the cheap structural invariants:
///   * length is exactly 64 bytes,
///   * the first 32 bytes (`R`) are not the identity point (all zero
///     bytes — Sapling and Orchard both encode the identity as
///     `[0; 32]`).
///
/// Full point-validity + signature equation verification happens in
/// the off-chain prover side; on-chain code trusts the operator
/// quorum's ed25519 attestation path for I4 and only re-checks the
/// structural canonicality of the final aggregate.
pub fn is_valid_reddsa64(sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    // R must not be the identity. Both Jubjub and Pallas encode the
    // identity / point-at-infinity as 32 zero bytes.
    if sig[..32].iter().all(|b| *b == 0) {
        return false;
    }
    true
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
