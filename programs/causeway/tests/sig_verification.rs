//! Unit tests for the Ed25519 sysvar parser.
//!
//! Builds the exact byte layout the Solana runtime emits for an Ed25519
//! verification instruction and asserts the parser recovers the pubkey,
//! signature, and message fields — and rejects every documented malformed
//! shape.

use causeway::sig_verification::{
    is_low_s, parse_canonical_der_low_s, parse_ed25519_instruction, DerParseError,
    Ed25519ParseError,
};

const SAME_INSTRUCTION: u16 = u16::MAX;

/// Encode an Ed25519 verification instruction's data field.
///
/// Layout: `[num_sigs, padding, offsets..14 bytes, pubkey..32, sig..64, msg..N]`.
fn build_ed25519_instruction(pubkey: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.push(1); // num_signatures
    data.push(0); // padding

    let header_and_offsets_len = 2 + 14;
    let pubkey_offset = header_and_offsets_len as u16;
    let signature_offset = (header_and_offsets_len + 32) as u16;
    let message_offset = (header_and_offsets_len + 32 + 64) as u16;

    let mut offsets = Vec::new();
    offsets.extend_from_slice(&signature_offset.to_le_bytes());
    offsets.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    offsets.extend_from_slice(&pubkey_offset.to_le_bytes());
    offsets.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    offsets.extend_from_slice(&message_offset.to_le_bytes());
    offsets.extend_from_slice(&(message.len() as u16).to_le_bytes());
    offsets.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    assert_eq!(offsets.len(), 14);
    data.extend_from_slice(&offsets);

    data.extend_from_slice(pubkey);
    data.extend_from_slice(signature);
    data.extend_from_slice(message);
    data
}

#[test]
fn parses_canonical_instruction_correctly() {
    let pubkey = [0x11u8; 32];
    let signature = [0x22u8; 64];
    let message = b"causeway:complete:v1 test payload hash placeholder bytes";
    let data = build_ed25519_instruction(&pubkey, &signature, message);

    let view = parse_ed25519_instruction(&data).expect("parses");
    assert_eq!(view.num_signatures, 1);
    assert_eq!(view.pubkey, &pubkey);
    assert_eq!(view.signature, &signature);
    assert_eq!(view.message, message);
}

#[test]
fn parses_32_byte_message() {
    // The actual message in production is the 32-byte payload_hash.
    let pubkey = [0x33u8; 32];
    let signature = [0x44u8; 64];
    let message = [0x55u8; 32];
    let data = build_ed25519_instruction(&pubkey, &signature, &message);
    let view = parse_ed25519_instruction(&data).expect("parses");
    assert_eq!(view.message, &message);
    assert_eq!(view.message.len(), 32);
}

#[test]
fn rejects_empty_data() {
    let err = parse_ed25519_instruction(&[]).unwrap_err();
    assert_eq!(err, Ed25519ParseError::BadHeader);
}

#[test]
fn rejects_zero_signatures() {
    let mut data = vec![0u8; 64];
    data[0] = 0;
    assert_eq!(
        parse_ed25519_instruction(&data).unwrap_err(),
        Ed25519ParseError::BadHeader
    );
}

#[test]
fn rejects_multi_signature_layout() {
    // `num_signatures > 1` is unsupported by the Causeway program.
    let mut data = vec![0u8; 64];
    data[0] = 2;
    assert_eq!(
        parse_ed25519_instruction(&data).unwrap_err(),
        Ed25519ParseError::BadHeader
    );
}

#[test]
fn rejects_truncated_offsets_table() {
    // Header present, but offsets section cut short.
    let data = vec![1u8, 0, 0, 0, 0, 0]; // 6 bytes total — not enough for 14-byte offsets
    assert_eq!(
        parse_ed25519_instruction(&data).unwrap_err(),
        Ed25519ParseError::OffsetsTruncated
    );
}

#[test]
fn rejects_cross_instruction_signature_reference() {
    let pubkey = [1u8; 32];
    let signature = [2u8; 64];
    let message = [3u8; 32];
    let mut data = build_ed25519_instruction(&pubkey, &signature, &message);
    // Mutate signature_instruction_index (offset 4 inside data: 2-byte
    // header + 2-byte signature_offset = 4) to a non-0xFFFF value.
    data[4] = 0;
    data[5] = 0;
    assert_eq!(
        parse_ed25519_instruction(&data).unwrap_err(),
        Ed25519ParseError::CrossInstructionRefUnsupported
    );
}

#[test]
fn rejects_offset_past_end_of_data() {
    let pubkey = [4u8; 32];
    let signature = [5u8; 64];
    let message = [6u8; 32];
    let data = build_ed25519_instruction(&pubkey, &signature, &message);
    // Truncate so the signature offset claims more bytes than exist.
    let truncated = &data[..data.len() - 10];
    assert_eq!(
        parse_ed25519_instruction(truncated).unwrap_err(),
        Ed25519ParseError::OffsetOutOfBounds
    );
}

// ---- DER parser tests ----------------------------------------------------

/// Build a canonical DER signature from raw 32-byte big-endian r and s.
fn build_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    fn encode_integer(value: &[u8; 32]) -> Vec<u8> {
        // Strip leading zeroes, then prepend 0x00 if the high bit is set
        // (DER's two's-complement sign rule).
        let first_nonzero = value.iter().position(|&b| b != 0).unwrap_or(31);
        let mut body = value[first_nonzero..].to_vec();
        if body[0] & 0x80 != 0 {
            let mut padded = vec![0x00];
            padded.extend_from_slice(&body);
            body = padded;
        }
        let mut out = Vec::new();
        out.push(0x02);
        out.push(body.len() as u8);
        out.extend_from_slice(&body);
        out
    }
    let r_enc = encode_integer(r);
    let s_enc = encode_integer(s);
    let body_len = r_enc.len() + s_enc.len();
    let mut out = Vec::new();
    out.push(0x30);
    out.push(body_len as u8);
    out.extend_from_slice(&r_enc);
    out.extend_from_slice(&s_enc);
    out
}

/// A 32-byte big-endian value with the high bit *unset* and a non-zero
/// leading byte — encodes as exactly 32 bytes in DER (no padding, no
/// stripping). This is what 32-byte canonical low-S `r` and `s` look like
/// in real production signatures.
fn small_low_s() -> [u8; 32] {
    let mut s = [0u8; 32];
    s[0] = 0x10; // high bit unset, non-zero — full 32 bytes after encoding
    s[31] = 0x42;
    s
}

fn high_s() -> [u8; 32] {
    // n/2 + 1, big-endian
    [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
        0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa1,
    ]
}

#[test]
fn parses_canonical_low_s_signature() {
    let r = small_low_s();
    let s = small_low_s();
    let der = build_der(&r, &s);
    let (parsed_r, parsed_s) = parse_canonical_der_low_s(&der).expect("parse ok");
    assert_eq!(parsed_r, r);
    assert_eq!(parsed_s, s);
}

#[test]
fn parses_signature_with_high_bit_padding() {
    // r value with high bit set forces a leading 0x00 in DER.
    let mut r = [0u8; 32];
    r[0] = 0xff;
    r[31] = 0x01;
    let s = small_low_s();
    let der = build_der(&r, &s);
    assert!(der.len() <= 72);
    let (parsed_r, _) = parse_canonical_der_low_s(&der).expect("parse ok");
    assert_eq!(parsed_r, r);
}

#[test]
fn rejects_high_s() {
    let r = small_low_s();
    let s = high_s();
    let der = build_der(&r, &s);
    assert_eq!(
        parse_canonical_der_low_s(&der).unwrap_err(),
        DerParseError::HighSNotAccepted
    );
}

#[test]
fn rejects_signature_too_short() {
    let der = vec![0x30, 0x44]; // 2 bytes only
    assert_eq!(
        parse_canonical_der_low_s(&der).unwrap_err(),
        DerParseError::BadLength
    );
}

#[test]
fn rejects_signature_too_long() {
    let der = vec![0x30; 73];
    assert_eq!(
        parse_canonical_der_low_s(&der).unwrap_err(),
        DerParseError::BadLength
    );
}

#[test]
fn rejects_missing_sequence_tag() {
    let r = small_low_s();
    let s = small_low_s();
    let mut der = build_der(&r, &s);
    der[0] = 0x31; // wrong tag
    assert_eq!(
        parse_canonical_der_low_s(&der).unwrap_err(),
        DerParseError::MissingSequenceTag
    );
}

#[test]
fn rejects_zero_r_value_in_full_length_sig() {
    // Hand-craft a 70-byte DER where r is encoded as 32 bytes of zero.
    // build_der would shrink it to a 1-byte zero (which would also be
    // rejected, but for length reasons) — so we go below the helper.
    let s = small_low_s();
    let mut der = Vec::new();
    der.push(0x30);
    der.push(68); // body length
    // r: INTEGER, length 32, 32 zero bytes
    der.push(0x02);
    der.push(32);
    der.extend_from_slice(&[0u8; 32]);
    // s: INTEGER, length 32, low-S valid bytes
    der.push(0x02);
    der.push(32);
    der.extend_from_slice(&s);
    assert_eq!(der.len(), 70);
    let err = parse_canonical_der_low_s(&der).unwrap_err();
    assert!(
        matches!(err, DerParseError::NonCanonicalInteger),
        "expected NonCanonicalInteger, got {err:?}"
    );
}

#[test]
fn rejects_unnecessary_leading_zero_padding() {
    // r = 0x00 0x01 (positive 1, but with an unnecessary leading zero
    // because the high bit isn't set on 0x01). Must reject.
    let mut der = Vec::new();
    der.push(0x30);
    der.push(0x06); // body len: 0x02 0x02 0x00 0x01 0x02 0x01 0x01
    der.extend_from_slice(&[0x02, 0x02, 0x00, 0x01]);
    der.extend_from_slice(&[0x02, 0x01, 0x01]);
    assert_eq!(der.len(), 9);
    // Pad up to 70 bytes minimum so we don't fail the BadLength check first.
    while der.len() < 70 {
        der.push(0x00);
    }
    der[1] = (der.len() - 2) as u8;
    let err = parse_canonical_der_low_s(&der).unwrap_err();
    // Could be NonCanonicalInteger or a downstream length issue depending
    // on how the trailing pad lands; both are valid rejections of this
    // malformed input.
    assert!(
        matches!(
            err,
            DerParseError::NonCanonicalInteger | DerParseError::BadIntegerLength
        ),
        "expected canonical/length rejection, got {err:?}"
    );
}

#[test]
fn low_s_helper_at_boundary() {
    // n / 2 itself is canonical (== boundary).
    let half_n: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
        0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
    ];
    assert!(is_low_s(&half_n));
    // n/2 + 1 is high-S.
    assert!(!is_low_s(&high_s()));
}
