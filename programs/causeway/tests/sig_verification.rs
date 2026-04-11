//! Unit tests for the Ed25519 sysvar parser.
//!
//! Builds the exact byte layout the Solana runtime emits for an Ed25519
//! verification instruction and asserts the parser recovers the pubkey,
//! signature, and message fields — and rejects every documented malformed
//! shape.

use causeway::sig_verification::{parse_ed25519_instruction, Ed25519ParseError};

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
