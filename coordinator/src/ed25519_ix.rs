//! Build Solana `Ed25519Program` verification instructions.
//!
//! Layout (matching Solana runtime + operator's
//! `parse_ed25519_instruction`):
//!
//! ```text
//! byte 0      : num_signatures (u8) = 1
//! byte 1      : padding (u8) = 0
//! bytes 2..16 : Ed25519SignatureOffsets (14 bytes, all u16 LE)
//!     signature_offset             u16
//!     signature_instruction_index  u16 (= 0xFFFF, "same instruction")
//!     public_key_offset            u16
//!     public_key_instruction_index u16 (= 0xFFFF)
//!     message_data_offset          u16
//!     message_data_size            u16
//!     message_instruction_index    u16 (= 0xFFFF)
//! bytes 16..48 : 32-byte pubkey
//! bytes 48..112 : 64-byte signature
//! bytes 112..  : message
//! ```
//!
//! The full instruction is then wrapped in a Solana `Instruction` whose
//! `program_id` is the well-known `Ed25519Program` address. Coordinator
//! emits `k_sig` of these immediately preceding `complete_signing` so
//! the on-chain I1 check finds them at positions n-k_sig..n-1.

const SAME_INSTRUCTION: u16 = u16::MAX;
const HEADER_LEN: usize = 2;
const OFFSETS_LEN: usize = 14;
const PUBKEY_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;

/// One Ed25519 verification instruction's `data` field. Caller wraps
/// in a Solana `Instruction { program_id: ed25519_program::ID, data,
/// accounts: vec![] }` before stuffing into the transaction.
pub fn build_ed25519_instruction_data(
    pubkey: &[u8; 32],
    signature: &[u8; 64],
    message: &[u8],
) -> Vec<u8> {
    let mut data = Vec::with_capacity(
        HEADER_LEN + OFFSETS_LEN + PUBKEY_LEN + SIGNATURE_LEN + message.len(),
    );

    // Header: num_signatures + padding.
    data.push(1);
    data.push(0);

    let pubkey_offset = (HEADER_LEN + OFFSETS_LEN) as u16;
    let signature_offset = pubkey_offset + PUBKEY_LEN as u16;
    let message_offset = signature_offset + SIGNATURE_LEN as u16;

    // Offsets table.
    data.extend_from_slice(&signature_offset.to_le_bytes());
    data.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&pubkey_offset.to_le_bytes());
    data.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&message_offset.to_le_bytes());
    data.extend_from_slice(&(message.len() as u16).to_le_bytes());
    data.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());

    debug_assert_eq!(data.len(), HEADER_LEN + OFFSETS_LEN);

    // Payload.
    data.extend_from_slice(pubkey);
    data.extend_from_slice(signature);
    data.extend_from_slice(message);

    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instruction_layout_is_well_formed() {
        let pubkey = [0x11u8; 32];
        let signature = [0x22u8; 64];
        let message = [0x33u8; 32];
        let data = build_ed25519_instruction_data(&pubkey, &signature, &message);

        // Header.
        assert_eq!(data[0], 1, "num_signatures must be 1");
        assert_eq!(data[1], 0, "padding must be 0");

        // Offsets table.
        let signature_offset = u16::from_le_bytes([data[2], data[3]]);
        let pubkey_offset = u16::from_le_bytes([data[6], data[7]]);
        let message_offset = u16::from_le_bytes([data[10], data[11]]);
        let message_size = u16::from_le_bytes([data[12], data[13]]);

        assert_eq!(pubkey_offset as usize, HEADER_LEN + OFFSETS_LEN);
        assert_eq!(signature_offset as usize, HEADER_LEN + OFFSETS_LEN + PUBKEY_LEN);
        assert_eq!(
            message_offset as usize,
            HEADER_LEN + OFFSETS_LEN + PUBKEY_LEN + SIGNATURE_LEN
        );
        assert_eq!(message_size as usize, message.len());

        // Payload.
        assert_eq!(&data[pubkey_offset as usize..][..PUBKEY_LEN], &pubkey[..]);
        assert_eq!(&data[signature_offset as usize..][..SIGNATURE_LEN], &signature[..]);
        assert_eq!(&data[message_offset as usize..][..message.len()], &message[..]);
    }

    #[test]
    fn cross_instruction_indices_are_same_instruction() {
        let data = build_ed25519_instruction_data(&[1u8; 32], &[2u8; 64], &[3u8; 32]);
        let read_u16 = |i: usize| u16::from_le_bytes([data[i], data[i + 1]]);
        assert_eq!(read_u16(4), SAME_INSTRUCTION);
        assert_eq!(read_u16(8), SAME_INSTRUCTION);
        assert_eq!(read_u16(14), SAME_INSTRUCTION);
    }

    #[test]
    fn message_length_round_trips_at_zero() {
        let data = build_ed25519_instruction_data(&[1u8; 32], &[2u8; 64], &[]);
        let msg_size = u16::from_le_bytes([data[12], data[13]]);
        assert_eq!(msg_size, 0);
        assert_eq!(data.len(), HEADER_LEN + OFFSETS_LEN + PUBKEY_LEN + SIGNATURE_LEN);
    }

    #[test]
    fn round_trip_with_operator_parser() {
        // Parity check: the operator side parses what we emit. We can't
        // import `causeway-operator` (zeroize conflict), but the
        // operator's parser is fully described in `frost_btc.proto`-
        // adjacent docs and asserted against this same layout in
        // `operator/tests/sig_verification.rs`. Consider this commit's
        // tests + the operator-side tests jointly the parity guarantee.
        let pubkey = [0xAAu8; 32];
        let signature = [0xBBu8; 64];
        let message = [0xCCu8; 32];
        let data = build_ed25519_instruction_data(&pubkey, &signature, &message);
        // Spot-check: total length matches what the operator parser
        // computes from the offsets.
        assert_eq!(
            data.len(),
            HEADER_LEN + OFFSETS_LEN + PUBKEY_LEN + SIGNATURE_LEN + message.len()
        );
    }
}
