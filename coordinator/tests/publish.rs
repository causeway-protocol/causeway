//! T-015-A — publish path produces a transaction layout that the
//! on-chain `complete_signing` instruction will accept.
//!
//! Without `solana-test-validator` we can't actually land the
//! transaction, but we can verify the structural shape:
//!   * Exactly 5 Ed25519 verification instructions (M1 5-of-7 freeze).
//!   * Each carries the canonical payload_hash as its message.
//!   * Operator pubkeys appear in ascending bitmask order.
//!   * `complete_signing` arguments are wired correctly from inputs.
//!
//! The live-validator variant (T-015-A in spec form) lands during the
//! Day 11 e2e harness.

use causeway_coordinator::publish::{
    build_publish_transaction, ComputeBudgetPolicy, PublishInputs,
};

fn operator_set() -> [[u8; 32]; 7] {
    let mut s = [[0u8; 32]; 7];
    for i in 0..7 {
        s[i] = [i as u8 + 1; 32];
    }
    s
}

fn five_of_seven_attestations(bitmask: &[bool; 7]) -> [Option<[u8; 64]>; 7] {
    let mut atts: [Option<[u8; 64]>; 7] = [None; 7];
    for i in 0..7 {
        if bitmask[i] {
            atts[i] = Some([0xAA + i as u8; 64]);
        }
    }
    atts
}

#[test]
fn t_015_a_publish_path_layout_matches_spec() {
    let bitmask = [true, false, true, false, true, true, true]; // ops 0,2,4,5,6
    let ops = operator_set();
    let atts = five_of_seven_attestations(&bitmask);
    let payload_hash = [0xCDu8; 32];
    let mut signature_blob = [0u8; 80];
    signature_blob[..64].fill(0x42);

    let tx = build_publish_transaction(&PublishInputs {
        participating: &bitmask,
        operator_set: &ops,
        attestations: &atts,
        payload_hash: &payload_hash,
        attempt_index: 0,
        round_id: [0xCC; 32],
        signature_format: 0, // Schnorr64
        signature_blob,
        signature_len: 64,
        compute_budget: ComputeBudgetPolicy::Default,
    })
    .expect("build");

    // 1. Exactly 5 Ed25519 verification instructions.
    assert_eq!(tx.ed25519_verifications.len(), 5);

    // 2. Each carries the canonical payload_hash as its message. We
    // can verify by reading the message back out of the instruction's
    // wire-format data field.
    for ix in &tx.ed25519_verifications {
        let data = &ix.0;
        let message_offset = u16::from_le_bytes([data[10], data[11]]) as usize;
        let message_size = u16::from_le_bytes([data[12], data[13]]) as usize;
        assert_eq!(
            &data[message_offset..message_offset + message_size],
            &payload_hash[..]
        );
    }

    // 3. Operator pubkeys appear in ascending bitmask order. selected
    // = [0, 2, 4, 5, 6] for this bitmask.
    let expected_indices: Vec<usize> = (0..7).filter(|&i| bitmask[i]).collect();
    assert_eq!(expected_indices, vec![0, 2, 4, 5, 6]);
    for (j, idx) in expected_indices.iter().enumerate() {
        let data = &tx.ed25519_verifications[j].0;
        let pubkey_offset = u16::from_le_bytes([data[6], data[7]]) as usize;
        assert_eq!(&data[pubkey_offset..pubkey_offset + 32], &ops[*idx]);
    }

    // 4. complete_signing args propagated.
    let args = &tx.complete_signing_args;
    assert_eq!(args.participating_operators, bitmask);
    assert_eq!(args.attempt_index, 0);
    assert_eq!(args.round_id, [0xCC; 32]);
    assert_eq!(args.signature_blob[..64], [0x42u8; 64]);
    assert_eq!(args.signature_len, 64);
    for i in 0..7 {
        assert_eq!(args.operator_attestations[i].is_some(), bitmask[i]);
    }
}

#[test]
fn t_015_a_compute_budget_default_when_unset() {
    let bitmask = [true, true, true, true, true, false, false];
    let tx = build_publish_transaction(&PublishInputs {
        participating: &bitmask,
        operator_set: &operator_set(),
        attestations: &five_of_seven_attestations(&bitmask),
        payload_hash: &[0u8; 32],
        attempt_index: 0,
        round_id: [0; 32],
        signature_format: 0,
        signature_blob: [0u8; 80],
        signature_len: 64,
        compute_budget: ComputeBudgetPolicy::Default,
    })
    .unwrap();
    assert_eq!(tx.compute_budget, ComputeBudgetPolicy::Default);
}
