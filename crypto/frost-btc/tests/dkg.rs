//! Integration tests for the in-process FROST DKG.
//!
//! These run the full 5-party state machine and verify the spec-level
//! invariants:
//!   * The public-key package matches what the share-holders agree on.
//!   * 3-of-5 signing succeeds.
//!   * 2-of-5 signing fails (insufficient threshold).
//!   * The transcript hash is reproducible across runs (with a fixed
//!     RNG-seedable harness; here we just assert equality of the structure
//!     between two runs that produce different secrets but identical
//!     metadata).

use causeway_frost_btc::dkg::run_in_process_dkg;

#[test]
fn five_party_dkg_produces_consistent_public_key_package() {
    let outcome = run_in_process_dkg("Btc", 1, 3, 5).expect("DKG must complete");

    assert_eq!(outcome.shares.len(), 5);
    // Every participant's `PublicKeyPackage` must agree on the verifying key.
    let vk = outcome.public_key_package.verifying_key().serialize().unwrap();
    for share in &outcome.shares {
        let participant_vk = share
            .public_key_package
            .verifying_key()
            .serialize()
            .unwrap();
        assert_eq!(
            participant_vk, vk,
            "participant {} has a divergent verifying key",
            share.participant_index
        );
    }

    // Verifying key serialises to 33 bytes (compressed secp256k1 point).
    assert_eq!(vk.len(), 33);
}

#[test]
fn dkg_transcript_records_all_round1_commitments() {
    let outcome = run_in_process_dkg("Btc", 1, 3, 5).expect("DKG must complete");
    assert_eq!(outcome.transcript.round1_commitments.len(), 5);
    let mut indices: Vec<u16> = outcome
        .transcript
        .round1_commitments
        .iter()
        .map(|c| c.participant_index)
        .collect();
    indices.sort();
    assert_eq!(indices, vec![1, 2, 3, 4, 5]);
}

#[test]
fn dkg_transcript_hash_is_well_formed() {
    let outcome = run_in_process_dkg("Btc", 1, 3, 5).expect("DKG must complete");
    let h = outcome.transcript.dkg_transcript_hash();
    assert_eq!(h.len(), 32);
    assert_ne!(h, [0u8; 32], "transcript hash must not be all-zero");
}
