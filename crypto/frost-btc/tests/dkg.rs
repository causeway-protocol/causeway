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

use causeway_frost_btc::dkg::{
    run_in_process_dkg, run_in_process_dkg_seeded, simulate_round1_dropout, DkgError,
};
use causeway_frost_btc::sign::sign_in_process;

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

/// T-024-A — aborting one operator mid-DKG produces a clean failure.
/// The ceremony must report `WrongParticipantCount` rather than continue
/// with degraded participant set or leave half-state behind.
#[test]
fn t_024_a_round1_dropout_aborts_cleanly() {
    let result = simulate_round1_dropout("Btc", 1, 3, 5, 3); // op 3 drops
    assert!(matches!(
        result,
        Err(DkgError::WrongParticipantCount { expected: 5, got: 4 })
    ));
}

/// T-024-B — running the same DKG with the same RNG seed produces an
/// identical transcript hash. Different seeds → different hash.
#[test]
fn t_024_b_transcript_hash_reproducible_with_same_seed() {
    let seed_a = [0x42u8; 32];
    let seed_b = [0x99u8; 32];

    let a1 = run_in_process_dkg_seeded("Btc", 1, 3, 5, seed_a).unwrap();
    let a2 = run_in_process_dkg_seeded("Btc", 1, 3, 5, seed_a).unwrap();
    assert_eq!(
        a1.transcript.dkg_transcript_hash(),
        a2.transcript.dkg_transcript_hash(),
        "same seed must yield identical transcript hash"
    );
    let b = run_in_process_dkg_seeded("Btc", 1, 3, 5, seed_b).unwrap();
    assert_ne!(
        a1.transcript.dkg_transcript_hash(),
        b.transcript.dkg_transcript_hash(),
        "different seed must yield different transcript hash"
    );
}

/// T-024-D — two of the five participants is below the 3-of-5 threshold
/// and must fail. The harness function rejects up front; if a caller goes
/// around the harness check, FROST's own aggregate step would still
/// reject the result.
#[test]
fn t_024_d_two_of_five_signing_rejected() {
    let outcome = run_in_process_dkg("Btc", 1, 3, 5).expect("DKG");
    let signers: Vec<_> = outcome
        .shares
        .iter()
        .take(2)
        .map(|s| (s.key_package.clone(), s.public_key_package.clone()))
        .collect();
    assert_eq!(signers.len(), 2);

    let message = b"causeway:t-024-d-test-payload-32-bytes-pad__";
    let result = sign_in_process(&signers, 3, message);
    assert!(matches!(
        result,
        Err(causeway_frost_btc::sign::SignError::InsufficientSigners { got: 2, need: 3 })
    ));
}

/// T-024-C — three of the five participants must be able to produce a
/// valid 64-byte BIP-340 Schnorr signature against the shared verifying key.
#[test]
fn t_024_c_three_of_five_signing_succeeds() {
    let outcome = run_in_process_dkg("Btc", 1, 3, 5).expect("DKG");

    // Pick participants 1, 3, 5 (indices 0, 2, 4 in the sorted shares vec).
    let signers: Vec<_> = outcome
        .shares
        .iter()
        .enumerate()
        .filter(|(i, _)| *i == 0 || *i == 2 || *i == 4)
        .map(|(_, s)| (s.key_package.clone(), s.public_key_package.clone()))
        .collect();
    assert_eq!(signers.len(), 3);

    let message = b"causeway:t-024-c-test-payload-32-bytes-pad__";
    let signature = sign_in_process(&signers, 3, message).expect("sign succeeds");

    // BIP-340 Schnorr signatures serialise to 64 bytes.
    let bytes = signature.serialize().expect("serialize");
    assert_eq!(bytes.len(), 64);
}
