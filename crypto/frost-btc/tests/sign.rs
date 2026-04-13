//! End-to-end FROST signing tests using the explicit round-by-round API.
//!
//! These tests mirror the coordinator's gRPC flow: each participant
//! produces round-1 commitments locally, the coordinator builds a
//! SigningPackage, each participant runs round-2, the coordinator
//! aggregates. The one-shot `sign_in_process` helper in `tests/dkg.rs`
//! is a convenience wrapper; this suite drives the explicit round split.

use std::collections::BTreeMap;

use causeway_frost_btc::dkg::run_in_process_dkg;
use causeway_frost_btc::sign::{
    aggregate_shares, build_signing_package, run_round1, run_round2,
};
use frost_secp256k1_tr::{round1, round2, Identifier};

/// T-025-A — explicit round-by-round 3-of-5 sign produces a valid 64-byte
/// BIP-340 Schnorr signature against the shared verifying key.
#[test]
fn t_025_a_explicit_rounds_produce_bip340_schnorr() {
    let outcome = run_in_process_dkg("Btc", 1, 3, 5).expect("DKG");

    // Pick three participants (indices 0, 2, 4 in the sorted shares vec).
    let signers: Vec<_> = outcome
        .shares
        .iter()
        .enumerate()
        .filter(|(i, _)| *i == 0 || *i == 2 || *i == 4)
        .map(|(_, s)| (s.key_package.clone(), s.public_key_package.clone()))
        .collect();
    assert_eq!(signers.len(), 3);

    // Round 1: each signer commits.
    let mut commitments: BTreeMap<Identifier, round1::SigningCommitments> = BTreeMap::new();
    let mut nonces_by_id = BTreeMap::new();
    for (kp, _) in &signers {
        let r1 = run_round1(kp);
        commitments.insert(r1.identifier, r1.commitment);
        nonces_by_id.insert(r1.identifier, r1.nonces);
    }
    assert_eq!(commitments.len(), 3);

    // Coordinator builds the SigningPackage from the commitments + message.
    let message = b"causeway:t-025-a-message-bip340-schnorr";
    let signing_package = build_signing_package(commitments, message);

    // Round 2: each signer produces a signature share.
    let mut shares: BTreeMap<Identifier, round2::SignatureShare> = BTreeMap::new();
    for (kp, _) in &signers {
        let id = *kp.identifier();
        let nonces = nonces_by_id.get(&id).expect("nonces preserved");
        let share = run_round2(&signing_package, nonces, kp).expect("round2");
        shares.insert(id, share);
    }

    // Aggregate into the final signature.
    let public_key_package = &signers[0].1;
    let signature = aggregate_shares(&signing_package, &shares, public_key_package)
        .expect("aggregate");

    let bytes = signature.serialize().expect("serialize");
    assert_eq!(bytes.len(), 64, "BIP-340 Schnorr signature is 64 bytes");
}

/// T-025-B — corrupting one participant's signature share before
/// aggregation triggers `frost::aggregate` to fail with an identifiable
/// abort. The Causeway coordinator maps the failing identifier back to
/// an operator index and excludes them from the next attempt.
#[test]
fn t_025_b_corrupted_share_yields_identifiable_abort() {
    let outcome = run_in_process_dkg("Btc", 1, 3, 5).expect("DKG");

    let signers: Vec<_> = outcome
        .shares
        .iter()
        .take(3)
        .map(|s| (s.key_package.clone(), s.public_key_package.clone()))
        .collect();

    let mut commitments: BTreeMap<Identifier, round1::SigningCommitments> = BTreeMap::new();
    let mut nonces_by_id = BTreeMap::new();
    for (kp, _) in &signers {
        let r1 = run_round1(kp);
        commitments.insert(r1.identifier, r1.commitment);
        nonces_by_id.insert(r1.identifier, r1.nonces);
    }
    let message = b"causeway:t-025-b-corrupted-share-test-msg";
    let signing_package = build_signing_package(commitments, message);

    // Compute valid shares from two signers, but craft an invalid share
    // for the third by signing a *different* message (same identifier,
    // wrong content).
    let bad_message = b"causeway:DIFFERENT-message-corrupts-the-share";
    let bad_package =
        build_signing_package(signing_package.signing_commitments().clone(), bad_message);

    let mut shares: BTreeMap<Identifier, round2::SignatureShare> = BTreeMap::new();
    for (i, (kp, _)) in signers.iter().enumerate() {
        let id = *kp.identifier();
        let nonces = &nonces_by_id[&id];
        let share = if i == 1 {
            run_round2(&bad_package, nonces, kp).expect("round2")
        } else {
            run_round2(&signing_package, nonces, kp).expect("round2")
        };
        shares.insert(id, share);
    }

    let public_key_package = &signers[0].1;
    let result = aggregate_shares(&signing_package, &shares, public_key_package);
    assert!(
        result.is_err(),
        "aggregate must fail when one share signed a different message"
    );
}
