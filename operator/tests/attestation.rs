//! T-011 — operator attestation tests.
//!
//! Two suites:
//!
//! * Local round-trip: build payload, sign with identity Ed25519, verify
//!   under the public key. (T-011-A, T-011-B, T-011-C.)
//! * Cross-program parity: load `programs/causeway/tests/fixtures/
//!   payload_hash_vectors.json` and assert the operator's
//!   `build_payload_hash` produces the same `expected_payload_hash` as
//!   the on-chain implementation. (T-011-D.)
//!
//! The shared fixture file is the source of truth; running the program
//! crate's `payload_hash_fixtures::emit_vectors` test regenerates it
//! whenever the I4 layout changes intentionally.

use causeway_operator::attestation::{build_payload_hash, sign_payload, AttestationInputs};
use ed25519_dalek::{SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;

const FIXTURE_PATH: &str =
    "../programs/causeway/tests/fixtures/payload_hash_vectors.json";

#[derive(serde::Deserialize)]
struct Vector {
    label: String,
    signing_request_pda: String,
    vault: String,
    tenant: String,
    derivation_path_hash: String,
    sighash_kind: u8,
    sighash_to_sign: String,
    signature_format: u8,
    attempt_index: u8,
    participating: [bool; 7],
    round_id: String,
    is_rotation_drain: bool,
    destination_address_hash: String,
    signature_blob_hex: String,
    expected_payload_hash: String,
}

#[derive(serde::Deserialize)]
struct VectorFile {
    vectors: Vec<Vector>,
}

fn from_hex32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).expect("hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

/// T-011-A — round-trip: build payload, sign, verify with the public key.
#[test]
fn t_011_a_round_trip_sign_and_verify() {
    let mut rng = OsRng;
    let sk = SigningKey::generate(&mut rng);
    let vk: VerifyingKey = sk.verifying_key();
    let pda = [1u8; 32];
    let vault = [2u8; 32];
    let tenant = [3u8; 32];
    let path = [4u8; 32];
    let sighash = [5u8; 32];
    let round = [6u8; 32];
    let dest = [0u8; 32];
    let bitmask = [true, false, true, false, true, true, true];
    let blob = [0xAAu8; 64];

    let inputs = AttestationInputs {
        signing_request_pda: &pda,
        vault: &vault,
        tenant: &tenant,
        derivation_path_hash: &path,
        sighash_kind: 0,
        sighash_to_sign: &sighash,
        signature_format: 0,
        attempt_index: 0,
        participating: &bitmask,
        round_id: &round,
        is_rotation_drain: false,
        destination_address_hash: &dest,
        signature_blob: &blob,
    };
    let sig_bytes = sign_payload(&sk, &inputs);
    let payload = build_payload_hash(&inputs);
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    vk.verify(&payload, &sig).expect("verify");
}

/// T-011-B — three operators with different identity keys produce
/// distinct valid Ed25519 signatures over the same payload.
#[test]
fn t_011_b_distinct_operators_produce_distinct_attestations() {
    let mut rng = OsRng;
    let alice = SigningKey::generate(&mut rng);
    let bob = SigningKey::generate(&mut rng);
    let carol = SigningKey::generate(&mut rng);

    let pda = [1u8; 32];
    let vault = [2u8; 32];
    let tenant = [3u8; 32];
    let path = [4u8; 32];
    let sighash = [5u8; 32];
    let round = [6u8; 32];
    let dest = [0u8; 32];
    let bitmask = [true, true, true, true, true, false, false];
    let blob = [0xAAu8; 64];

    let inputs = AttestationInputs {
        signing_request_pda: &pda,
        vault: &vault,
        tenant: &tenant,
        derivation_path_hash: &path,
        sighash_kind: 0,
        sighash_to_sign: &sighash,
        signature_format: 0,
        attempt_index: 0,
        participating: &bitmask,
        round_id: &round,
        is_rotation_drain: false,
        destination_address_hash: &dest,
        signature_blob: &blob,
    };
    let a = sign_payload(&alice, &inputs);
    let b = sign_payload(&bob, &inputs);
    let c = sign_payload(&carol, &inputs);
    assert_ne!(a, b);
    assert_ne!(b, c);
    assert_ne!(a, c);
}

/// T-011-C — tampering: byte flip changes the payload hash.
#[test]
fn t_011_c_tampering_changes_the_hash() {
    let pda = [1u8; 32];
    let vault = [2u8; 32];
    let mut tenant = [3u8; 32];
    let path = [4u8; 32];
    let sighash = [5u8; 32];
    let round = [6u8; 32];
    let dest = [0u8; 32];
    let bitmask = [true; 7];
    let blob = [0u8; 64];

    let mk = |tenant: &[u8; 32]| {
        build_payload_hash(&AttestationInputs {
            signing_request_pda: &pda,
            vault: &vault,
            tenant,
            derivation_path_hash: &path,
            sighash_kind: 0,
            sighash_to_sign: &sighash,
            signature_format: 0,
            attempt_index: 0,
            participating: &bitmask,
            round_id: &round,
            is_rotation_drain: false,
            destination_address_hash: &dest,
            signature_blob: &blob,
        })
    };
    let h1 = mk(&tenant);
    tenant[0] ^= 1;
    let h2 = mk(&tenant);
    assert_ne!(h1, h2);
}

/// T-011-D — cross-program parity. The operator's payload-hash MUST
/// match the on-chain `compute_payload_hash` byte-for-byte. Driven by
/// the JSON fixtures the program crate emits via
/// `payload_hash_fixtures::emit_vectors`.
#[test]
fn t_011_d_payload_hash_matches_on_chain_fixture() {
    let raw = std::fs::read_to_string(FIXTURE_PATH).expect("fixture file");
    let file: VectorFile = serde_json::from_str(&raw).expect("parse");
    assert!(!file.vectors.is_empty(), "fixture must contain vectors");

    for v in &file.vectors {
        let pda = from_hex32(&v.signing_request_pda);
        let vault = from_hex32(&v.vault);
        let tenant = from_hex32(&v.tenant);
        let path = from_hex32(&v.derivation_path_hash);
        let sighash = from_hex32(&v.sighash_to_sign);
        let round = from_hex32(&v.round_id);
        let dest = from_hex32(&v.destination_address_hash);
        let blob = hex::decode(&v.signature_blob_hex).expect("blob");

        let inputs = AttestationInputs {
            signing_request_pda: &pda,
            vault: &vault,
            tenant: &tenant,
            derivation_path_hash: &path,
            sighash_kind: v.sighash_kind,
            sighash_to_sign: &sighash,
            signature_format: v.signature_format,
            attempt_index: v.attempt_index,
            participating: &v.participating,
            round_id: &round,
            is_rotation_drain: v.is_rotation_drain,
            destination_address_hash: &dest,
            signature_blob: &blob,
        };
        let computed = build_payload_hash(&inputs);
        let computed_hex = hex::encode(computed);
        assert_eq!(
            computed_hex, v.expected_payload_hash,
            "vector '{}' diverges between operator and on-chain implementations",
            v.label
        );
    }
}
