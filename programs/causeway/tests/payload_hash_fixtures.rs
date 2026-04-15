//! Emit canonical I4 payload-hash test vectors from the on-chain
//! `compute_payload_hash` implementation.
//!
//! The committed JSON file is the source of truth for cross-language
//! parity tests (operator daemon, off-chain SDKs). Run this test to
//! regenerate after any change to the I4 byte layout — the workflow is:
//!
//!   cargo test -p causeway --test payload_hash_fixtures emit_vectors -- --include-ignored
//!
//! The non-ignored test loads the JSON, recomputes the hashes, and
//! asserts every `expected_payload_hash` matches what the on-chain
//! function produces today.

use causeway::derivation_path::{compute_payload_hash, CompletePayloadInputs};

const FIXTURE_PATH: &str = "tests/fixtures/payload_hash_vectors.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct VectorFile {
    #[serde(rename = "_schema")]
    schema: String,
    vectors: Vec<Vector>,
}

#[derive(serde::Serialize, serde::Deserialize)]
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

fn from_hex32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).expect("hex");
    assert_eq!(v.len(), 32, "expected 32-byte hex, got {}", v.len());
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

fn vector_to_inputs<'a>(
    v: &'a Vector,
    pda: &'a [u8; 32],
    vault: &'a [u8; 32],
    tenant: &'a [u8; 32],
    path_hash: &'a [u8; 32],
    sighash: &'a [u8; 32],
    round_id: &'a [u8; 32],
    dest: &'a [u8; 32],
    blob: &'a [u8],
) -> CompletePayloadInputs<'a> {
    CompletePayloadInputs {
        signing_request_pda: pda,
        vault,
        tenant,
        derivation_path_hash: path_hash,
        sighash_kind: v.sighash_kind,
        sighash_to_sign: sighash,
        signature_format: v.signature_format,
        attempt_index: v.attempt_index,
        participating: &v.participating,
        round_id,
        is_rotation_drain: v.is_rotation_drain,
        destination_address_hash: dest,
        signature_blob: blob,
    }
}

#[test]
fn fixture_hashes_match_on_chain_implementation() {
    let raw = std::fs::read_to_string(FIXTURE_PATH).expect("fixture file");
    let mut file: VectorFile = serde_json::from_str(&raw).expect("parse fixture");
    let mut dirty = false;

    for v in file.vectors.iter_mut() {
        let pda = from_hex32(&v.signing_request_pda);
        let vault = from_hex32(&v.vault);
        let tenant = from_hex32(&v.tenant);
        let path_hash = from_hex32(&v.derivation_path_hash);
        let sighash = from_hex32(&v.sighash_to_sign);
        let round_id = from_hex32(&v.round_id);
        let dest = from_hex32(&v.destination_address_hash);
        let blob = hex::decode(&v.signature_blob_hex).expect("blob hex");

        let inputs = vector_to_inputs(
            v, &pda, &vault, &tenant, &path_hash, &sighash, &round_id, &dest, &blob,
        );
        let computed = compute_payload_hash(&inputs);
        let computed_hex = hex::encode(computed);

        if v.expected_payload_hash == "_TBD_emit_first_run" {
            v.expected_payload_hash = computed_hex.clone();
            dirty = true;
            continue;
        }
        assert_eq!(
            v.expected_payload_hash, computed_hex,
            "vector '{}' diverges from on-chain hash; if the change is intentional, \
             run with --include-ignored on `emit_vectors`",
            v.label
        );
    }

    if dirty {
        // First-run: overwrite the file with computed hashes so subsequent
        // runs assert byte-equality.
        let pretty = serde_json::to_string_pretty(&file).expect("serialise");
        std::fs::write(FIXTURE_PATH, pretty).expect("write fixture");
    }
}

/// Manual emit. Run when intentionally changing the I4 layout. Refuses
/// to run by default to avoid silent fixture drift.
#[test]
#[ignore]
fn emit_vectors() {
    let raw = std::fs::read_to_string(FIXTURE_PATH).expect("fixture file");
    let mut file: VectorFile = serde_json::from_str(&raw).expect("parse fixture");
    for v in file.vectors.iter_mut() {
        let pda = from_hex32(&v.signing_request_pda);
        let vault = from_hex32(&v.vault);
        let tenant = from_hex32(&v.tenant);
        let path_hash = from_hex32(&v.derivation_path_hash);
        let sighash = from_hex32(&v.sighash_to_sign);
        let round_id = from_hex32(&v.round_id);
        let dest = from_hex32(&v.destination_address_hash);
        let blob = hex::decode(&v.signature_blob_hex).expect("blob");
        let inputs = vector_to_inputs(
            v, &pda, &vault, &tenant, &path_hash, &sighash, &round_id, &dest, &blob,
        );
        v.expected_payload_hash = hex::encode(compute_payload_hash(&inputs));
    }
    let pretty = serde_json::to_string_pretty(&file).expect("ser");
    std::fs::write(FIXTURE_PATH, pretty).expect("write");
}
