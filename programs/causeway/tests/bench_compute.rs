//! Compute-cost bench harness for `complete_signing`'s verification pipeline.
//!
//! These are **proxy benchmarks**, not real Solana CU measurements — the
//! local toolchain doesn't currently support `cargo build-sbf`, so we run
//! the same predicate stack on host CPU and report per-iteration wall time.
//! The relative cost of `Schnorr64` vs `EcdsaDer` vs `EcdsaRecoverable65`
//! is the useful signal here; absolute numbers will be re-baselined once
//! the SBF toolchain is wired (CWY-036 production bench).
//!
//! Run with `cargo test -p causeway --test bench_compute -- --nocapture`
//! to see the printed timings.

use std::time::Instant;

use causeway::derivation_path::{
    canonicalize_derivation_path, compute_payload_hash, compute_round_id,
    derivation_path_hash, CompletePayloadInputs,
};
use causeway::instructions::complete_signing::{
    validate_participating_bitmask, validate_signature_canonicality,
};
use causeway::sig_verification::parse_ed25519_instruction;
use causeway::state::SignatureFormat;

const SAME_INSTRUCTION: u16 = u16::MAX;

fn build_ed25519_data(pubkey: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.push(1);
    data.push(0);
    let header = 16u16;
    let pubkey_off = header;
    let signature_off = header + 32;
    let message_off = header + 32 + 64;
    data.extend_from_slice(&signature_off.to_le_bytes());
    data.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&pubkey_off.to_le_bytes());
    data.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&message_off.to_le_bytes());
    data.extend_from_slice(&(message.len() as u16).to_le_bytes());
    data.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(pubkey);
    data.extend_from_slice(signature);
    data.extend_from_slice(message);
    data
}

/// Run the verification pipeline `iterations` times, return total wall time.
fn run_verification_loop(format: SignatureFormat, blob: &[u8; 80], len: u8, iterations: u32) -> std::time::Duration {
    let canonical =
        canonicalize_derivation_path(&[b"alice".to_vec(), b"path".to_vec()]).unwrap();
    let path_hash = derivation_path_hash(&canonical);
    let pda = [0x11u8; 32];
    let vault = [0x22u8; 32];
    let tenant = [0x33u8; 32];
    let sighash = [0x44u8; 32];
    let dest = [0u8; 32];
    let bitmask = [true, false, true, true, false, true, true];
    let attestations: [Option<[u8; 64]>; 7] = [
        Some([0xAAu8; 64]),
        None,
        Some([0xBBu8; 64]),
        Some([0xCCu8; 64]),
        None,
        Some([0xDDu8; 64]),
        Some([0xEEu8; 64]),
    ];
    let pubkey = [0x55u8; 32];

    let start = Instant::now();
    for _ in 0..iterations {
        // 1. Bitmask + attestation envelope.
        validate_participating_bitmask(&bitmask, &attestations, 5).unwrap();
        // 2. round_id.
        let round_id =
            compute_round_id(&pda, 0, &bitmask, &sighash, &path_hash);
        // 3. payload_hash.
        let payload = compute_payload_hash(&CompletePayloadInputs {
            signing_request_pda: &pda,
            vault: &vault,
            tenant: &tenant,
            derivation_path_hash: &path_hash,
            sighash_kind: 0,
            sighash_to_sign: &sighash,
            signature_format: format as u8,
            attempt_index: 0,
            participating: &bitmask,
            round_id: &round_id,
            is_rotation_drain: false,
            destination_address_hash: &dest,
            signature_blob: &blob[..len as usize],
        });
        // 4. Five Ed25519 instruction parses (one per signing operator
        // under the M1 5-of-7 freeze).
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&payload);
        sig[32..].copy_from_slice(&payload);
        let ix_data = build_ed25519_data(&pubkey, &sig, &payload);
        for _ in 0..5 {
            let _ = parse_ed25519_instruction(&ix_data).unwrap();
        }
        // 5. Per-format canonicality.
        validate_signature_canonicality(format, blob, len).unwrap();
    }
    start.elapsed()
}

#[test]
fn bench_complete_signing_pipeline_schnorr64() {
    let mut blob = [0u8; 80];
    blob[..64].fill(0x42);
    let elapsed = run_verification_loop(SignatureFormat::Schnorr64, &blob, 64, 1000);
    let per_iter_us = elapsed.as_micros() as f64 / 1000.0;
    println!(
        "[bench] Schnorr64 verification pipeline: {per_iter_us:.2} µs/iter (host CPU; not SBF CU)"
    );
    assert!(per_iter_us < 1000.0, "host pipeline too slow: {per_iter_us}µs");
}

#[test]
fn bench_complete_signing_pipeline_ecdsa_der() {
    // Build a canonical 70-byte DER signature with low-S r and s.
    let mut blob = [0u8; 80];
    blob[0] = 0x30;
    blob[1] = 0x44;
    // r: 32-byte INTEGER, value 0x10..0x01 (high bit unset)
    blob[2] = 0x02;
    blob[3] = 0x20;
    blob[4] = 0x10;
    blob[35] = 0x01;
    // s: 32-byte INTEGER, similarly small
    blob[36] = 0x02;
    blob[37] = 0x20;
    blob[38] = 0x10;
    blob[69] = 0x02;
    let elapsed = run_verification_loop(SignatureFormat::EcdsaDer, &blob, 70, 1000);
    let per_iter_us = elapsed.as_micros() as f64 / 1000.0;
    println!(
        "[bench] EcdsaDer verification pipeline: {per_iter_us:.2} µs/iter (host CPU; not SBF CU)"
    );
    assert!(per_iter_us < 1000.0, "host pipeline too slow: {per_iter_us}µs");
}

#[test]
fn bench_complete_signing_pipeline_ecdsa_recoverable() {
    let mut blob = [0u8; 80];
    blob[0] = 0x10;
    blob[31] = 0x01;
    blob[32] = 0x10;
    blob[63] = 0x02;
    blob[64] = 1; // valid parity
    let elapsed = run_verification_loop(SignatureFormat::EcdsaRecoverable65, &blob, 65, 1000);
    let per_iter_us = elapsed.as_micros() as f64 / 1000.0;
    println!(
        "[bench] EcdsaRecoverable65 verification pipeline: {per_iter_us:.2} µs/iter (host CPU; not SBF CU)"
    );
    assert!(per_iter_us < 1000.0, "host pipeline too slow: {per_iter_us}µs");
}
