//! Pure-Rust validation tests for `complete_signing`.
//!
//! Exercises the predicates that don't require the validator harness:
//!  * `validate_participating_bitmask` — bitmask + attestation envelope.
//!  * `validate_signature_canonicality` — per-format I7 checks.
//!
//! The full handler (round_id binding, payload_hash construction, Ed25519
//! sysvar walk, state mutation) is exercised end-to-end by the integration
//! suite once the validator harness lands later in M1.0.

use causeway::instructions::complete_signing::{
    validate_participating_bitmask, validate_signature_canonicality,
};
use causeway::state::SignatureFormat;

const ERR_BASE: u32 = 6000;
// Indices in errors.rs (zero-based from ProtocolConfigAlreadyInitialized=0):
const E_INVALID_PARTICIPATING_BITMASK: u32 = ERR_BASE + 29;
const E_OPERATOR_ATTESTATION_MISSING: u32 = ERR_BASE + 30;
const E_ECDSA_NOT_LOW_S: u32 = ERR_BASE + 36;
const E_ECDSA_INVALID_PARITY: u32 = ERR_BASE + 37;
const E_SIGNATURE_PADDING_NOT_ZERO: u32 = ERR_BASE + 38;
const E_INVALID_SIGNATURE_LENGTH: u32 = ERR_BASE + 39;

fn assert_code(err: anchor_lang::error::Error, expected: u32, label: &str) {
    match err {
        anchor_lang::error::Error::AnchorError(ae) => assert_eq!(
            ae.error_code_number, expected,
            "{label}: got {ae:?}"
        ),
        other => panic!("{label}: expected AnchorError, got {other:?}"),
    }
}

fn dummy_sig(byte: u8) -> [u8; 64] {
    [byte; 64]
}

#[test]
fn happy_path_three_of_five_bitmask_with_matching_attestations() {
    let bitmask = [true, false, true, false, true];
    let mut atts: [Option<[u8; 64]>; 5] = [None, None, None, None, None];
    atts[0] = Some(dummy_sig(0xAA));
    atts[2] = Some(dummy_sig(0xBB));
    atts[4] = Some(dummy_sig(0xCC));
    validate_participating_bitmask(&bitmask, &atts, 3).expect("ok");
}

#[test]
fn bitmask_with_two_trues_rejected_for_k3() {
    let bitmask = [true, true, false, false, false];
    let mut atts: [Option<[u8; 64]>; 5] = [None, None, None, None, None];
    atts[0] = Some(dummy_sig(1));
    atts[1] = Some(dummy_sig(2));
    let err = validate_participating_bitmask(&bitmask, &atts, 3).expect_err("count=2");
    assert_code(err, E_INVALID_PARTICIPATING_BITMASK, "count=2");
}

#[test]
fn bitmask_with_four_trues_rejected_for_k3() {
    let bitmask = [true, true, true, true, false];
    let mut atts: [Option<[u8; 64]>; 5] = [None, None, None, None, None];
    for i in 0..4 {
        atts[i] = Some(dummy_sig(i as u8));
    }
    let err = validate_participating_bitmask(&bitmask, &atts, 3).expect_err("count=4");
    assert_code(err, E_INVALID_PARTICIPATING_BITMASK, "count=4");
}

#[test]
fn attestation_missing_at_set_bit_rejected() {
    let bitmask = [true, false, true, false, true];
    let mut atts: [Option<[u8; 64]>; 5] = [None, None, None, None, None];
    atts[0] = Some(dummy_sig(1));
    atts[4] = Some(dummy_sig(2));
    // index 2 set in bitmask but no attestation
    let err = validate_participating_bitmask(&bitmask, &atts, 3).expect_err("missing att");
    assert_code(err, E_OPERATOR_ATTESTATION_MISSING, "missing att");
}

#[test]
fn extra_attestation_at_unset_bit_rejected() {
    let bitmask = [true, false, true, false, true];
    let mut atts: [Option<[u8; 64]>; 5] = [None, None, None, None, None];
    atts[0] = Some(dummy_sig(1));
    atts[2] = Some(dummy_sig(2));
    atts[3] = Some(dummy_sig(3)); // extra — bit is false at index 3
    atts[4] = Some(dummy_sig(4));
    let err = validate_participating_bitmask(&bitmask, &atts, 3).expect_err("extra");
    // count is still 3 so the count check passes; envelope mismatch fires.
    assert_code(err, E_OPERATOR_ATTESTATION_MISSING, "extra at unset bit");
}

// ---- Signature canonicality (I7) ----------------------------------------

#[test]
fn schnorr64_happy_path() {
    let mut blob = [0u8; 80];
    blob[..64].fill(0x42);
    validate_signature_canonicality(SignatureFormat::Schnorr64, &blob, 64).expect("ok");
}

#[test]
fn schnorr64_wrong_length_rejected() {
    let blob = [0u8; 80];
    let err = validate_signature_canonicality(SignatureFormat::Schnorr64, &blob, 63)
        .expect_err("len=63");
    assert_code(err, E_INVALID_SIGNATURE_LENGTH, "len=63");
}

#[test]
fn schnorr64_padding_must_be_zero() {
    let mut blob = [0u8; 80];
    blob[..64].fill(0x11);
    blob[70] = 0xFF;
    let err = validate_signature_canonicality(SignatureFormat::Schnorr64, &blob, 64)
        .expect_err("non-zero pad");
    assert_code(err, E_SIGNATURE_PADDING_NOT_ZERO, "non-zero pad");
}

#[test]
fn ecdsa_recoverable_low_s_with_valid_parity() {
    let mut blob = [0u8; 80];
    // r and s are small (< n/2) — both inside the low-S range.
    blob[0] = 0x10;
    blob[31] = 0x01;
    blob[32] = 0x10;
    blob[63] = 0x02;
    blob[64] = 1; // parity ∈ {0, 1}
    validate_signature_canonicality(SignatureFormat::EcdsaRecoverable65, &blob, 65)
        .expect("low-s ok");
}

#[test]
fn ecdsa_recoverable_invalid_parity_rejected() {
    let mut blob = [0u8; 80];
    blob[0] = 0x10;
    blob[31] = 0x01;
    blob[32] = 0x10;
    blob[63] = 0x02;
    blob[64] = 2; // invalid parity
    let err = validate_signature_canonicality(
        SignatureFormat::EcdsaRecoverable65,
        &blob,
        65,
    )
    .expect_err("parity=2");
    assert_code(err, E_ECDSA_INVALID_PARITY, "parity=2");
}

#[test]
fn ecdsa_recoverable_high_s_rejected() {
    let mut blob = [0u8; 80];
    blob[0] = 0x10;
    blob[31] = 0x01;
    // s = n/2 + 1 (high-S boundary, big-endian)
    blob[32..64].copy_from_slice(&[
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
        0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa1,
    ]);
    blob[64] = 0;
    let err = validate_signature_canonicality(
        SignatureFormat::EcdsaRecoverable65,
        &blob,
        65,
    )
    .expect_err("high-s");
    assert_code(err, E_ECDSA_NOT_LOW_S, "high-s");
}

#[test]
fn ecdsa_der_length_outside_range_rejected() {
    let blob = [0u8; 80];
    let err =
        validate_signature_canonicality(SignatureFormat::EcdsaDer, &blob, 69).expect_err("69");
    assert_code(err, E_INVALID_SIGNATURE_LENGTH, "69");
    let err =
        validate_signature_canonicality(SignatureFormat::EcdsaDer, &blob, 73).expect_err("73");
    assert_code(err, E_INVALID_SIGNATURE_LENGTH, "73");
}
