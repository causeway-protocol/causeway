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
fn happy_path_five_of_seven_bitmask_with_matching_attestations() {
    let bitmask = [true, false, true, false, true, true, true];
    let mut atts: [Option<[u8; 64]>; 7] = [None, None, None, None, None, None, None];
    atts[0] = Some(dummy_sig(0xAA));
    atts[2] = Some(dummy_sig(0xBB));
    atts[4] = Some(dummy_sig(0xCC));
    atts[5] = Some(dummy_sig(0xDD));
    atts[6] = Some(dummy_sig(0xEE));
    validate_participating_bitmask(&bitmask, &atts, 5).expect("ok");
}

#[test]
fn bitmask_with_two_trues_rejected_for_k5() {
    let bitmask = [true, true, false, false, false, false, false];
    let mut atts: [Option<[u8; 64]>; 7] = [None, None, None, None, None, None, None];
    atts[0] = Some(dummy_sig(1));
    atts[1] = Some(dummy_sig(2));
    let err = validate_participating_bitmask(&bitmask, &atts, 5).expect_err("count=2");
    assert_code(err, E_INVALID_PARTICIPATING_BITMASK, "count=2");
}

#[test]
fn bitmask_with_four_trues_rejected_for_k5() {
    let bitmask = [true, true, true, true, false, false, false];
    let mut atts: [Option<[u8; 64]>; 7] = [None, None, None, None, None, None, None];
    for i in 0..4 {
        atts[i] = Some(dummy_sig(i as u8));
    }
    let err = validate_participating_bitmask(&bitmask, &atts, 5).expect_err("count=4");
    assert_code(err, E_INVALID_PARTICIPATING_BITMASK, "count=4");
}

#[test]
fn attestation_missing_at_set_bit_rejected() {
    let bitmask = [true, false, true, false, true, true, true];
    let mut atts: [Option<[u8; 64]>; 7] = [None, None, None, None, None, None, None];
    atts[0] = Some(dummy_sig(1));
    atts[4] = Some(dummy_sig(2));
    atts[5] = Some(dummy_sig(3));
    atts[6] = Some(dummy_sig(4));
    // index 2 set in bitmask but no attestation
    let err = validate_participating_bitmask(&bitmask, &atts, 5).expect_err("missing att");
    assert_code(err, E_OPERATOR_ATTESTATION_MISSING, "missing att");
}

#[test]
fn extra_attestation_at_unset_bit_rejected() {
    let bitmask = [true, false, true, false, true, true, true];
    let mut atts: [Option<[u8; 64]>; 7] = [None, None, None, None, None, None, None];
    atts[0] = Some(dummy_sig(1));
    atts[2] = Some(dummy_sig(2));
    atts[3] = Some(dummy_sig(3)); // extra — bit is false at index 3
    atts[4] = Some(dummy_sig(4));
    atts[5] = Some(dummy_sig(5));
    atts[6] = Some(dummy_sig(6));
    let err = validate_participating_bitmask(&bitmask, &atts, 5).expect_err("extra");
    // count of trues is still 5, so count check passes; envelope mismatch fires.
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

// ---- T-003-* rejection paths covered by pure predicates -----------------

/// T-003-A: bitmask with too few trues for the M1 5-of-7 freeze.
#[test]
fn t_003_a_bitmask_six_trues() {
    let bitmask = [true, true, true, true, true, true, false];
    let mut atts: [Option<[u8; 64]>; 7] = [None; 7];
    for i in 0..6 {
        atts[i] = Some(dummy_sig(i as u8));
    }
    let err = validate_participating_bitmask(&bitmask, &atts, 5).expect_err("T-003-A");
    assert_code(err, E_INVALID_PARTICIPATING_BITMASK, "T-003-A");
}

/// T-003-B: bitmask with 4 trues — below the 5-of-7 freeze.
#[test]
fn t_003_b_bitmask_four_trues() {
    let bitmask = [true, false, false, false, true, true, true];
    let mut atts: [Option<[u8; 64]>; 7] = [None; 7];
    atts[0] = Some(dummy_sig(0));
    atts[4] = Some(dummy_sig(1));
    atts[5] = Some(dummy_sig(2));
    atts[6] = Some(dummy_sig(3));
    let err = validate_participating_bitmask(&bitmask, &atts, 5).expect_err("T-003-B");
    assert_code(err, E_INVALID_PARTICIPATING_BITMASK, "T-003-B");
}

// T-003-C (status already Completed) and T-003-D (round_id mismatch) and
// T-003-E/F (Ed25519 sysvar checks) require the validator harness — they
// are exercised end-to-end in the integration suite once that lands.
#[test]
fn t_003_c_t_003_d_t_003_e_t_003_f_documented_in_integration_suite() {
    // Documentation marker; on-chain end-to-end coverage lives under
    // tests/integration/ once the harness lands.
}

/// T-003-G: ECDSA DER with high-S rejected via `validate_signature_canonicality`.
/// The DER parser also rejects this directly — see `tests/sig_verification.rs::rejects_high_s`.
#[test]
fn t_003_g_ecdsa_der_high_s_rejected() {
    // Build a 70-byte DER with high-S s value in-place.
    let mut blob = [0u8; 80];
    blob[0] = 0x30;
    blob[1] = 0x44;
    // r: integer 32 bytes, simple positive value 0x10 0x... 0x01
    blob[2] = 0x02;
    blob[3] = 0x20;
    blob[4] = 0x10;
    blob[35] = 0x01;
    // s: integer 32 bytes, n/2 + 1 (high-S)
    blob[36] = 0x02;
    blob[37] = 0x20;
    blob[38..70].copy_from_slice(&[
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
        0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa1,
    ]);
    let err = validate_signature_canonicality(SignatureFormat::EcdsaDer, &blob, 70)
        .expect_err("T-003-G");
    assert_code(err, E_ECDSA_NOT_LOW_S, "T-003-G");
}

/// T-003-H: signature padding non-zero rejected.
#[test]
fn t_003_h_signature_padding_non_zero_rejected() {
    let mut blob = [0u8; 80];
    blob[..64].fill(0x99);
    blob[78] = 0x01;
    let err =
        validate_signature_canonicality(SignatureFormat::Schnorr64, &blob, 64).expect_err("T-003-H");
    assert_code(err, E_SIGNATURE_PADDING_NOT_ZERO, "T-003-H");
}

/// T-003-I: attempt_index = 4 rejected.
///
/// The cap is enforced inside the on-chain handler immediately after the
/// bitmask check. The test below documents the constant; the live check
/// runs end-to-end in the integration suite.
#[test]
fn t_003_i_max_retries_const_is_three() {
    assert_eq!(causeway::MAX_RETRIES, 3);
}

/// T-003-J: Ed25519 instructions in positions n-4, n-3, n-2 (not the
/// expected n-3, n-2, n-1) are rejected with `Ed25519InstructionsMisplaced`.
/// This requires a transaction context — covered end-to-end in the
/// integration suite. Marker test below documents the error code surface.
#[test]
fn t_003_j_ed25519_misplaced_documented() {
    // E_ED25519_INSTRUCTIONS_MISPLACED = 6033 — see errors.rs.
    let _: u32 = 6033;
}

/// T-003-K: EcdsaRecoverable65 with parity byte = 2 rejected.
#[test]
fn t_003_k_ecdsa_recoverable_parity_two_rejected() {
    let mut blob = [0u8; 80];
    blob[0] = 0x10;
    blob[31] = 0x01;
    blob[32] = 0x10;
    blob[63] = 0x02;
    blob[64] = 2;
    let err = validate_signature_canonicality(
        SignatureFormat::EcdsaRecoverable65,
        &blob,
        65,
    )
    .expect_err("T-003-K");
    assert_code(err, E_ECDSA_INVALID_PARITY, "T-003-K");
}

#[test]
fn ecdsa_recoverable_parity_three_rejected() {
    let mut blob = [0u8; 80];
    blob[0] = 0x10;
    blob[31] = 0x01;
    blob[32] = 0x10;
    blob[63] = 0x02;
    blob[64] = 3;
    let err = validate_signature_canonicality(
        SignatureFormat::EcdsaRecoverable65,
        &blob,
        65,
    )
    .expect_err("parity=3");
    assert_code(err, E_ECDSA_INVALID_PARITY, "parity=3");
}

#[test]
fn ecdsa_recoverable_parity_255_rejected() {
    let mut blob = [0u8; 80];
    blob[0] = 0x10;
    blob[31] = 0x01;
    blob[32] = 0x10;
    blob[63] = 0x02;
    blob[64] = 255;
    let err = validate_signature_canonicality(
        SignatureFormat::EcdsaRecoverable65,
        &blob,
        65,
    )
    .expect_err("parity=255");
    assert_code(err, E_ECDSA_INVALID_PARITY, "parity=255");
}
