//! Rotation-lifecycle tests: T-007-* (`begin_rotation`) and
//! T-008-* (`finalize_rotation`).
//!
//! Authority checks (T-007-E, T-008-F) live in `auth.rs` via
//! `require_governance` and need an Account context to exercise — they're
//! integration-suite material once the validator harness lands. Likewise,
//! the cross-instruction interactions (T-007-F, T-007-G, T-008-D, T-008-E)
//! require driving multiple instructions in sequence.

use anchor_lang::error::Error;
use anchor_lang::prelude::Pubkey;
use anchor_lang::solana_program::{bpf_loader, bpf_loader_upgradeable, system_program};
use causeway::instructions::begin_rotation::validate_begin_rotation;
use causeway::instructions::finalize_rotation::validate_finalize;
use causeway::state::VaultStatus;

const ERR_BASE: u32 = 6000;
const E_ROTATION_DRAIN_AUTHORITY_MUST_BE_PROGRAM: u32 = ERR_BASE + 42;
const E_VAULT_ALREADY_ROTATING: u32 = ERR_BASE + 43;
const E_ROTATION_EPOCH_MISMATCH: u32 = ERR_BASE + 44;
const E_VAULT_NOT_ROTATING: u32 = ERR_BASE + 45;

fn assert_code(err: Error, expected: u32, label: &str) {
    match err {
        Error::AnchorError(ae) => assert_eq!(
            ae.error_code_number, expected,
            "{label}: got {ae:?}"
        ),
        other => panic!("{label}: expected AnchorError, got {other:?}"),
    }
}

#[test]
fn t_007_a_begin_rotation_active_vault_with_program_authority_succeeds() {
    validate_begin_rotation(
        VaultStatus::Active,
        1,
        2,
        true,
        bpf_loader_upgradeable::id(),
    )
    .expect("T-007-A");
}

#[test]
fn t_007_a_legacy_loader_owner_also_accepted() {
    validate_begin_rotation(
        VaultStatus::Active,
        1,
        2,
        true,
        bpf_loader::id(),
    )
    .expect("legacy loader");
}

#[test]
fn t_007_b_drain_authority_owned_by_system_program_rejected() {
    // A regular wallet pubkey is owned by the system program. Reject.
    let err = validate_begin_rotation(
        VaultStatus::Active,
        1,
        2,
        false, // not executable
        system_program::id(),
    )
    .expect_err("T-007-B");
    assert_code(err, E_ROTATION_DRAIN_AUTHORITY_MUST_BE_PROGRAM, "T-007-B");
}

#[test]
fn t_007_b_executable_but_wrong_owner_rejected() {
    // Defensive: even if the executable flag is set, the owner must be a
    // recognised loader. This guards against future loader programs being
    // passed by mistake.
    let err = validate_begin_rotation(
        VaultStatus::Active,
        1,
        2,
        true,
        Pubkey::new_unique(),
    )
    .expect_err("wrong loader");
    assert_code(
        err,
        E_ROTATION_DRAIN_AUTHORITY_MUST_BE_PROGRAM,
        "wrong loader",
    );
}

#[test]
fn t_007_c_already_rotating_rejected() {
    let err = validate_begin_rotation(
        VaultStatus::Rotating,
        1,
        2,
        true,
        bpf_loader_upgradeable::id(),
    )
    .expect_err("T-007-C");
    assert_code(err, E_VAULT_ALREADY_ROTATING, "T-007-C");
}

#[test]
fn t_007_c_paused_vault_also_rejected() {
    let err = validate_begin_rotation(
        VaultStatus::Paused,
        1,
        2,
        true,
        bpf_loader_upgradeable::id(),
    )
    .expect_err("Paused");
    assert_code(err, E_VAULT_ALREADY_ROTATING, "Paused");
}

#[test]
fn t_007_d_epoch_mismatch_rejected() {
    let err = validate_begin_rotation(
        VaultStatus::Active,
        1,
        3, // skipped epoch 2
        true,
        bpf_loader_upgradeable::id(),
    )
    .expect_err("T-007-D skip");
    assert_code(err, E_ROTATION_EPOCH_MISMATCH, "T-007-D skip");

    let err = validate_begin_rotation(
        VaultStatus::Active,
        2,
        2, // same epoch
        true,
        bpf_loader_upgradeable::id(),
    )
    .expect_err("T-007-D same");
    assert_code(err, E_ROTATION_EPOCH_MISMATCH, "T-007-D same");
}

// T-007-E (wrong governance signer), T-007-F (rotation drain accepted), and
// T-007-G (non-drain rejected on Rotating) require the validator harness.

#[test]
fn t_008_a_finalize_rotating_succeeds() {
    validate_finalize(VaultStatus::Rotating).expect("T-008-A");
}

#[test]
fn t_008_b_finalize_active_rejected() {
    let err = validate_finalize(VaultStatus::Active).expect_err("T-008-B");
    assert_code(err, E_VAULT_NOT_ROTATING, "T-008-B");
}

#[test]
fn t_008_c_finalize_paused_rejected() {
    let err = validate_finalize(VaultStatus::Paused).expect_err("T-008-C");
    assert_code(err, E_VAULT_NOT_ROTATING, "T-008-C");
}

// T-008-D, T-008-E, T-008-F: cross-instruction sequences exercised by the
// integration suite.
#[test]
fn t_008_d_e_f_documented_for_integration_suite() {
    // Documentation marker. Lives in tests/integration/rotation.rs once
    // the harness lands on Day 11.
}
