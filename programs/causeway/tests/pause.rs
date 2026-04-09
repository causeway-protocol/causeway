//! Pause / unpause matrix tests (T-006-A through T-006-F).
//!
//! Exercises `validate_pause` and `validate_unpause` directly. The
//! authority-mismatch case (T-006-F) is enforced by `require_keys_eq!`
//! inside the handler and is covered by the integration suite once the
//! validator harness lands; here we verify the lifecycle predicates.

use anchor_lang::error::Error;
use causeway::instructions::pause_vault::validate_pause;
use causeway::instructions::unpause_vault::validate_unpause;
use causeway::state::{PauseReason, VaultStatus};

const ERR_BASE: u32 = 6000;
const E_VAULT_NOT_ACTIVE: u32 = ERR_BASE + 10;
const E_INVALID_PAUSE_REASON: u32 = ERR_BASE + 11;
const E_VAULT_NOT_PAUSED: u32 = ERR_BASE + 12;
const E_VAULT_PERMANENTLY_RETIRED: u32 = ERR_BASE + 13;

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
fn t_006_a_pause_active_vault_succeeds() {
    validate_pause(PauseReason::EmergencyPause, VaultStatus::Active)
        .expect("T-006-A: Active vault must accept EmergencyPause");
    validate_pause(PauseReason::GovernanceHalt, VaultStatus::Active)
        .expect("T-006-A: Active vault must accept GovernanceHalt");
}

#[test]
fn t_006_b_pause_already_paused_rejected() {
    let err = validate_pause(PauseReason::EmergencyPause, VaultStatus::Paused)
        .expect_err("T-006-B");
    assert_code(err, E_VAULT_NOT_ACTIVE, "T-006-B");
}

#[test]
fn t_006_c_pause_rotating_vault_rejected() {
    let err = validate_pause(PauseReason::EmergencyPause, VaultStatus::Rotating)
        .expect_err("T-006-C");
    assert_code(err, E_VAULT_NOT_ACTIVE, "T-006-C");
}

#[test]
fn pause_with_rotation_finalized_reason_rejected() {
    // RotationFinalized is set exclusively by `finalize_rotation`; pause_vault
    // must reject it as an InvalidPauseReason.
    let err = validate_pause(PauseReason::RotationFinalized, VaultStatus::Active)
        .expect_err("rotation-finalized via pause");
    assert_code(err, E_INVALID_PAUSE_REASON, "pause with RotationFinalized");
}

#[test]
fn t_006_d_unpause_emergency_paused_succeeds() {
    validate_unpause(VaultStatus::Paused, Some(PauseReason::EmergencyPause))
        .expect("T-006-D: emergency-paused must unpause");
    validate_unpause(VaultStatus::Paused, Some(PauseReason::GovernanceHalt))
        .expect("T-006-D: governance-halted must unpause");
}

#[test]
fn t_006_e_unpause_rotation_finalized_rejected() {
    let err = validate_unpause(VaultStatus::Paused, Some(PauseReason::RotationFinalized))
        .expect_err("T-006-E");
    assert_code(err, E_VAULT_PERMANENTLY_RETIRED, "T-006-E");
}

#[test]
fn unpause_active_vault_rejected() {
    let err = validate_unpause(VaultStatus::Active, None).expect_err("active unpause");
    assert_code(err, E_VAULT_NOT_PAUSED, "unpause Active");
}

#[test]
fn unpause_rotating_vault_rejected() {
    let err = validate_unpause(VaultStatus::Rotating, None).expect_err("rotating unpause");
    assert_code(err, E_VAULT_NOT_PAUSED, "unpause Rotating");
}

#[test]
fn unpause_paused_with_no_reason_rejected() {
    // Defensive: a Paused vault with `paused_reason = None` is malformed
    // state, but the predicate should still reject it cleanly.
    let err = validate_unpause(VaultStatus::Paused, None).expect_err("paused/no-reason");
    assert_code(err, E_VAULT_NOT_PAUSED, "Paused with no reason");
}
