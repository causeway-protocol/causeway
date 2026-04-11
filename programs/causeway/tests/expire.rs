//! `expire_request` validation matrix (T-004-A through T-004-D).
//!
//! T-004-D (caller is not the original rent_payer) is enforced by the
//! `close = rent_payer` Anchor directive plus a separate
//! `RentRefundDestinationMismatch` constraint, both checked at the account
//! layer rather than the predicate. Documented below.

use causeway::instructions::expire_request::validate_expire;
use causeway::state::RequestStatus;

const ERR_BASE: u32 = 6000;
const E_REQUEST_NOT_PENDING: u32 = ERR_BASE + 28;
const E_DEADLINE_NOT_REACHED: u32 = ERR_BASE + 40;

fn assert_code(err: anchor_lang::error::Error, expected: u32, label: &str) {
    match err {
        anchor_lang::error::Error::AnchorError(ae) => assert_eq!(
            ae.error_code_number, expected,
            "{label}: got {ae:?}"
        ),
        other => panic!("{label}: expected AnchorError, got {other:?}"),
    }
}

#[test]
fn t_004_a_pending_past_deadline_succeeds() {
    validate_expire(RequestStatus::Pending, 1001, 1000).expect("T-004-A");
}

#[test]
fn t_004_a_pending_one_slot_past_deadline_succeeds() {
    validate_expire(RequestStatus::Pending, 5000, 4999).expect("d+1");
}

#[test]
fn t_004_b_pending_before_deadline_rejected() {
    let err = validate_expire(RequestStatus::Pending, 999, 1000).expect_err("T-004-B");
    assert_code(err, E_DEADLINE_NOT_REACHED, "T-004-B");
}

#[test]
fn t_004_b_pending_at_deadline_rejected() {
    // Strict-greater rule: now == deadline is also "not reached".
    let err = validate_expire(RequestStatus::Pending, 1000, 1000).expect_err("d=now");
    assert_code(err, E_DEADLINE_NOT_REACHED, "d=now");
}

#[test]
fn t_004_c_already_completed_rejected() {
    let err = validate_expire(RequestStatus::Completed, 5000, 1000)
        .expect_err("T-004-C");
    assert_code(err, E_REQUEST_NOT_PENDING, "T-004-C");
}

#[test]
fn already_failed_request_rejected() {
    let err = validate_expire(RequestStatus::Failed, 5000, 1000).expect_err("Failed");
    assert_code(err, E_REQUEST_NOT_PENDING, "Failed");
}

#[test]
fn t_004_d_documented_in_account_layer() {
    // Permissionless caller + correct rent refund destination is enforced
    // by Anchor's `close = rent_payer` directive plus the
    // `RentRefundDestinationMismatch` constraint on the account; both
    // require an Account context to exercise. Covered end-to-end in the
    // integration suite once the validator harness lands.
}
