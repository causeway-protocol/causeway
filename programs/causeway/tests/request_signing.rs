//! Pure-Rust validation tests for `request_signing`.
//!
//! Exercises the I5/I6/I8 predicates extracted from the instruction handler.
//! The I3 (tenant authority PDA) and the canonicalisation→hash binding
//! checks live in their own integration tests once the validator harness
//! lands; here we cover the pieces that don't need an account context.

use anchor_lang::prelude::Pubkey;
use causeway::instructions::request_signing::{
    is_sighash_compatible, validate_deadline, validate_vault_status_for_request,
    VaultSnapshotForRequest,
};
use causeway::state::{AssetId, SighashKind, VaultStatus};

const ROTATION_DESTINATION: [u8; 32] = [0x42; 32];

fn active_btc() -> VaultSnapshotForRequest {
    VaultSnapshotForRequest {
        asset: AssetId::Btc,
        status: VaultStatus::Active,
        rotation_drain_destination: None,
        rotation_drain_authority: None,
    }
}

fn rotating_btc(authority: Pubkey) -> VaultSnapshotForRequest {
    VaultSnapshotForRequest {
        asset: AssetId::Btc,
        status: VaultStatus::Rotating,
        rotation_drain_destination: Some(ROTATION_DESTINATION),
        rotation_drain_authority: Some(authority),
    }
}

#[test]
fn happy_active_vault_normal_request() {
    let v = active_btc();
    validate_deadline(100, 1000).expect("deadline ok");
    assert!(is_sighash_compatible(v.asset, SighashKind::BtcTaprootKeySpend));
    validate_vault_status_for_request(&v, Pubkey::new_unique(), false, None)
        .expect("Active + no drain must accept");
}

#[test]
fn happy_rotating_vault_drain_request() {
    let auth = Pubkey::new_unique();
    let v = rotating_btc(auth);
    validate_vault_status_for_request(&v, auth, true, Some(ROTATION_DESTINATION))
        .expect("Rotating + matching drain must accept");
}

#[test]
fn sighash_compatibility_table_covers_all_assets() {
    assert!(is_sighash_compatible(AssetId::Btc, SighashKind::BtcTaprootKeySpend));
    assert!(is_sighash_compatible(AssetId::Btc, SighashKind::BtcSegwitV0));
    assert!(is_sighash_compatible(AssetId::Eth, SighashKind::EthLegacy));
    assert!(is_sighash_compatible(AssetId::Eth, SighashKind::EthEip1559));
    assert!(is_sighash_compatible(
        AssetId::ZecT,
        SighashKind::ZecTransparentZip244
    ));
    assert!(is_sighash_compatible(
        AssetId::Sapling,
        SighashKind::SaplingSpendAuth
    ));
    assert!(is_sighash_compatible(
        AssetId::Orchard,
        SighashKind::OrchardSpendAuth
    ));
    // Negatives — every cross-asset combo must reject.
    assert!(!is_sighash_compatible(AssetId::Btc, SighashKind::EthLegacy));
    assert!(!is_sighash_compatible(
        AssetId::Btc,
        SighashKind::ZecTransparentZip244
    ));
    assert!(!is_sighash_compatible(
        AssetId::Eth,
        SighashKind::BtcTaprootKeySpend
    ));
    assert!(!is_sighash_compatible(AssetId::ZecT, SighashKind::EthEip1559));
    // Shielded assets reject transparent sighash kinds.
    assert!(!is_sighash_compatible(
        AssetId::Sapling,
        SighashKind::ZecTransparentZip244
    ));
    assert!(!is_sighash_compatible(
        AssetId::Sapling,
        SighashKind::OrchardSpendAuth
    ));
    assert!(!is_sighash_compatible(
        AssetId::Orchard,
        SighashKind::SaplingSpendAuth
    ));
    assert!(!is_sighash_compatible(
        AssetId::Btc,
        SighashKind::SaplingSpendAuth
    ));
}

#[test]
fn deadline_one_slot_in_future_accepted() {
    validate_deadline(100, 101).expect("d-now=1");
}

#[test]
fn deadline_at_max_ttl_accepted() {
    validate_deadline(0, 4500).expect("d-now=4500 = MAX_REQUEST_TTL_SLOTS");
}

#[test]
fn deadline_one_past_max_ttl_rejected() {
    let err = validate_deadline(0, 4501).expect_err("d-now=4501");
    assert_code(err, E_DEADLINE_TOO_FAR, "d-now=4501");
}

// Anchor error codes from `errors.rs` (zero-indexed):
const ERR_BASE: u32 = 6000;
const E_DEADLINE_EXPIRED: u32 = ERR_BASE + 19;
const E_DEADLINE_TOO_FAR: u32 = ERR_BASE + 20;
const E_VAULT_PAUSED: u32 = ERR_BASE + 21;
const E_ROTATION_DRAIN_ON_ACTIVE: u32 = ERR_BASE + 22;
const E_NON_DRAIN_REQUIRES_NO_DESTINATION: u32 = ERR_BASE + 23;
const E_SIGHASH_KIND_INCOMPATIBLE: u32 = ERR_BASE + 28;

fn assert_code(err: anchor_lang::error::Error, expected: u32, label: &str) {
    match err {
        anchor_lang::error::Error::AnchorError(ae) => assert_eq!(
            ae.error_code_number, expected,
            "{label}: got {ae:?}"
        ),
        other => panic!("{label}: expected AnchorError, got {other:?}"),
    }
}

// T-002-A and T-002-B (tenant-authority PDA mismatch / non-executable program)
// require a full Solana context and are deferred to the integration suite.

#[test]
fn t_002_c_deadline_in_past_rejected() {
    let err = validate_deadline(1000, 999).expect_err("T-002-C");
    assert_code(err, E_DEADLINE_EXPIRED, "T-002-C");
}

#[test]
fn t_002_c_deadline_at_current_slot_rejected() {
    // Strictly-greater rule: deadline == now is also expired.
    let err = validate_deadline(1000, 1000).expect_err("d=now");
    assert_code(err, E_DEADLINE_EXPIRED, "d=now");
}

#[test]
fn t_002_d_deadline_too_far_rejected() {
    let err = validate_deadline(0, 5001).expect_err("T-002-D");
    assert_code(err, E_DEADLINE_TOO_FAR, "T-002-D");
}

#[test]
fn t_002_e_btc_with_zec_sighash_kind_incompatible() {
    // The sighash compatibility table is checked at the call site; here we
    // verify the table itself enforces the rejection.
    assert!(!is_sighash_compatible(
        AssetId::Btc,
        SighashKind::ZecTransparentZip244
    ));
    // Document the on-chain error code surface for the integration tests
    // that will exercise this end-to-end.
    let _ = E_SIGHASH_KIND_INCOMPATIBLE;
}

#[test]
fn t_002_f_active_vault_with_drain_flag_rejected() {
    let v = active_btc();
    let err = validate_vault_status_for_request(&v, Pubkey::new_unique(), true, None)
        .expect_err("T-002-F");
    assert_code(err, E_ROTATION_DRAIN_ON_ACTIVE, "T-002-F");
}

#[test]
fn t_002_f_active_vault_with_destination_hash_rejected() {
    let v = active_btc();
    let err = validate_vault_status_for_request(
        &v,
        Pubkey::new_unique(),
        false,
        Some([0xAB; 32]),
    )
    .expect_err("Active + destination_hash");
    assert_code(err, E_NON_DRAIN_REQUIRES_NO_DESTINATION, "Active + dest");
}

#[test]
fn t_002_g_rotating_vault_destination_mismatch_rejected() {
    let auth = Pubkey::new_unique();
    let v = rotating_btc(auth);
    let err = validate_vault_status_for_request(&v, auth, true, Some([0xFF; 32]))
        .expect_err("T-002-G");
    // DrainDestinationMismatch = idx 24 = 6024
    assert_code(err, ERR_BASE + 24, "T-002-G");
}

#[test]
fn t_002_g_rotating_vault_no_destination_supplied_rejected() {
    let auth = Pubkey::new_unique();
    let v = rotating_btc(auth);
    let err = validate_vault_status_for_request(&v, auth, true, None)
        .expect_err("Rotating + no dest");
    assert_code(err, ERR_BASE + 24, "Rotating + no dest");
}

#[test]
fn rotating_vault_wrong_authority_rejected() {
    let committed = Pubkey::new_unique();
    let attacker = Pubkey::new_unique();
    let v = rotating_btc(committed);
    let err = validate_vault_status_for_request(&v, attacker, true, Some(ROTATION_DESTINATION))
        .expect_err("wrong authority");
    // DrainAuthorityMismatch = idx 25 = 6025
    assert_code(err, ERR_BASE + 25, "wrong authority");
}

#[test]
fn rotating_vault_without_drain_flag_rejected() {
    let auth = Pubkey::new_unique();
    let v = rotating_btc(auth);
    let err = validate_vault_status_for_request(&v, auth, false, None).expect_err("no drain");
    // RotationDrainOnlyOnRotatingVault = idx 26 = 6026
    assert_code(err, ERR_BASE + 26, "Rotating without drain flag");
}

#[test]
fn t_002_h_paused_vault_rejected() {
    let v = VaultSnapshotForRequest {
        asset: AssetId::Btc,
        status: VaultStatus::Paused,
        rotation_drain_destination: None,
        rotation_drain_authority: None,
    };
    let err = validate_vault_status_for_request(&v, Pubkey::new_unique(), false, None)
        .expect_err("T-002-H");
    assert_code(err, E_VAULT_PAUSED, "T-002-H");
}

// T-002-I (path with 5 segments) and T-002-J (segment > 32 bytes) are
// covered in `tests/derivation_path.rs`. Documented here for completeness.

#[test]
fn t_002_i_documented_in_derivation_path_tests() {
    // See `tests/derivation_path.rs::five_segments_rejected`.
}

#[test]
fn t_002_j_documented_in_derivation_path_tests() {
    // See `tests/derivation_path.rs::segment_over_32_bytes_rejected`.
}
