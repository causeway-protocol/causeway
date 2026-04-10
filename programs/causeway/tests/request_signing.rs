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
    match err {
        anchor_lang::error::Error::AnchorError(ae) => {
            assert_eq!(
                ae.error_code_number,
                6000 + 20,
                "expected DeadlineTooFar (got {ae:?})"
            );
        }
        other => panic!("expected AnchorError, got {other:?}"),
    }
}
