//! Pure-Rust validation tests for `initialize_vault`.
//!
//! These tests exercise `validate_init_params` — the same predicate the
//! on-chain handler uses. They DO NOT spin up `solana-test-validator`;
//! instead they cover every documented rejection path (T-001-A through
//! T-001-G in the spec) by constructing inputs directly.
//!
//! The on-chain account-creation side (rent exemption, PDA collision) is
//! covered by the integration suite in `tests/integration/` once the
//! validator harness lands later in M1.0.

use anchor_lang::prelude::Pubkey;
use causeway::instructions::initialize_vault::{validate_init_params, PriorVaultSnapshot};
use causeway::state::{AssetId, DerivationMode, PauseReason, VaultStatus};

/// Build a valid 33-byte compressed secp256k1 point with even parity. The
/// x-coordinate is small but non-zero, well below the field prime.
fn good_pubkey() -> [u8; 33] {
    let mut p = [0u8; 33];
    p[0] = 0x02;
    p[32] = 0x07;
    p
}

fn distinct_operators() -> [Pubkey; 7] {
    [
        Pubkey::new_from_array([1u8; 32]),
        Pubkey::new_from_array([2u8; 32]),
        Pubkey::new_from_array([3u8; 32]),
        Pubkey::new_from_array([4u8; 32]),
        Pubkey::new_from_array([5u8; 32]),
        Pubkey::new_from_array([6u8; 32]),
        Pubkey::new_from_array([7u8; 32]),
    ]
}

#[test]
fn happy_path_btc_epoch_one_path_a() {
    validate_init_params(
        AssetId::Btc,
        1,
        &good_pubkey(),
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathAStateless,
        None,
    )
    .expect("epoch-1 BTC vault with valid params must accept");
}

#[test]
fn happy_path_eth_epoch_one() {
    validate_init_params(
        AssetId::Eth,
        1,
        &good_pubkey(),
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathAStateless,
        None,
    )
    .expect("epoch-1 ETH vault must accept");
}

#[test]
fn happy_path_zec_epoch_one_path_b_allowed() {
    // Non-BTC assets may opt into Path B/C if governance chose it at the
    // M1.1 gate. The init-vault rule only forbids Path B/C for BTC.
    validate_init_params(
        AssetId::ZecT,
        1,
        &good_pubkey(),
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathBPerPathRegistry,
        None,
    )
    .expect("non-BTC vault may use Path B");
}

#[test]
fn happy_path_btc_epoch_two_with_finalized_predecessor() {
    let prior = PriorVaultSnapshot {
        asset: AssetId::Btc,
        epoch: 1,
        status: VaultStatus::Paused,
        paused_reason: Some(PauseReason::RotationFinalized),
    };
    validate_init_params(
        AssetId::Btc,
        2,
        &good_pubkey(),
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathAStateless,
        Some(&prior),
    )
    .expect("epoch-2 BTC vault must accept when predecessor is rotation-finalized");
}

/// Helper: assert that `validate_init_params` returns the named error.
fn assert_rejects(
    asset: AssetId,
    epoch: u32,
    threshold_pubkey: &[u8; 33],
    operator_set: &[Pubkey; 7],
    k_sig: u8,
    n_op: u8,
    derivation_mode: DerivationMode,
    prior: Option<&PriorVaultSnapshot>,
    expected_code: u32,
    label: &str,
) {
    use anchor_lang::error::Error;
    let err = validate_init_params(
        asset,
        epoch,
        threshold_pubkey,
        operator_set,
        k_sig,
        n_op,
        derivation_mode,
        prior,
    )
    .expect_err(label);
    match err {
        Error::AnchorError(ae) => assert_eq!(
            ae.error_code_number, expected_code,
            "{label}: wrong error code (got {:?})",
            ae
        ),
        other => panic!("{label}: expected AnchorError, got {other:?}"),
    }
}

// Anchor encodes #[error_code] variants starting at 6000. The order in
// `errors.rs` determines the discriminant: ProtocolConfigAlreadyInitialized=0,
// UnauthorizedGovernanceSigner=1, ... OperatorPubkeyDuplicate=4,
// InvalidThresholdParameters=5, InvalidThresholdPubkey=6, BtcRequiresPathA=7,
// PriorEpochVaultMissing=8, PriorEpochVaultNotPaused=9.
const ERR_BASE: u32 = 6000;
const E_OPERATOR_DUPLICATE: u32 = ERR_BASE + 4;
const E_INVALID_THRESHOLD_PARAMS: u32 = ERR_BASE + 5;
const E_INVALID_THRESHOLD_PUBKEY: u32 = ERR_BASE + 6;

#[test]
fn t_001_a_operator_duplicate_rejected() {
    let mut ops = distinct_operators();
    ops[1] = ops[0]; // op0 == op1
    assert_rejects(
        AssetId::Btc,
        1,
        &good_pubkey(),
        &ops,
        5,
        7,
        DerivationMode::PathAStateless,
        None,
        E_OPERATOR_DUPLICATE,
        "T-001-A: duplicate operator",
    );
}

#[test]
fn t_001_b_k_sig_wrong_rejected() {
    assert_rejects(
        AssetId::Btc,
        1,
        &good_pubkey(),
        &distinct_operators(),
        4,
        7,
        DerivationMode::PathAStateless,
        None,
        E_INVALID_THRESHOLD_PARAMS,
        "T-001-B: k_sig=4 (M1 freeze is 5)",
    );
}

#[test]
fn t_001_c_n_op_wrong_rejected() {
    assert_rejects(
        AssetId::Btc,
        1,
        &good_pubkey(),
        &distinct_operators(),
        5,
        6,
        DerivationMode::PathAStateless,
        None,
        E_INVALID_THRESHOLD_PARAMS,
        "T-001-C: n_op=6 (M1 freeze is 7)",
    );
}

#[test]
fn t_001_d_uncompressed_pubkey_rejected() {
    let mut p = good_pubkey();
    p[0] = 0x04; // uncompressed prefix
    assert_rejects(
        AssetId::Btc,
        1,
        &p,
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathAStateless,
        None,
        E_INVALID_THRESHOLD_PUBKEY,
        "T-001-D: uncompressed pubkey",
    );
}

const E_BTC_REQUIRES_PATH_A: u32 = ERR_BASE + 7;
const E_PRIOR_EPOCH_VAULT_MISSING: u32 = ERR_BASE + 8;
const E_PRIOR_EPOCH_VAULT_NOT_PAUSED: u32 = ERR_BASE + 9;

#[test]
fn t_001_e_epoch_two_with_no_prior_vault_rejected() {
    assert_rejects(
        AssetId::Btc,
        2,
        &good_pubkey(),
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathAStateless,
        None,
        E_PRIOR_EPOCH_VAULT_MISSING,
        "T-001-E: epoch=2 with no prior vault",
    );
}

#[test]
fn t_001_f_epoch_two_with_active_prior_vault_rejected() {
    let prior = PriorVaultSnapshot {
        asset: AssetId::Btc,
        epoch: 1,
        status: VaultStatus::Active,
        paused_reason: None,
    };
    assert_rejects(
        AssetId::Btc,
        2,
        &good_pubkey(),
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathAStateless,
        Some(&prior),
        E_PRIOR_EPOCH_VAULT_NOT_PAUSED,
        "T-001-F: epoch=2 with prior status=Active",
    );
}

#[test]
fn t_001_g_btc_with_path_b_rejected() {
    assert_rejects(
        AssetId::Btc,
        1,
        &good_pubkey(),
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathBPerPathRegistry,
        None,
        E_BTC_REQUIRES_PATH_A,
        "T-001-G: BTC with Path B",
    );
}

#[test]
fn epoch_two_with_emergency_paused_predecessor_rejected() {
    // Edge case: a vault that was emergency-paused (rather than
    // rotation-finalized) is NOT a valid predecessor — emergency pauses can
    // be lifted, so spinning a fresh epoch on top would orphan funds.
    let prior = PriorVaultSnapshot {
        asset: AssetId::Btc,
        epoch: 1,
        status: VaultStatus::Paused,
        paused_reason: Some(PauseReason::EmergencyPause),
    };
    assert_rejects(
        AssetId::Btc,
        2,
        &good_pubkey(),
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathAStateless,
        Some(&prior),
        E_PRIOR_EPOCH_VAULT_NOT_PAUSED,
        "epoch=2 with prior emergency-paused (not rotation-finalized)",
    );
}

#[test]
fn epoch_two_with_wrong_asset_predecessor_rejected() {
    let prior = PriorVaultSnapshot {
        asset: AssetId::Eth,
        epoch: 1,
        status: VaultStatus::Paused,
        paused_reason: Some(PauseReason::RotationFinalized),
    };
    assert_rejects(
        AssetId::Btc,
        2,
        &good_pubkey(),
        &distinct_operators(),
        5,
        7,
        DerivationMode::PathAStateless,
        Some(&prior),
        E_PRIOR_EPOCH_VAULT_MISSING,
        "epoch=2 BTC with ETH predecessor",
    );
}
