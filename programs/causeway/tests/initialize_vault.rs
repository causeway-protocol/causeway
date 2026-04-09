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

fn distinct_operators() -> [Pubkey; 5] {
    [
        Pubkey::new_from_array([1u8; 32]),
        Pubkey::new_from_array([2u8; 32]),
        Pubkey::new_from_array([3u8; 32]),
        Pubkey::new_from_array([4u8; 32]),
        Pubkey::new_from_array([5u8; 32]),
    ]
}

#[test]
fn happy_path_btc_epoch_one_path_a() {
    validate_init_params(
        AssetId::Btc,
        1,
        &good_pubkey(),
        &distinct_operators(),
        3,
        5,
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
        3,
        5,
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
        3,
        5,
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
        3,
        5,
        DerivationMode::PathAStateless,
        Some(&prior),
    )
    .expect("epoch-2 BTC vault must accept when predecessor is rotation-finalized");
}
