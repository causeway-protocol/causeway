//! Pure-Rust unit tests for the `ProtocolConfig` PDA layout.
//!
//! These tests do NOT spin up `solana-test-validator`; they only verify the
//! seed convention and account-size math agree with the spec. Full on-chain
//! tests live under `tests/integration/` once the validator harness lands.

use anchor_lang::prelude::*;
use causeway::state::{ProtocolConfig, PROTOCOL_CONFIG_SEED};

/// Seeds for the `ProtocolConfig` PDA must match the spec verbatim
/// (`["causeway:protocol-config:v1"]`). If anyone changes the seed string,
/// every off-chain client breaks; this test catches that.
#[test]
fn protocol_config_pda_uses_canonical_seed() {
    let program_id = causeway::ID;
    let (pda, bump) = Pubkey::find_program_address(&[PROTOCOL_CONFIG_SEED], &program_id);

    // Re-derive with a different seed string and confirm they differ — sanity
    // that find_program_address is actually keyed by the seed value.
    let (other, _) = Pubkey::find_program_address(&[b"causeway:protocol-config:v2"], &program_id);

    assert_ne!(pda, other);
    assert!(bump <= u8::MAX);
    assert_eq!(PROTOCOL_CONFIG_SEED, b"causeway:protocol-config:v1");
}

/// `INIT_SPACE` must cover every field; if anyone adds a field without
/// re-running the macro, this test still passes (anchor regenerates), but
/// the assertion documents the expected baseline size.
#[test]
fn protocol_config_init_space_covers_all_fields() {
    // bump (1) + 3 pubkeys (96) + i64 (8) = 105
    assert_eq!(ProtocolConfig::INIT_SPACE, 1 + 32 * 3 + 8);
}

/// Re-deriving the singleton PDA with the canonical seed always yields the
/// same address. This is the property that makes a second
/// `initialize_protocol_config` collide with the existing account and fail
/// the `init` constraint at runtime — `ProtocolConfigAlreadyInitialized` is
/// the symptom, this determinism is the cause.
#[test]
fn protocol_config_pda_is_deterministic_so_double_init_collides() {
    let program_id = causeway::ID;
    let (first, first_bump) = Pubkey::find_program_address(&[PROTOCOL_CONFIG_SEED], &program_id);
    let (second, second_bump) = Pubkey::find_program_address(&[PROTOCOL_CONFIG_SEED], &program_id);
    assert_eq!(first, second);
    assert_eq!(first_bump, second_bump);
}
