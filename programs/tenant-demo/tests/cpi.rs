//! Cross-program assertion tests.
//!
//! Verify that tenant-demo's PDA derivation produces the *same* address
//! that Causeway expects to see when validating the I3 invariant. If
//! these two derivations diverge, every CPI from tenant-demo into
//! Causeway fails on-chain with `TenantAuthorityMismatch`.

use anchor_lang::prelude::Pubkey;
use anchor_lang::solana_program;
use causeway::derivation_path::{canonicalize_derivation_path, derivation_path_hash};
use tenant_demo::{derive_tenant_authority_pda, TENANT_AUTHORITY_SEED};

/// Re-derive the same PDA Causeway computes inside `request_signing`.
fn causeway_expected_tenant_pda(
    asset_id_byte: u8,
    derivation_path_hash: &[u8; 32],
    tenant_program_id: &Pubkey,
) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[
            TENANT_AUTHORITY_SEED,
            &[asset_id_byte],
            derivation_path_hash,
        ],
        tenant_program_id,
    )
}

#[test]
fn tenant_demo_pda_matches_causeway_expectation() {
    let canonical = canonicalize_derivation_path(&[b"alice".to_vec()]).unwrap();
    let path_hash = derivation_path_hash(&canonical);
    let asset = causeway::state::AssetId::Btc.as_byte();

    let (tenant_pda, tenant_bump) = derive_tenant_authority_pda(asset, &path_hash);
    let (causeway_pda, causeway_bump) =
        causeway_expected_tenant_pda(asset, &path_hash, &tenant_demo::ID);

    assert_eq!(tenant_pda, causeway_pda, "PDA derivations must agree");
    assert_eq!(tenant_bump, causeway_bump);
}

#[test]
fn pda_diverges_under_different_program_id() {
    let canonical = canonicalize_derivation_path(&[b"bob".to_vec()]).unwrap();
    let path_hash = derivation_path_hash(&canonical);
    let asset = causeway::state::AssetId::Btc.as_byte();

    let (tenant_pda, _) = derive_tenant_authority_pda(asset, &path_hash);
    // A different program ID — same seeds, different program — must yield
    // a different PDA. This is the property that prevents one tenant from
    // impersonating another.
    let other_program = solana_program::system_program::ID;
    let (other_pda, _) = causeway_expected_tenant_pda(asset, &path_hash, &other_program);
    assert_ne!(tenant_pda, other_pda);
}

#[test]
fn tenant_demo_pda_changes_with_asset() {
    let canonical = canonicalize_derivation_path(&[b"alice".to_vec()]).unwrap();
    let path_hash = derivation_path_hash(&canonical);
    let (btc_pda, _) =
        derive_tenant_authority_pda(causeway::state::AssetId::Btc.as_byte(), &path_hash);
    let (eth_pda, _) =
        derive_tenant_authority_pda(causeway::state::AssetId::Eth.as_byte(), &path_hash);
    assert_ne!(btc_pda, eth_pda);
}
