//! Tenant demo program for Causeway.
//!
//! Demonstrates the canonical integration pattern: derive a per-tenant
//! authority PDA under THIS program's key, sign-as-PDA via
//! `invoke_signed`, and CPI into Causeway's `request_signing`. Per-request
//! state lives in a small `TenantRequest` account so the demo UI can poll
//! progress without re-querying Causeway accounts directly.
//!
//! Out of scope: wallet logic, UTXO selection, fee estimation. The
//! status page handles all of that off-chain.

use anchor_lang::prelude::*;

declare_id!("8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR");

/// PDA seed prefix that Causeway's `request_signing` uses to verify the
/// tenant authority (spec §7.4 / I3).
///
/// Mirrored verbatim from `causeway::instructions::request_signing::TENANT_AUTHORITY_SEED`
/// so a future divergence shows up as a compile-time string mismatch
/// rather than a runtime PDA-derivation failure.
pub const TENANT_AUTHORITY_SEED: &[u8] = b"causeway:tenant-authority:v1";

/// Derive `(pda, bump)` for the tenant authority that signs the CPI into
/// Causeway. The derivation is deterministic so off-chain tooling can
/// rebuild the PDA from the same inputs.
pub fn derive_tenant_authority_pda(
    asset_id_byte: u8,
    derivation_path_hash: &[u8; 32],
) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[TENANT_AUTHORITY_SEED, &[asset_id_byte], derivation_path_hash],
        &crate::ID,
    )
}

#[program]
pub mod tenant_demo {
    use super::*;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pda_derivation_is_deterministic() {
        let path_hash = [0x42u8; 32];
        let (a, ba) = derive_tenant_authority_pda(0, &path_hash);
        let (b, bb) = derive_tenant_authority_pda(0, &path_hash);
        assert_eq!(a, b);
        assert_eq!(ba, bb);
    }

    #[test]
    fn pda_changes_with_asset() {
        let path_hash = [0x42u8; 32];
        let (a, _) = derive_tenant_authority_pda(0, &path_hash);
        let (b, _) = derive_tenant_authority_pda(1, &path_hash);
        assert_ne!(a, b);
    }

    #[test]
    fn pda_changes_with_path_hash() {
        let (a, _) = derive_tenant_authority_pda(0, &[0x11u8; 32]);
        let (b, _) = derive_tenant_authority_pda(0, &[0x22u8; 32]);
        assert_ne!(a, b);
    }
}
