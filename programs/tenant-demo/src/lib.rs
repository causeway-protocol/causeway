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
use causeway::cpi::accounts::RequestSigning as CausewayRequestSigning;
use causeway::program::Causeway;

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

    /// User-facing entrypoint: "send 0.0005 BTC from the address derived
    /// from `(vault, this program, derivation_path)` to the destination
    /// committed in `sighash_to_sign`."
    ///
    /// We don't construct the BTC transaction here — the UI does. We
    /// receive the precomputed sighash and CPI it into Causeway as the
    /// PDA-authorised tenant. Once Causeway emits `RequestCompleted`,
    /// the UI assembles the witness and broadcasts.
    #[allow(clippy::too_many_arguments)]
    pub fn initiate_btc_send(
        ctx: Context<InitiateBtcSend>,
        request_id: [u8; 32],
        derivation_path_hash: [u8; 32],
        derivation_path: Vec<Vec<u8>>,
        sighash_to_sign: [u8; 32],
        deadline_slot: u64,
    ) -> Result<()> {
        let asset_id_byte = causeway::state::AssetId::Btc.as_byte();

        // I3' — bind the derivation path to the user's pubkey.
        //
        // Without this check, anyone could pass `path = victim.pubkey`
        // and request a signature for the victim's address. We require
        // the path to be exactly the single-segment encoding of
        // `[user.pubkey.as_bytes()]`, so the only address a user can
        // ever spend from is the one derived from their own pubkey.
        require_eq!(
            derivation_path.len(),
            1,
            DemoError::DerivationPathMustBeUserPubkey
        );
        require!(
            derivation_path[0].as_slice() == ctx.accounts.user.key().as_ref(),
            DemoError::DerivationPathMustBeUserPubkey
        );

        // Sanity: the path hash MUST match the PDA we're signing as.
        let (expected_pda, bump) =
            derive_tenant_authority_pda(asset_id_byte, &derivation_path_hash);
        require_keys_eq!(
            ctx.accounts.tenant_authority_pda.key(),
            expected_pda,
            DemoError::TenantAuthorityPdaMismatch,
        );

        // Persist a tiny per-request record so the UI can poll.
        let req = &mut ctx.accounts.tenant_request;
        req.bump = ctx.bumps.tenant_request;
        req.user = ctx.accounts.user.key();
        req.signing_request = ctx.accounts.signing_request.key();
        req.created_slot = Clock::get()?.slot;

        // CPI into Causeway. Sign as the tenant authority PDA.
        let signer_seeds: &[&[&[u8]]] = &[&[
            TENANT_AUTHORITY_SEED,
            &[asset_id_byte],
            derivation_path_hash.as_ref(),
            &[bump],
        ]];

        let cpi_accounts = CausewayRequestSigning {
            signing_request: ctx.accounts.signing_request.to_account_info(),
            vault: ctx.accounts.vault.to_account_info(),
            tenant_program: ctx.accounts.tenant_program.to_account_info(),
            tenant_authority_pda: ctx.accounts.tenant_authority_pda.to_account_info(),
            rent_payer: ctx.accounts.user.to_account_info(),
            system_program: ctx.accounts.system_program.to_account_info(),
        };
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.causeway_program.to_account_info(),
            cpi_accounts,
            signer_seeds,
        );

        causeway::cpi::request_signing(
            cpi_ctx,
            request_id,
            derivation_path_hash,
            derivation_path,
            sighash_to_sign,
            causeway::state::SighashKind::BtcTaprootKeySpend,
            deadline_slot,
            false, // is_rotation_drain
            None,  // destination_address_hash
        )?;

        Ok(())
    }

    /// User-facing entrypoint for ETH sends. Same shape as
    /// `initiate_btc_send` — the user submits the EIP-1559 sighash
    /// and the tenant program CPIs into Causeway as the per-user
    /// authority PDA.
    ///
    /// Per-user binding is identical to BTC: `derivation_path` MUST
    /// be exactly `[user.pubkey]` so the wrong wallet cannot spend
    /// from someone else's vault. Asset byte feeds the
    /// tenant_authority_pda seed so ETH paths are isolated from BTC
    /// paths even for the same user pubkey.
    #[allow(clippy::too_many_arguments)]
    pub fn initiate_eth_send(
        ctx: Context<InitiateBtcSend>,
        request_id: [u8; 32],
        derivation_path_hash: [u8; 32],
        derivation_path: Vec<Vec<u8>>,
        msg_hash: [u8; 32],
        deadline_slot: u64,
    ) -> Result<()> {
        let asset_id_byte = causeway::state::AssetId::Eth.as_byte();

        require_eq!(
            derivation_path.len(),
            1,
            DemoError::DerivationPathMustBeUserPubkey
        );
        require!(
            derivation_path[0].as_slice() == ctx.accounts.user.key().as_ref(),
            DemoError::DerivationPathMustBeUserPubkey
        );

        let (expected_pda, bump) =
            derive_tenant_authority_pda(asset_id_byte, &derivation_path_hash);
        require_keys_eq!(
            ctx.accounts.tenant_authority_pda.key(),
            expected_pda,
            DemoError::TenantAuthorityPdaMismatch,
        );

        let req = &mut ctx.accounts.tenant_request;
        req.bump = ctx.bumps.tenant_request;
        req.user = ctx.accounts.user.key();
        req.signing_request = ctx.accounts.signing_request.key();
        req.created_slot = Clock::get()?.slot;

        let signer_seeds: &[&[&[u8]]] = &[&[
            TENANT_AUTHORITY_SEED,
            &[asset_id_byte],
            derivation_path_hash.as_ref(),
            &[bump],
        ]];

        let cpi_accounts = CausewayRequestSigning {
            signing_request: ctx.accounts.signing_request.to_account_info(),
            vault: ctx.accounts.vault.to_account_info(),
            tenant_program: ctx.accounts.tenant_program.to_account_info(),
            tenant_authority_pda: ctx.accounts.tenant_authority_pda.to_account_info(),
            rent_payer: ctx.accounts.user.to_account_info(),
            system_program: ctx.accounts.system_program.to_account_info(),
        };
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.causeway_program.to_account_info(),
            cpi_accounts,
            signer_seeds,
        );

        causeway::cpi::request_signing(
            cpi_ctx,
            request_id,
            derivation_path_hash,
            derivation_path,
            msg_hash,
            causeway::state::SighashKind::EthEip1559,
            deadline_slot,
            false,
            None,
        )?;

        Ok(())
    }

    /// User-facing entrypoint for transparent ZEC sends. Same shape
    /// as `initiate_eth_send` — the user submits the ZIP-244 v5
    /// transparent sighash and the tenant program CPIs into Causeway
    /// as the per-user authority PDA.
    ///
    /// Per-user binding is identical to BTC and ETH: `derivation_path`
    /// MUST be exactly `[user.pubkey]`. Asset byte (=2 for ZecT)
    /// feeds the tenant_authority_pda seed so ZEC paths are isolated
    /// from ETH paths even for the same user pubkey.
    #[allow(clippy::too_many_arguments)]
    pub fn initiate_zec_send(
        ctx: Context<InitiateBtcSend>,
        request_id: [u8; 32],
        derivation_path_hash: [u8; 32],
        derivation_path: Vec<Vec<u8>>,
        sighash_to_sign: [u8; 32],
        deadline_slot: u64,
    ) -> Result<()> {
        let asset_id_byte = causeway::state::AssetId::ZecT.as_byte();

        require_eq!(
            derivation_path.len(),
            1,
            DemoError::DerivationPathMustBeUserPubkey
        );
        require!(
            derivation_path[0].as_slice() == ctx.accounts.user.key().as_ref(),
            DemoError::DerivationPathMustBeUserPubkey
        );

        let (expected_pda, bump) =
            derive_tenant_authority_pda(asset_id_byte, &derivation_path_hash);
        require_keys_eq!(
            ctx.accounts.tenant_authority_pda.key(),
            expected_pda,
            DemoError::TenantAuthorityPdaMismatch,
        );

        let req = &mut ctx.accounts.tenant_request;
        req.bump = ctx.bumps.tenant_request;
        req.user = ctx.accounts.user.key();
        req.signing_request = ctx.accounts.signing_request.key();
        req.created_slot = Clock::get()?.slot;

        let signer_seeds: &[&[&[u8]]] = &[&[
            TENANT_AUTHORITY_SEED,
            &[asset_id_byte],
            derivation_path_hash.as_ref(),
            &[bump],
        ]];

        let cpi_accounts = CausewayRequestSigning {
            signing_request: ctx.accounts.signing_request.to_account_info(),
            vault: ctx.accounts.vault.to_account_info(),
            tenant_program: ctx.accounts.tenant_program.to_account_info(),
            tenant_authority_pda: ctx.accounts.tenant_authority_pda.to_account_info(),
            rent_payer: ctx.accounts.user.to_account_info(),
            system_program: ctx.accounts.system_program.to_account_info(),
        };
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.causeway_program.to_account_info(),
            cpi_accounts,
            signer_seeds,
        );

        causeway::cpi::request_signing(
            cpi_ctx,
            request_id,
            derivation_path_hash,
            derivation_path,
            sighash_to_sign,
            causeway::state::SighashKind::ZecTransparentZip244,
            deadline_slot,
            false,
            None,
        )?;

        Ok(())
    }

    /// Sapling shielded send. Same per-user binding as `initiate_zec_send`
    /// (`derivation_path == [user.pubkey]`), only the asset byte +
    /// sighash kind differ. The on-chain `complete_signing` accepts
    /// `SignatureFormat::RedJubjub64` (FROST-RedJubjub Schnorr) for
    /// this asset.
    #[allow(clippy::too_many_arguments)]
    pub fn initiate_sapling_send(
        ctx: Context<InitiateBtcSend>,
        request_id: [u8; 32],
        derivation_path_hash: [u8; 32],
        derivation_path: Vec<Vec<u8>>,
        sighash_to_sign: [u8; 32],
        deadline_slot: u64,
    ) -> Result<()> {
        let asset_id_byte = causeway::state::AssetId::Sapling.as_byte();
        require_eq!(derivation_path.len(), 1, DemoError::DerivationPathMustBeUserPubkey);
        require!(
            derivation_path[0].as_slice() == ctx.accounts.user.key().as_ref(),
            DemoError::DerivationPathMustBeUserPubkey
        );
        let (expected_pda, bump) = derive_tenant_authority_pda(asset_id_byte, &derivation_path_hash);
        require_keys_eq!(
            ctx.accounts.tenant_authority_pda.key(),
            expected_pda,
            DemoError::TenantAuthorityPdaMismatch,
        );
        let req = &mut ctx.accounts.tenant_request;
        req.bump = ctx.bumps.tenant_request;
        req.user = ctx.accounts.user.key();
        req.signing_request = ctx.accounts.signing_request.key();
        req.created_slot = Clock::get()?.slot;
        let signer_seeds: &[&[&[u8]]] = &[&[
            TENANT_AUTHORITY_SEED,
            &[asset_id_byte],
            derivation_path_hash.as_ref(),
            &[bump],
        ]];
        let cpi_accounts = CausewayRequestSigning {
            signing_request: ctx.accounts.signing_request.to_account_info(),
            vault: ctx.accounts.vault.to_account_info(),
            tenant_program: ctx.accounts.tenant_program.to_account_info(),
            tenant_authority_pda: ctx.accounts.tenant_authority_pda.to_account_info(),
            rent_payer: ctx.accounts.user.to_account_info(),
            system_program: ctx.accounts.system_program.to_account_info(),
        };
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.causeway_program.to_account_info(),
            cpi_accounts,
            signer_seeds,
        );
        causeway::cpi::request_signing(
            cpi_ctx,
            request_id,
            derivation_path_hash,
            derivation_path,
            sighash_to_sign,
            causeway::state::SighashKind::SaplingSpendAuth,
            deadline_slot,
            false,
            None,
        )?;
        Ok(())
    }

    /// Orchard shielded send. Mirrors `initiate_sapling_send` against
    /// the FROST-RedPallas spend-auth path.
    #[allow(clippy::too_many_arguments)]
    pub fn initiate_orchard_send(
        ctx: Context<InitiateBtcSend>,
        request_id: [u8; 32],
        derivation_path_hash: [u8; 32],
        derivation_path: Vec<Vec<u8>>,
        sighash_to_sign: [u8; 32],
        deadline_slot: u64,
    ) -> Result<()> {
        let asset_id_byte = causeway::state::AssetId::Orchard.as_byte();
        require_eq!(derivation_path.len(), 1, DemoError::DerivationPathMustBeUserPubkey);
        require!(
            derivation_path[0].as_slice() == ctx.accounts.user.key().as_ref(),
            DemoError::DerivationPathMustBeUserPubkey
        );
        let (expected_pda, bump) = derive_tenant_authority_pda(asset_id_byte, &derivation_path_hash);
        require_keys_eq!(
            ctx.accounts.tenant_authority_pda.key(),
            expected_pda,
            DemoError::TenantAuthorityPdaMismatch,
        );
        let req = &mut ctx.accounts.tenant_request;
        req.bump = ctx.bumps.tenant_request;
        req.user = ctx.accounts.user.key();
        req.signing_request = ctx.accounts.signing_request.key();
        req.created_slot = Clock::get()?.slot;
        let signer_seeds: &[&[&[u8]]] = &[&[
            TENANT_AUTHORITY_SEED,
            &[asset_id_byte],
            derivation_path_hash.as_ref(),
            &[bump],
        ]];
        let cpi_accounts = CausewayRequestSigning {
            signing_request: ctx.accounts.signing_request.to_account_info(),
            vault: ctx.accounts.vault.to_account_info(),
            tenant_program: ctx.accounts.tenant_program.to_account_info(),
            tenant_authority_pda: ctx.accounts.tenant_authority_pda.to_account_info(),
            rent_payer: ctx.accounts.user.to_account_info(),
            system_program: ctx.accounts.system_program.to_account_info(),
        };
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.causeway_program.to_account_info(),
            cpi_accounts,
            signer_seeds,
        );
        causeway::cpi::request_signing(
            cpi_ctx,
            request_id,
            derivation_path_hash,
            derivation_path,
            sighash_to_sign,
            causeway::state::SighashKind::OrchardSpendAuth,
            deadline_slot,
            false,
            None,
        )?;
        Ok(())
    }
}

#[error_code]
pub enum DemoError {
    #[msg("Tenant authority PDA does not match the canonical derivation")]
    TenantAuthorityPdaMismatch,
    #[msg("derivation_path must be exactly [user.pubkey] for the per-user vault binding")]
    DerivationPathMustBeUserPubkey,
}

pub const TENANT_REQUEST_SEED: &[u8] = b"tenant-demo:request:v1";

#[account]
#[derive(InitSpace)]
pub struct TenantRequest {
    pub bump: u8,
    pub user: Pubkey,
    pub signing_request: Pubkey,
    pub created_slot: u64,
}

impl TenantRequest {
    /// Off-chain helper: rebuild the PDA address for a given (user,
    /// request_id) so the UI / status page can resolve a polling target
    /// without parsing inner CPIs.
    pub fn derive_pda(user: &Pubkey, request_id: &[u8; 32]) -> (Pubkey, u8) {
        Pubkey::find_program_address(
            &[TENANT_REQUEST_SEED, user.as_ref(), request_id],
            &crate::ID,
        )
    }
}

#[derive(Accounts)]
#[instruction(request_id: [u8; 32], derivation_path_hash: [u8; 32])]
pub struct InitiateBtcSend<'info> {
    /// Per-request account so the UI can poll without touching Causeway.
    #[account(
        init,
        payer = user,
        space = 8 + TenantRequest::INIT_SPACE,
        seeds = [TENANT_REQUEST_SEED, user.key().as_ref(), &request_id],
        bump,
    )]
    pub tenant_request: Account<'info, TenantRequest>,

    /// CHECK: passed through to Causeway. Causeway validates it.
    #[account(mut)]
    pub signing_request: AccountInfo<'info>,

    /// CHECK: passed through; Causeway loads as `Account<Vault>`.
    pub vault: AccountInfo<'info>,

    /// CHECK: this program's own ID (passed as a read-only account so the
    /// PDA-derivation check on the Causeway side gets a consistent
    /// identity). Causeway requires `tenant_program.executable == true`.
    pub tenant_program: AccountInfo<'info>,

    /// Tenant authority PDA — signs the inner CPI via `invoke_signed`.
    /// CHECK: derivation verified explicitly in the handler.
    pub tenant_authority_pda: AccountInfo<'info>,

    #[account(mut)]
    pub user: Signer<'info>,

    pub causeway_program: Program<'info, Causeway>,
    pub system_program: Program<'info, System>,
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

    #[test]
    fn tenant_request_pda_is_per_user_per_request_id() {
        let user_a = Pubkey::new_from_array([1u8; 32]);
        let user_b = Pubkey::new_from_array([2u8; 32]);
        let req_id = [0xCDu8; 32];
        let (pda_a, _) = TenantRequest::derive_pda(&user_a, &req_id);
        let (pda_b, _) = TenantRequest::derive_pda(&user_b, &req_id);
        assert_ne!(pda_a, pda_b, "different users → different request PDAs");

        let (pda_a2, _) = TenantRequest::derive_pda(&user_a, &[0x00u8; 32]);
        assert_ne!(pda_a, pda_a2, "different request_id → different PDA");
    }
}
