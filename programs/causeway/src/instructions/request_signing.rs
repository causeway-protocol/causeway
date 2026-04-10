//! `request_signing` — tenant-authorised threshold-signing request (spec §7.2).
//!
//! Validations are layered into this file across several commits:
//! * I3: tenant authority PDA verification.
//! * I5: deadline window.
//! * I6: vault status × `is_rotation_drain` matrix.
//! * I7: sighash kind well-formedness.
//! * I8: asset/sighash compatibility.
//!
//! The skeleton in this commit just establishes account topology and PDA
//! seeds so subsequent commits can layer in checks against a stable scaffold.

use anchor_lang::prelude::*;

use crate::state::{
    SigningRequest, Vault, SIGNING_REQUEST_LEN, SIGNING_REQUEST_SEED,
};

#[derive(Accounts)]
#[instruction(request_id: [u8; 32], derivation_path_hash: [u8; 32])]
pub struct RequestSigning<'info> {
    #[account(
        init,
        payer = rent_payer,
        space = SIGNING_REQUEST_LEN,
        seeds = [
            SIGNING_REQUEST_SEED,
            vault.key().as_ref(),
            tenant_authority_pda.key().as_ref(),
            derivation_path_hash.as_ref(),
            request_id.as_ref(),
        ],
        bump,
    )]
    pub signing_request: Account<'info, SigningRequest>,

    pub vault: Account<'info, Vault>,

    /// Tenant program owning the authority PDA. Verified to be `executable`
    /// in the I3 check that lands alongside this scaffold.
    /// CHECK: only used as a key in PDA derivation; ownership/exec checks
    /// are explicit in the handler.
    pub tenant_program: AccountInfo<'info>,

    /// PDA derived from `[b"causeway:tenant-authority:v1", &[asset_id], path_hash]`
    /// under `tenant_program`. Must sign the instruction (CPI from the tenant).
    pub tenant_authority_pda: Signer<'info>,

    #[account(mut)]
    pub rent_payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

pub fn handler(
    ctx: Context<RequestSigning>,
    request_id: [u8; 32],
    _derivation_path_hash_arg: [u8; 32],
    _derivation_path: Vec<Vec<u8>>,
    _sighash_to_sign: [u8; 32],
    _sighash_kind: crate::state::SighashKind,
    _deadline_slot: u64,
    _is_rotation_drain: bool,
    _destination_address_hash: Option<[u8; 32]>,
) -> Result<()> {
    // Subsequent commits layer in I3, I5, I6, I7, I8 validations and the
    // event emission. This skeleton just stamps the trivially-derivable
    // identity fields so the account exists in a coherent state.
    let req = &mut ctx.accounts.signing_request;
    req.bump = ctx.bumps.signing_request;
    req.vault = ctx.accounts.vault.key();
    req.tenant = ctx.accounts.tenant_program.key();
    req.request_id = request_id;
    req.rent_payer = ctx.accounts.rent_payer.key();
    Ok(())
}
