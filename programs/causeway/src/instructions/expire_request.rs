//! `expire_request` — close a Pending request whose deadline has passed.
//!
//! Permissionless: anyone can invoke. Rent is refunded to the original
//! `rent_payer` recorded at request creation, regardless of caller.

use anchor_lang::prelude::*;

use crate::errors::CausewayError;
use crate::events::RequestExpired;
use crate::state::{RequestStatus, SigningRequest};

#[derive(Accounts)]
pub struct ExpireRequest<'info> {
    /// The request being closed. The `close = rent_payer` directive sends
    /// the rent lamports back to the original payer.
    #[account(
        mut,
        close = rent_payer,
        constraint = signing_request.rent_payer == rent_payer.key()
            @ CausewayError::RentRefundDestinationMismatch,
    )]
    pub signing_request: Account<'info, SigningRequest>,

    /// CHECK: receiver of the refunded rent lamports. Validated to equal
    /// `signing_request.rent_payer` via the constraint above; need not be
    /// a signer (permissionless: anyone can call this instruction).
    #[account(mut)]
    pub rent_payer: AccountInfo<'info>,
}

pub fn handler(ctx: Context<ExpireRequest>) -> Result<()> {
    let req = &ctx.accounts.signing_request;
    require!(
        req.status == RequestStatus::Pending,
        CausewayError::RequestNotPending
    );
    let now = Clock::get()?.slot;
    require!(now > req.deadline_slot, CausewayError::DeadlineNotReached);

    emit!(RequestExpired {
        signing_request: req.key(),
        vault: req.vault,
        tenant: req.tenant,
        derivation_path_hash: req.derivation_path_hash,
        sighash_to_sign: req.sighash_to_sign,
        deadline_slot: req.deadline_slot,
        expired_slot: now,
    });

    // Status flip is observable in the event payload — the account itself
    // is closed by the `close = rent_payer` directive when the handler
    // returns Ok, so the on-chain Failed status is implicit (the account
    // ceases to exist).
    Ok(())
}
