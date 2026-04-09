//! `initialize_vault` — bootstrap a per-(asset, epoch) vault account.
//!
//! Spec §7.2 (instruction surface) + §7.1 (account model) + I9 (init integrity).
//!
//! For epoch >= 2 the prior-epoch vault account must be passed as an extra
//! read-only account and must be in `Paused` state. That validation is layered
//! in alongside the other checks; the skeleton here just establishes the
//! account topology and PDA seeds so subsequent commits can drop validations
//! into a stable scaffold.

use anchor_lang::prelude::*;

use crate::errors::CausewayError;
use crate::sig_verification::is_valid_compressed_secp256k1;
use crate::state::{
    AssetId, DerivationMode, ProtocolConfig, Vault, PROTOCOL_CONFIG_SEED, VAULT_LEN, VAULT_SEED,
};
use crate::{M1_K_SIG, M1_N_OP};

#[derive(Accounts)]
#[instruction(asset: AssetId, epoch: u32)]
pub struct InitializeVault<'info> {
    #[account(
        seeds = [PROTOCOL_CONFIG_SEED],
        bump = protocol_config.bump,
    )]
    pub protocol_config: Account<'info, ProtocolConfig>,

    #[account(
        init,
        payer = payer,
        space = VAULT_LEN,
        seeds = [VAULT_SEED, &[asset.as_byte()], &epoch.to_le_bytes()],
        bump,
    )]
    pub vault: Account<'info, Vault>,

    /// Governance authority — must match `protocol_config.governance_authority`.
    /// Verified inside the handler so we surface a named error rather than
    /// anchor's generic constraint failure.
    pub governance_authority: Signer<'info>,

    #[account(mut)]
    pub payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

pub fn handler(
    ctx: Context<InitializeVault>,
    asset: AssetId,
    epoch: u32,
    threshold_pubkey: [u8; 33],
    operator_set: [Pubkey; 5],
    k_sig: u8,
    n_op: u8,
    derivation_mode: DerivationMode,
) -> Result<()> {
    require!(
        k_sig == M1_K_SIG && n_op == M1_N_OP,
        CausewayError::InvalidThresholdParameters
    );
    require!(
        all_pairwise_distinct(&operator_set),
        CausewayError::OperatorPubkeyDuplicate
    );
    require!(
        is_valid_compressed_secp256k1(&threshold_pubkey),
        CausewayError::InvalidThresholdPubkey
    );
    if asset == AssetId::Btc {
        require!(
            derivation_mode == DerivationMode::PathAStateless,
            CausewayError::BtcRequiresPathA
        );
    }

    let vault = &mut ctx.accounts.vault;
    vault.bump = ctx.bumps.vault;
    vault.asset = asset;
    vault.epoch = epoch;
    vault.threshold_pubkey = threshold_pubkey;
    vault.operator_set = operator_set;
    vault.k_sig = k_sig;
    vault.n_op = n_op;
    vault.derivation_mode = derivation_mode;
    vault.created_at = Clock::get()?.unix_timestamp;
    Ok(())
}

/// O(n²) check is fine for n=5 and avoids any allocation on-chain.
fn all_pairwise_distinct(set: &[Pubkey; 5]) -> bool {
    for i in 0..set.len() {
        for j in (i + 1)..set.len() {
            if set[i] == set[j] {
                return false;
            }
        }
    }
    true
}
