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

use crate::auth::require_governance;
use crate::errors::CausewayError;
use crate::events::VaultInitialized;
use crate::sig_verification::is_valid_compressed_secp256k1;
use crate::state::{
    AssetId, DerivationMode, PauseReason, ProtocolConfig, Vault, VaultStatus,
    PROTOCOL_CONFIG_SEED, VAULT_LEN, VAULT_SEED,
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

    /// For `epoch >= 2`: the `(asset, epoch - 1)` Vault. Verified inside the
    /// handler against I9 (must be Paused). For `epoch == 1` this account is
    /// unused; callers may pass any account that deserialises as a Vault but
    /// the handler skips reading it.
    pub prior_vault: Option<Account<'info, Vault>>,

    /// Governance authority — must match `protocol_config.governance_authority`.
    /// Verified inside the handler so we surface a named error rather than
    /// anchor's generic constraint failure.
    pub governance_authority: Signer<'info>,

    #[account(mut)]
    pub payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

/// Snapshot of the prior-epoch vault's mutable lifecycle state. Pulled out so
/// the validation predicate is unit-testable without spinning up an Account.
#[derive(Clone, Copy, Debug)]
pub struct PriorVaultSnapshot {
    pub asset: AssetId,
    pub epoch: u32,
    pub status: VaultStatus,
    pub paused_reason: Option<PauseReason>,
}

/// Pure-logic validation of the `initialize_vault` arguments. Lives here so
/// the same code path is exercised by unit tests *and* by the on-chain
/// handler. Returning `Result` lets us preserve the named error variants
/// surfaced via `require!`.
pub fn validate_init_params(
    asset: AssetId,
    epoch: u32,
    threshold_pubkey: &[u8; 33],
    operator_set: &[Pubkey; 7],
    k_sig: u8,
    n_op: u8,
    derivation_mode: DerivationMode,
    prior_vault: Option<&PriorVaultSnapshot>,
) -> Result<()> {
    require!(
        k_sig == M1_K_SIG && n_op == M1_N_OP,
        CausewayError::InvalidThresholdParameters
    );
    require!(
        all_pairwise_distinct(operator_set),
        CausewayError::OperatorPubkeyDuplicate
    );
    match asset {
        AssetId::Btc | AssetId::Eth | AssetId::ZecT => {
            // Transparent assets use compressed secp256k1 (33 bytes,
            // tag 0x02/0x03, x < p).
            require!(
                is_valid_compressed_secp256k1(threshold_pubkey),
                CausewayError::InvalidThresholdPubkey
            );
        }
        AssetId::Sapling | AssetId::Orchard => {
            // FROST-RedJubjub (Sapling) and FROST-RedPallas (Orchard)
            // group public keys are 32-byte Jubjub/Pallas points. The
            // on-chain Vault buffer is 33 bytes for layout uniformity
            // with the transparent assets; the leading byte is a
            // protocol-reserved tag we pin to 0x00 so future variants
            // can multiplex if needed. Bytes [1..33] are the FROST
            // group public key serialization. The on-chain program
            // never interprets these bytes — they're hashed into the
            // round_id and stored in the SigningRequest. Subgroup
            // membership is enforced off-chain by the dealer ceremony
            // and is re-checked by every operator when they load
            // their share file.
            require!(
                threshold_pubkey[0] == 0x00,
                CausewayError::InvalidThresholdPubkey
            );
        }
    }
    if asset == AssetId::Btc {
        require!(
            derivation_mode == DerivationMode::PathAStateless,
            CausewayError::BtcRequiresPathA
        );
    }
    if epoch >= 2 {
        let prior = prior_vault.ok_or(CausewayError::PriorEpochVaultMissing)?;
        require!(
            prior.asset == asset && prior.epoch == epoch - 1,
            CausewayError::PriorEpochVaultMissing
        );
        require!(
            prior.status == VaultStatus::Paused,
            CausewayError::PriorEpochVaultNotPaused
        );
        require!(
            prior.paused_reason == Some(PauseReason::RotationFinalized),
            CausewayError::PriorEpochVaultNotPaused
        );
    }
    Ok(())
}

pub fn handler(
    ctx: Context<InitializeVault>,
    asset: AssetId,
    epoch: u32,
    threshold_pubkey: [u8; 33],
    operator_set: [Pubkey; 7],
    k_sig: u8,
    n_op: u8,
    derivation_mode: DerivationMode,
) -> Result<()> {
    require_governance(&ctx.accounts.protocol_config, &ctx.accounts.governance_authority)?;

    let prior_snapshot = ctx.accounts.prior_vault.as_ref().map(|v| PriorVaultSnapshot {
        asset: v.asset,
        epoch: v.epoch,
        status: v.status,
        paused_reason: v.paused_reason,
    });

    validate_init_params(
        asset,
        epoch,
        &threshold_pubkey,
        &operator_set,
        k_sig,
        n_op,
        derivation_mode,
        prior_snapshot.as_ref(),
    )?;

    let vault_pda = ctx.accounts.vault.key();
    let vault = &mut ctx.accounts.vault;
    vault.bump = ctx.bumps.vault;
    vault.asset = asset;
    vault.epoch = epoch;
    vault.threshold_pubkey = threshold_pubkey;
    vault.operator_set = operator_set;
    vault.k_sig = k_sig;
    vault.n_op = n_op;
    vault.derivation_mode = derivation_mode;
    vault.status = crate::state::VaultStatus::Active;
    vault.paused_reason = None;
    vault.rotation_drain_commit = None;
    vault.created_at = Clock::get()?.unix_timestamp;

    emit!(VaultInitialized {
        vault: vault_pda,
        asset,
        epoch,
        threshold_pubkey,
        operator_set,
        derivation_mode,
        created_at: vault.created_at,
    });

    Ok(())
}

/// O(n²) check is fine for n=5 and avoids any allocation on-chain.
fn all_pairwise_distinct(set: &[Pubkey; 7]) -> bool {
    for i in 0..set.len() {
        for j in (i + 1)..set.len() {
            if set[i] == set[j] {
                return false;
            }
        }
    }
    true
}
