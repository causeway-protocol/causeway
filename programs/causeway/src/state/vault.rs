//! `Vault` account (spec §7.1).
//!
//! One Vault per `(asset, epoch)`. PDA seeds:
//! `["causeway:vault:v1", &[asset_id_byte], &epoch.to_le_bytes()]`.
//!
//! The Vault binds:
//! * the asset and epoch identity,
//! * the threshold-key public point produced by the DKG ceremony,
//! * the five operators that hold shares for this epoch,
//! * the threshold parameters (M1 freeze: k_sig=3, n_op=5),
//! * lifecycle state and an optional rotation-drain commitment.

use anchor_lang::prelude::*;

use super::{AssetId, DerivationMode, PauseReason, VaultStatus};

pub const VAULT_SEED: &[u8] = b"causeway:vault:v1";

/// Operator-set size for the M1 freeze. Hard-coded; M5+ relaxes this.
///
/// 5-of-7: tolerates 2 simultaneously-offline operators while still
/// requiring 5 honest signatures, and tolerates a single byzantine
/// operator without loss of safety.
pub const N_OP: usize = 7;

/// Set when governance calls `begin_rotation`. The next-epoch vault must be
/// initialized before the drain transaction is signed against the rotating
/// vault (spec §7.6).
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, Debug)]
pub struct RotationDrainCommit {
    /// `vault.epoch + 1` — sanity-checked by `begin_rotation`.
    pub next_epoch: u32,
    /// Hash of the destination address that the drain transaction must
    /// pay out to. Format is asset-specific; SHA-256 of the raw address bytes.
    pub destination_address_hash: [u8; 32],
    /// Solana program that is the *only* permitted tenant for the drain
    /// signing request. Validated in `request_signing` via the I3 PDA check.
    pub rotation_drain_authority: Pubkey,
}

#[account]
#[derive(InitSpace)]
pub struct Vault {
    pub bump: u8,
    pub asset: AssetId,
    pub epoch: u32,
    /// 33-byte compressed secp256k1 point. Validated at `initialize_vault`.
    /// For BTC vaults this is the FROST verifying key. For ETH vaults
    /// this is the cait-sith ECDSA threshold pubkey.
    pub threshold_pubkey: [u8; 33],
    /// Per-operator identity pubkeys used in the per-asset attestation
    /// path. BTC: 32-byte Ed25519 verifying keys for the
    /// `ed25519_program` sysvar walk. ETH: 20-byte EIP-55 addresses
    /// padded to 32 bytes (low 20 bytes hold the address, upper 12
    /// are zero) for the `secp256k1_program` sysvar walk. ZEC-T
    /// reuses the BTC convention.
    pub operator_set: [Pubkey; N_OP],
    pub k_sig: u8,
    pub n_op: u8,
    pub derivation_mode: DerivationMode,
    pub status: VaultStatus,
    pub paused_reason: Option<PauseReason>,
    pub rotation_drain_commit: Option<RotationDrainCommit>,
    pub created_at: i64,
}

impl Vault {
    /// Read the ETH address at operator slot `idx` (returns the 20-byte
    /// prefix of `operator_set[idx]`). Only meaningful when
    /// `self.asset == AssetId::Eth`.
    pub fn eth_operator_address(&self, idx: usize) -> [u8; 20] {
        let bytes = self.operator_set[idx].to_bytes();
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes[..20]);
        out
    }
}
