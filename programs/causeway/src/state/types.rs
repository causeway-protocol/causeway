//! Shared on-chain enum types used across accounts and instructions.
//!
//! See `causeway-protocol-v2.md` §7.1 for the canonical definitions.

use anchor_lang::prelude::*;

/// Asset identifier. Discriminant byte is used in PDA seeds and the canonical
/// derivation-path tweak (spec §6.2, §7.1).
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum AssetId {
    Btc = 0,
    Eth = 1,
    ZecT = 2,
    Sapling = 3,
    Orchard = 4,
}

impl AssetId {
    /// Canonical single-byte representation used in PDA seeds and tweak inputs.
    pub fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Vault lifecycle status. Transitions are enforced by `pause_vault`,
/// `unpause_vault`, `begin_rotation`, and `finalize_rotation` (spec §7.6).
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum VaultStatus {
    Active = 0,
    Rotating = 1,
    Paused = 2,
}

/// Off-chain derivation mode (spec §6.3). BTC is locked to `PathAStateless`;
/// ECDSA assets pick A/B/C at the M1.1 gate.
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum DerivationMode {
    /// Path A — single library tweak; works for FROST and (pending audit) CGGMP21.
    PathAStateless = 0,
    /// Path B — per-(tenant, derivation-path) DKG recorded in `DerivedKeyRegistry`.
    PathBPerPathRegistry = 1,
    /// Path C — per-tenant DKG; one registered key per tenant.
    PathCPerTenantRegistry = 2,
}

/// Why a vault is in `Paused` state. `RotationFinalized` is permanent; the
/// other two reasons can be lifted via `unpause_vault` (spec §7.6).
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum PauseReason {
    EmergencyPause = 0,
    GovernanceHalt = 1,
    RotationFinalized = 2,
}

/// Lifecycle of a `SigningRequest` (spec §7.1).
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum RequestStatus {
    Pending = 0,
    Completed = 1,
    Failed = 2,
}

/// Per-asset sighash discriminator used in I8 compatibility checks.
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum SighashKind {
    BtcTaprootKeySpend = 0,
    BtcSegwitV0 = 1,
    EthLegacy = 2,
    EthEip1559 = 3,
    ZecTransparentZip244 = 4,
    SaplingSpendAuth = 5,
    OrchardSpendAuth = 6,
}

/// Wire format of the final aggregated signature stored on-chain.
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum SignatureFormat {
    /// 64-byte BIP-340 Schnorr (BTC Taproot key-spend).
    Schnorr64 = 0,
    /// DER-encoded ECDSA, 70-72 bytes (ZEC-T).
    EcdsaDer = 1,
    /// 65-byte recoverable ECDSA `r || s || v` (ETH).
    EcdsaRecoverable65 = 2,
    /// 64-byte FROST-RedJubjub Schnorr (Sapling spend-auth).
    /// Inherently canonical: `s` is pinned by the signing equation,
    /// `R` must be a non-identity point in the prime-order subgroup;
    /// canonicality + length checks are sufficient on-chain.
    RedJubjub64 = 3,
    /// 64-byte FROST-RedPallas Schnorr (Orchard spend-auth).
    RedPallas64 = 4,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sighash_kind_discriminants_pinned_for_wire_compat() {
        // CLI side encodes these as raw bytes via Borsh; if a
        // refactor renumbers them, every off-chain client breaks
        // silently. Pin them explicitly so the diff catches it.
        assert_eq!(SighashKind::BtcTaprootKeySpend as u8, 0);
        assert_eq!(SighashKind::BtcSegwitV0 as u8, 1);
        assert_eq!(SighashKind::EthLegacy as u8, 2);
        assert_eq!(SighashKind::EthEip1559 as u8, 3);
        assert_eq!(SighashKind::ZecTransparentZip244 as u8, 4);
        assert_eq!(SighashKind::SaplingSpendAuth as u8, 5);
        assert_eq!(SighashKind::OrchardSpendAuth as u8, 6);
    }

    #[test]
    fn signature_format_discriminants_pinned_for_wire_compat() {
        assert_eq!(SignatureFormat::Schnorr64 as u8, 0);
        assert_eq!(SignatureFormat::EcdsaDer as u8, 1);
        assert_eq!(SignatureFormat::EcdsaRecoverable65 as u8, 2);
        assert_eq!(SignatureFormat::RedJubjub64 as u8, 3);
        assert_eq!(SignatureFormat::RedPallas64 as u8, 4);
    }

    #[test]
    fn asset_id_discriminants_pinned_for_wire_compat() {
        assert_eq!(AssetId::Btc as u8, 0);
        assert_eq!(AssetId::Eth as u8, 1);
        assert_eq!(AssetId::ZecT as u8, 2);
        assert_eq!(AssetId::Sapling as u8, 3);
        assert_eq!(AssetId::Orchard as u8, 4);
    }
}
