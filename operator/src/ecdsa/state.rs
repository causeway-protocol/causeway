//! Long-lived per-operator state for ECDSA threshold signing.
//!
//! Loaded once at daemon boot from on-disk share files; held for the
//! lifetime of the process. Each signing session does NOT mutate this
//! struct — it reads the share, applies the per-(tenant, path)
//! Causeway tweak in memory, and feeds the tweaked KeyPackage into a
//! cait-sith Protocol instance whose lifetime is the session.
//!
//! Identity Ed25519 key is reused from the BTC stack (same operator,
//! same identity). The secp256k1 ETH identity that produces the
//! per-operator ETH address used in the on-chain operator_set is a
//! SEPARATE secret derived deterministically from the Ed25519 secret
//! at bootstrap time — see `bootstrap.rs` (Day 1, later commit).

use cait_sith::KeygenOutput;
use ed25519_dalek::SigningKey;
use k256::{Secp256k1, SecretKey};
use std::sync::Arc;

/// Per-operator long-lived ECDSA state.
pub struct EcdsaState {
    /// FROST-style threshold share, but for ECDSA. `private_share`
    /// is the operator's piece of the polynomial; `public_key` is the
    /// vault's untweaked verifying key (compressed → 33 bytes via
    /// `to_encoded_point(true)`).
    pub key_package: KeygenOutput<Secp256k1>,

    /// 1-based participant index within the threshold (1..=n_op).
    /// Used to construct cait-sith Participant identifiers.
    pub participant_index: u16,

    /// Same Ed25519 identity as the BTC stack. Mounted from the same
    /// `CAUSEWAY_OPERATOR_IDENTITY_PATH` file — operators don't run
    /// two identities, just two threshold shares.
    pub identity: Arc<SigningKey>,

    /// Per-operator secp256k1 secret used for the on-chain
    /// `operator_set` ETH address binding. Derived deterministically
    /// from `identity` via HKDF — see `bootstrap.rs`. Held here so
    /// the I4 attestation handler can re-derive the matching ETH
    /// address at signing time (the on-chain handler will check the
    /// vault's stored eth_operator_addresses match what the precompile
    /// sysvar walk sees).
    pub eth_identity_secret: Arc<SecretKey>,
}

/// 20-byte Ethereum address derived via `keccak256(uncompressed_pubkey)[12..]`.
pub type EthAddress = [u8; 20];
