//! Process-wide signing state for an operator.
//!
//! Holds the long-lived FROST KeyPackage / PublicKeyPackage loaded from
//! the share-store at startup, the operator's Ed25519 identity key, and
//! the in-flight per-round nonce material keyed by `round_id`.
//!
//! Nonces never touch disk. Timed-out or aborted rounds drop their
//! entry from the in-memory map; completed rounds keep the cached
//! attestation in the transcript store for replay.

use std::collections::HashMap;
use std::sync::Arc;

use causeway_frost_btc::frost;
use ed25519_dalek::SigningKey;
use tokio::sync::Mutex;

/// Per-round nonce material, held in memory only.
pub struct RoundNonces {
    pub nonces: frost::round1::SigningNonces,
    pub commitment: frost::round1::SigningCommitments,
    /// The Causeway-tweaked `KeyPackage` used for this round's
    /// commitment + signing. We can't recompute it later because the
    /// nonces are bound to the tweaked secret share.
    pub tweaked_key_package: frost::keys::KeyPackage,
}

/// Mapping of `participant_index` (1..=7) to the operator's
/// peers' identity bs58-encoded gRPC URLs. Filled at startup from
/// `CAUSEWAY_OPERATOR_PEERS` (a comma-separated list of `<index>=<url>`
/// pairs), used by the round-1 commitment broadcast.
pub type PeerEndpoints = HashMap<u16, String>;

/// Long-lived per-operator signing state.
pub struct SigningState {
    /// This operator's FROST share (encrypted at rest via `share_db`,
    /// loaded once at startup and held in memory thereafter).
    pub key_package: frost::keys::KeyPackage,
    /// Public key package — same across all operators of an epoch.
    pub public_key_package: frost::keys::PublicKeyPackage,
    /// Operator's 1..=7 index in the M1 freeze.
    pub participant_index: u16,
    /// Ed25519 identity key for attestation signatures.
    pub identity: SigningKey,
    /// In-flight round nonces. Only populated for rounds where this
    /// operator has produced (or will produce) a round-1 commitment.
    pub nonces_by_round: Arc<Mutex<HashMap<[u8; 32], RoundNonces>>>,
}

impl SigningState {
    pub fn new(
        key_package: frost::keys::KeyPackage,
        public_key_package: frost::keys::PublicKeyPackage,
        participant_index: u16,
        identity: SigningKey,
    ) -> Self {
        Self {
            key_package,
            public_key_package,
            participant_index,
            identity,
            nonces_by_round: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// FROST `Identifier` for a 1..=7 participant index. Every call site in
/// the daemon converts the same way; centralised here for consistency.
pub fn identifier_for(participant_index: u16) -> Result<frost::Identifier, frost::Error> {
    frost::Identifier::try_from(participant_index)
}
