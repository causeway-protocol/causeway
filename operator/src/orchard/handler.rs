//! Orchard asset handler. Mirrors `sapling::handler` against the
//! FROST-RedPallas ciphersuite.

use causeway_reddsa::{orchard, orchard_share::OrchardShareFile};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::Mutex;

use super::round::{RoundError, RoundState};

#[derive(Debug, Error)]
pub enum OrchardHandlerError {
    #[error("share serialization: {0}")]
    Share(#[from] causeway_reddsa::share::ShareSerializationError),
    #[error("round: {0}")]
    Round(#[from] RoundError),
    #[error("share file not loaded — operator was not bootstrapped for orchard")]
    NotLoaded,
}

/// Single-vault Orchard handler. Construct via
/// `OrchardHandler::from_share_file` (loads from disk) or
/// `OrchardHandler::from_packages` (for tests / in-process bootstrap).
/// Thread-safe across the gRPC server's tokio runtime.
pub struct OrchardHandler {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    identifier: orchard::Identifier,
    key_package: orchard::KeyPackage,
    pubkey_package: orchard::PublicKeyPackage,
    /// Active rounds keyed by round_id. Same TTL+cleanup story as
    /// the BTC + Sapling round drivers.
    rounds: std::collections::HashMap<[u8; 32], RoundState>,
}

impl OrchardHandler {
    pub fn from_packages(
        identifier: orchard::Identifier,
        key_package: orchard::KeyPackage,
        pubkey_package: orchard::PublicKeyPackage,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                identifier,
                key_package,
                pubkey_package,
                rounds: std::collections::HashMap::new(),
            })),
        }
    }

    pub fn from_share_file(file: OrchardShareFile) -> Result<Self, OrchardHandlerError> {
        let (identifier, key_package, pubkey_package) = file.into_packages()?;
        Ok(Self::from_packages(identifier, key_package, pubkey_package))
    }

    pub async fn identifier(&self) -> orchard::Identifier {
        self.inner.lock().await.identifier
    }

    pub async fn pubkey_package(&self) -> orchard::PublicKeyPackage {
        self.inner.lock().await.pubkey_package.clone()
    }

    pub async fn group_pubkey_bytes(&self) -> [u8; 32] {
        let inner = self.inner.lock().await;
        let v = inner.pubkey_package.group_public().serialize();
        let mut out = [0u8; 32];
        out.copy_from_slice(v.as_slice());
        out
    }

    /// Drive round 1: produce a commitment for `round_id`. Persists
    /// the matching nonce; dropped at round-2 time.
    pub async fn round1_commit<R>(
        &self,
        round_id: [u8; 32],
        rng: &mut R,
    ) -> Result<orchard::SigningCommitments, OrchardHandlerError>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
    {
        let mut inner = self.inner.lock().await;
        let secret_share = inner.key_package.secret_share();
        let (nonce, commitment) = orchard::round1_commit(secret_share, rng);
        inner.rounds.insert(round_id, RoundState { nonce: Some(nonce) });
        Ok(commitment)
    }

    /// Drive round 2 for `round_id`: takes the SigningPackage assembled
    /// by the coordinator + the rerandomizer point, returns this
    /// operator's SignatureShare.
    pub async fn round2_sign(
        &self,
        round_id: [u8; 32],
        signing_package: &orchard::SigningPackage,
        randomizer_point: &<<reddsa::frost::redpallas::PallasBlake2b512 as
            frost_rerandomized::frost_core::Ciphersuite>::Group
            as frost_rerandomized::frost_core::Group>::Element,
    ) -> Result<orchard::SignatureShare, OrchardHandlerError> {
        let mut inner = self.inner.lock().await;
        let state = inner
            .rounds
            .get_mut(&round_id)
            .ok_or(RoundError::NoSuchRound)?;
        let nonce = state
            .nonce
            .take()
            .ok_or(RoundError::NonceAlreadyConsumed)?;
        let kp = &inner.key_package;
        let share = orchard::round2_sign(signing_package, &nonce, kp, randomizer_point)
            .map_err(|e| RoundError::Frost(format!("round2 sign: {e}")))?;
        Ok(share)
    }
}
