//! Sapling asset handler. Per-vault FROST share + round driver.
//!
//! v0.1 sapling shape: single vault per operator daemon (matching
//! BTC). Multi-vault support follows the same path BTC does — keyed
//! by vault PDA in `share_db`.

use causeway_reddsa::{sapling, share::SaplingShareFile};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::Mutex;

use super::round::{RoundError, RoundState};

#[derive(Debug, Error)]
pub enum SaplingHandlerError {
    #[error("share serialization: {0}")]
    Share(#[from] causeway_reddsa::share::ShareSerializationError),
    #[error("round: {0}")]
    Round(#[from] RoundError),
    #[error("share file not loaded — operator was not bootstrapped for sapling")]
    NotLoaded,
}

/// Single-vault Sapling handler. Construct via
/// `SaplingHandler::from_share_file`. Thread-safe across the gRPC
/// server's tokio runtime.
pub struct SaplingHandler {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    identifier: sapling::Identifier,
    key_package: sapling::KeyPackage,
    pubkey_package: sapling::PublicKeyPackage,
    /// Active rounds keyed by round_id. Production has a TTL+cleanup
    /// path identical to the BTC `frost_btc::round` driver.
    rounds: std::collections::HashMap<[u8; 32], RoundState>,
}

impl SaplingHandler {
    pub fn from_share_file(file: SaplingShareFile) -> Result<Self, SaplingHandlerError> {
        let (identifier, key_package, pubkey_package) = file.into_packages()?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                identifier,
                key_package,
                pubkey_package,
                rounds: std::collections::HashMap::new(),
            })),
        })
    }

    pub async fn identifier(&self) -> sapling::Identifier {
        self.inner.lock().await.identifier
    }

    pub async fn group_pubkey_bytes(&self) -> [u8; 32] {
        let inner = self.inner.lock().await;
        let v = inner.pubkey_package.group_public().serialize();
        let mut out = [0u8; 32];
        out.copy_from_slice(v.as_slice());
        out
    }

    pub async fn pubkey_package(&self) -> sapling::PublicKeyPackage {
        self.inner.lock().await.pubkey_package.clone()
    }

    /// Drive round 1: produce a commitment for `round_id`. Persists
    /// the matching nonce; dropped at round-2 time.
    pub async fn round1_commit<R>(
        &self,
        round_id: [u8; 32],
        rng: &mut R,
    ) -> Result<sapling::SigningCommitments, SaplingHandlerError>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
    {
        let mut inner = self.inner.lock().await;
        let secret_share = inner.key_package.secret_share();
        let (nonce, commitment) = sapling::round1_commit(secret_share, rng);
        inner.rounds.insert(
            round_id,
            RoundState {
                nonce: Some(nonce),
            },
        );
        Ok(commitment)
    }

    /// Drive round 2 for `round_id`: takes the SigningPackage assembled
    /// by the coordinator + the rerandomizer point, returns this
    /// operator's SignatureShare.
    pub async fn round2_sign(
        &self,
        round_id: [u8; 32],
        signing_package: &sapling::SigningPackage,
        randomizer_point: &<<reddsa::frost::redjubjub::JubjubBlake2b512 as
            frost_rerandomized::frost_core::Ciphersuite>::Group
            as frost_rerandomized::frost_core::Group>::Element,
    ) -> Result<sapling::SignatureShare, SaplingHandlerError> {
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
        let share = sapling::round2_sign(signing_package, &nonce, kp, randomizer_point)
            .map_err(|e| RoundError::Frost(format!("round2 sign: {e}")))?;
        Ok(share)
    }
}
