//! Orchard asset handler. Mirrors `sapling::handler` against the
//! FROST-RedPallas ciphersuite.

use causeway_reddsa::orchard;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::Mutex;

use super::round::{RoundError, RoundState};

#[derive(Debug, Error)]
pub enum OrchardHandlerError {
    #[error("round: {0}")]
    Round(#[from] RoundError),
    #[error("share file not loaded — operator was not bootstrapped for orchard")]
    NotLoaded,
}

pub struct OrchardHandler {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    identifier: orchard::Identifier,
    key_package: orchard::KeyPackage,
    pubkey_package: orchard::PublicKeyPackage,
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

    pub async fn group_pubkey_bytes(&self) -> [u8; 32] {
        let inner = self.inner.lock().await;
        let v = inner.pubkey_package.group_public().serialize();
        let mut out = [0u8; 32];
        out.copy_from_slice(v.as_slice());
        out
    }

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
        let _ = inner.identifier;
        Ok(commitment)
    }

    pub async fn round2_sign(
        &self,
        round_id: [u8; 32],
        signing_package: &orchard::SigningPackage,
        randomizer_point: &<<reddsa::frost::redpallas::PallasBlake2b512 as
            frost_rerandomized::frost_core::Ciphersuite>::Group
            as frost_rerandomized::frost_core::Group>::Element,
    ) -> Result<orchard::SignatureShare, OrchardHandlerError> {
        let mut inner = self.inner.lock().await;
        let state = inner.rounds.get_mut(&round_id).ok_or(RoundError::NoSuchRound)?;
        let nonce = state.nonce.take().ok_or(RoundError::NonceAlreadyConsumed)?;
        let kp = &inner.key_package;
        let share = orchard::round2_sign(signing_package, &nonce, kp, randomizer_point)
            .map_err(|e| RoundError::Frost(format!("round2 sign: {e}")))?;
        Ok(share)
    }
}
