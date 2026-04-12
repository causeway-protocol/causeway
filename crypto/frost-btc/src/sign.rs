//! In-process FROST signing round (round-1 commit + round-2 sign + aggregate).
//!
//! The real coordinator-driven flow is in `grpc.rs` (lands later). This
//! version takes a slice of `(KeyPackage, PublicKeyPackage)` and a message
//! and produces a 64-byte BIP-340 Schnorr signature. Used by the DKG
//! integration tests (T-024-C, T-024-D) before the gRPC layer is wired.

use std::collections::BTreeMap;

use frost_secp256k1_tr as frost;
use frost::round1;
use frost::round2;
use frost::Identifier;
use rand::rngs::OsRng;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignError {
    #[error("frost library error: {0}")]
    Frost(String),
    #[error("at least k_sig signers required (got {got}, need {need})")]
    InsufficientSigners { got: usize, need: usize },
}

impl From<frost::Error> for SignError {
    fn from(e: frost::Error) -> Self {
        SignError::Frost(format!("{e:?}"))
    }
}

/// Produce a 64-byte BIP-340 Schnorr signature over `message` using the
/// supplied participant set. `min_signers` validates that we have at least
/// the threshold — fewer participants → InsufficientSigners.
pub fn sign_in_process(
    participants: &[(frost::keys::KeyPackage, frost::keys::PublicKeyPackage)],
    min_signers: u16,
    message: &[u8],
) -> Result<frost::Signature, SignError> {
    if participants.len() < min_signers as usize {
        return Err(SignError::InsufficientSigners {
            got: participants.len(),
            need: min_signers as usize,
        });
    }
    let mut rng = OsRng;

    // Round 1: each participant generates a nonce + commitment pair.
    let mut nonces: BTreeMap<Identifier, round1::SigningNonces> = BTreeMap::new();
    let mut commitments: BTreeMap<Identifier, round1::SigningCommitments> = BTreeMap::new();
    for (key_package, _) in participants {
        let id = *key_package.identifier();
        let (nonce, commitment) = round1::commit(key_package.signing_share(), &mut rng);
        nonces.insert(id, nonce);
        commitments.insert(id, commitment);
    }

    // Build the SigningPackage — coordinator role aggregating round-1.
    let signing_package = frost::SigningPackage::new(commitments, message);

    // Round 2: each participant signs.
    let mut signature_shares: BTreeMap<Identifier, round2::SignatureShare> = BTreeMap::new();
    for (key_package, _) in participants {
        let id = *key_package.identifier();
        let share = round2::sign(&signing_package, &nonces[&id], key_package)?;
        signature_shares.insert(id, share);
    }

    // Aggregate into a single signature using any participant's
    // PublicKeyPackage (they all agree).
    let public_key_package = &participants[0].1;
    let signature = frost::aggregate(&signing_package, &signature_shares, public_key_package)?;
    Ok(signature)
}
