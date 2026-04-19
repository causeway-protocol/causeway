//! In-process FROST signing rounds (commit + sign + aggregate).
//!
//! Split into discrete phases so the coordinator's gRPC flow can shuttle
//! commitments and signature shares between operators round-by-round. The
//! one-shot `sign_in_process` helper is kept for tests.
//!
//! Reference: RFC 9591 (FROST) + Taproot output-key spending (BIP-341).

use std::collections::BTreeMap;

use frost_secp256k1_tr as frost;
use frost::round1;
use frost::round2;
use frost::Identifier;
use rand::rngs::OsRng;
use thiserror::Error;

/// Output of a per-participant round-1 commit.
pub struct Round1Output {
    pub identifier: Identifier,
    pub nonces: round1::SigningNonces,
    pub commitment: round1::SigningCommitments,
}

/// Run round-1 (commit) for a single participant. Each operator does this
/// locally with its KeyPackage and gossips `commitment` to the coordinator.
/// `nonces` is the secret half — never leaves the operator.
pub fn run_round1(key_package: &frost::keys::KeyPackage) -> Round1Output {
    let mut rng = OsRng;
    let (nonces, commitment) = round1::commit(key_package.signing_share(), &mut rng);
    Round1Output {
        identifier: *key_package.identifier(),
        nonces,
        commitment,
    }
}

/// Build a SigningPackage from a coordinator-collected commitment set
/// plus the message bytes. Each operator must rebuild the SAME
/// SigningPackage from the same inputs before running round-2.
pub fn build_signing_package(
    commitments: BTreeMap<Identifier, round1::SigningCommitments>,
    message: &[u8],
) -> frost::SigningPackage {
    frost::SigningPackage::new(commitments, message)
}

/// Run round-2 (sign) for a single participant. Returns the participant's
/// signature share, which the coordinator collects from `k_sig` operators.
pub fn run_round2(
    signing_package: &frost::SigningPackage,
    nonces: &round1::SigningNonces,
    key_package: &frost::keys::KeyPackage,
) -> Result<round2::SignatureShare, SignError> {
    let share = round2::sign(signing_package, nonces, key_package)?;
    Ok(share)
}

/// Round-2 sign with the BIP-341 TapTweak applied. `merkle_root` is the
/// Taproot merkle root for script-path spending, or `None` for the
/// standard key-spend output. Returns the participant's tweaked share.
pub fn run_round2_with_taptweak(
    signing_package: &frost::SigningPackage,
    nonces: &round1::SigningNonces,
    key_package: &frost::keys::KeyPackage,
    merkle_root: Option<&[u8]>,
) -> Result<round2::SignatureShare, SignError> {
    let share = round2::sign_with_tweak(signing_package, nonces, key_package, merkle_root)?;
    Ok(share)
}

/// Aggregate `k_sig` signature shares into a single 64-byte BIP-340
/// Schnorr signature. The coordinator runs this; any party can — the
/// aggregation only consumes public material.
///
/// **Byzantine identification:** if a participant's share is invalid (e.g.
/// the wrong scalar), `frost::aggregate` reports the failing identifier.
/// Callers map that back to an operator index via the bitmask.
pub fn aggregate_shares(
    signing_package: &frost::SigningPackage,
    shares: &BTreeMap<Identifier, round2::SignatureShare>,
    public_key_package: &frost::keys::PublicKeyPackage,
) -> Result<frost::Signature, SignError> {
    let signature = frost::aggregate(signing_package, shares, public_key_package)?;
    Ok(signature)
}

/// Aggregate with the BIP-341 TapTweak applied. The resulting 64-byte
/// BIP-340 signature verifies under the *tweaked* output key
/// `Q = P + TaggedHash("TapTweak", x_only(P) || merkle_root) · G`.
pub fn aggregate_shares_with_taptweak(
    signing_package: &frost::SigningPackage,
    shares: &BTreeMap<Identifier, round2::SignatureShare>,
    public_key_package: &frost::keys::PublicKeyPackage,
    merkle_root: Option<&[u8]>,
) -> Result<frost::Signature, SignError> {
    let signature =
        frost::aggregate_with_tweak(signing_package, shares, public_key_package, merkle_root)?;
    Ok(signature)
}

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
