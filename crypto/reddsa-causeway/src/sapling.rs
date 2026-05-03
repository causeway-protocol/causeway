//! Sapling (FROST-RedJubjub) module.
//!
//! Re-exports the canonical `reddsa::frost::redjubjub` types under
//! consistent names so callers don't have to depend on `reddsa` and
//! `frost-rerandomized` directly. Wraps round1::commit / round2::sign
//! / aggregate in higher-level helpers that match Causeway's
//! operator-side round driver shape (`operator/src/round.rs` for BTC).

use frost_rerandomized::frost_core::{Ciphersuite, Group};
use frost_rerandomized::RandomizedParams;
use reddsa::frost::redjubjub::{self as frost_jub, JubjubBlake2b512};
use reddsa::sapling;

use crate::ciphersuite::ReddsaPool;

/// Marker for the Sapling pool.
pub struct Sapling;

impl ReddsaPool for Sapling {
    type C = JubjubBlake2b512;
    const LABEL: &'static str = "sapling";
}

// ---- type aliases (so callers can import once and not double-import
// from `reddsa` + `frost-rerandomized`) ----

pub type Identifier = frost_jub::Identifier;
pub type KeyPackage = frost_jub::keys::KeyPackage;
pub type SecretShare = frost_jub::keys::SecretShare;
pub type PublicKeyPackage = frost_jub::keys::PublicKeyPackage;
pub type SigningNonces = frost_jub::round1::SigningNonces;
pub type SigningCommitments = frost_jub::round1::SigningCommitments;
pub type SigningPackage = frost_jub::SigningPackage;
pub type SignatureShare = frost_jub::round2::SignatureShare;
pub type Signature = frost_jub::Signature;

/// Per-spend rerandomized parameters. The coordinator picks `α` per
/// spend (per ZIP-244 spend-auth) and distributes it to the
/// participating operators alongside the SigningPackage.
pub type RerandomizedParams = RandomizedParams<JubjubBlake2b512>;

/// Round 1: per-operator commitment. Drives off the operator's
/// stored `SigningShare` (extracted from its `KeyPackage`).
pub fn round1_commit<R: rand_core::CryptoRng + rand_core::RngCore>(
    secret_share: &frost_rerandomized::frost_core::frost::keys::SigningShare<JubjubBlake2b512>,
    rng: &mut R,
) -> (SigningNonces, SigningCommitments) {
    frost_jub::round1::commit(secret_share, rng)
}

/// Round 2: produce a per-operator SignatureShare. The
/// `randomizer_point` comes from `RerandomizedParams::randomizer_point()`
/// which the coordinator distributes alongside the SigningPackage.
pub fn round2_sign(
    signing_package: &SigningPackage,
    nonce: &SigningNonces,
    key_package: &KeyPackage,
    randomizer_point: &<<JubjubBlake2b512 as Ciphersuite>::Group as Group>::Element,
) -> Result<SignatureShare, frost_jub::Error> {
    frost_jub::round2::sign(signing_package, nonce, key_package, randomizer_point)
}

/// Aggregate `t` signature shares into the final 64-byte
/// FROST-RedJubjub Schnorr signature.
pub fn aggregate(
    signing_package: &SigningPackage,
    signature_shares: &std::collections::HashMap<Identifier, SignatureShare>,
    pubkey_package: &PublicKeyPackage,
    randomized_params: &RerandomizedParams,
) -> Result<Signature, frost_jub::Error> {
    frost_jub::aggregate(signing_package, signature_shares, pubkey_package, randomized_params)
}

/// Verify the aggregated signature against the rerandomized verifying
/// key as a Sapling spend-auth signature. Mirrors what zcashd /
/// zebrad will run during consensus.
pub fn verify_as_sapling_spend_auth(
    rk_bytes: [u8; 32],
    sig_bytes: [u8; 64],
    message: &[u8],
) -> Result<(), reddsa::Error> {
    let rk = reddsa::VerificationKey::<sapling::SpendAuth>::try_from(
        reddsa::VerificationKeyBytes::<sapling::SpendAuth>::from(rk_bytes),
    )?;
    let sig = reddsa::Signature::<sapling::SpendAuth>::from(sig_bytes);
    rk.verify(message, &sig)
}
