//! Orchard (FROST-RedPallas) module. Mirrors the [`crate::sapling`]
//! module against the RedPallas ciphersuite.
//!
//! Same pipeline shape — round1::commit + round2::sign + aggregate
//! + verify-against-rerandomized-rk — only the underlying group
//! differs (Pasta vs Jubjub).

use frost_rerandomized::frost_core::{Ciphersuite, Group};
use frost_rerandomized::RandomizedParams;
use reddsa::frost::redpallas::{self as frost_pal, PallasBlake2b512};
use reddsa::orchard;

use crate::ciphersuite::ReddsaPool;

pub struct Orchard;

impl ReddsaPool for Orchard {
    type C = PallasBlake2b512;
    const LABEL: &'static str = "orchard";
}

pub type Identifier = frost_pal::Identifier;
pub type KeyPackage = frost_pal::keys::KeyPackage;
pub type SecretShare = frost_pal::keys::SecretShare;
pub type PublicKeyPackage = frost_pal::keys::PublicKeyPackage;
pub type SigningNonces = frost_pal::round1::SigningNonces;
pub type SigningCommitments = frost_pal::round1::SigningCommitments;
pub type SigningPackage = frost_pal::SigningPackage;
pub type SignatureShare = frost_pal::round2::SignatureShare;
pub type Signature = frost_pal::Signature;
pub type RerandomizedParams = RandomizedParams<PallasBlake2b512>;

pub fn round1_commit<R: rand_core::CryptoRng + rand_core::RngCore>(
    secret_share: &frost_rerandomized::frost_core::frost::keys::SigningShare<PallasBlake2b512>,
    rng: &mut R,
) -> (SigningNonces, SigningCommitments) {
    frost_pal::round1::commit(secret_share, rng)
}

pub fn round2_sign(
    signing_package: &SigningPackage,
    nonce: &SigningNonces,
    key_package: &KeyPackage,
    randomizer_point: &<<PallasBlake2b512 as Ciphersuite>::Group as Group>::Element,
) -> Result<SignatureShare, frost_pal::Error> {
    frost_pal::round2::sign(signing_package, nonce, key_package, randomizer_point)
}

pub fn aggregate(
    signing_package: &SigningPackage,
    signature_shares: &std::collections::HashMap<Identifier, SignatureShare>,
    pubkey_package: &PublicKeyPackage,
    randomized_params: &RerandomizedParams,
) -> Result<Signature, frost_pal::Error> {
    frost_pal::aggregate(signing_package, signature_shares, pubkey_package, randomized_params)
}

/// Verify the aggregated signature against the rerandomized
/// verifying key as an Orchard spend-auth signature.
pub fn verify_as_orchard_spend_auth(
    rk_bytes: [u8; 32],
    sig_bytes: [u8; 64],
    message: &[u8],
) -> Result<(), reddsa::Error> {
    let rk = reddsa::VerificationKey::<orchard::SpendAuth>::try_from(
        reddsa::VerificationKeyBytes::<orchard::SpendAuth>::from(rk_bytes),
    )?;
    let sig = reddsa::Signature::<orchard::SpendAuth>::from(sig_bytes);
    rk.verify(message, &sig)
}
