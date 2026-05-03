//! Pedersen DKG (no trusted dealer).
//!
//! Wraps `frost_rerandomized::frost_core::frost::keys::dkg` so the
//! operator-side bootstrap path can run the 3-round flow:
//!
//!   round1::part1 — generate secret commitments + broadcast package
//!   round1 → round2 (`part2`) — exchange broadcasts, derive per-peer secrets
//!   round2 → final (`part3`) — assemble the operator's KeyPackage and the
//!                              group PublicKeyPackage
//!
//! In Causeway's bootstrap, the 7 operators run this off-chain over
//! the existing operator gRPC channel; each persists the resulting
//! KeyPackage into `share_db` keyed by `(vault_id, asset)`.

use std::collections::HashMap;

use frost_rerandomized::frost_core::frost::keys::dkg;
use reddsa::frost::redjubjub::JubjubBlake2b512;

pub fn sapling_part1<R: rand_core::CryptoRng + rand_core::RngCore>(
    identifier: super::sapling::Identifier,
    max_signers: u16,
    min_signers: u16,
    rng: &mut R,
) -> Result<
    (
        dkg::round1::SecretPackage<JubjubBlake2b512>,
        dkg::round1::Package<JubjubBlake2b512>,
    ),
    frost_rerandomized::frost_core::Error<JubjubBlake2b512>,
> {
    dkg::part1(identifier, max_signers, min_signers, rng)
}

pub fn sapling_part2(
    secret: dkg::round1::SecretPackage<JubjubBlake2b512>,
    round1_broadcasts: &HashMap<
        super::sapling::Identifier,
        dkg::round1::Package<JubjubBlake2b512>,
    >,
) -> Result<
    (
        dkg::round2::SecretPackage<JubjubBlake2b512>,
        HashMap<super::sapling::Identifier, dkg::round2::Package<JubjubBlake2b512>>,
    ),
    frost_rerandomized::frost_core::Error<JubjubBlake2b512>,
> {
    dkg::part2(secret, round1_broadcasts)
}

pub fn sapling_part3(
    secret: &dkg::round2::SecretPackage<JubjubBlake2b512>,
    round1_broadcasts: &HashMap<
        super::sapling::Identifier,
        dkg::round1::Package<JubjubBlake2b512>,
    >,
    round2_received: &HashMap<
        super::sapling::Identifier,
        dkg::round2::Package<JubjubBlake2b512>,
    >,
) -> Result<
    (super::sapling::KeyPackage, super::sapling::PublicKeyPackage),
    frost_rerandomized::frost_core::Error<JubjubBlake2b512>,
> {
    dkg::part3(secret, round1_broadcasts, round2_received)
}
