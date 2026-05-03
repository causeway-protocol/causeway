//! 3-round Pedersen DKG (no trusted dealer) → 5-of-7 FROST-RedJubjub
//! threshold sign → verifies as a Sapling spend-auth signature.
//!
//! Empirically validates the full bootstrap path: from `part1` /
//! `part2` / `part3` through to a usable signature, without anyone
//! ever holding the full `ask`.

use std::collections::HashMap;

use causeway_reddsa::{dkg, sapling};
use frost_rerandomized::RandomizedParams;
use rand::thread_rng;
use frost_rerandomized::frost_core::frost::keys::dkg as frost_dkg;
use reddsa::frost::redjubjub as frost_jub;

const THRESHOLD: u16 = 5;
const N_OPERATORS: u16 = 7;

#[test]
fn full_dkg_then_threshold_sign_for_sapling() {
    let mut rng = thread_rng();

    // Build identifier list 1..=7.
    let identifiers: Vec<sapling::Identifier> =
        (1..=N_OPERATORS).map(|n| sapling::Identifier::try_from(n).unwrap()).collect();

    // Round 1: every operator runs `part1`.
    let mut round1_secrets: HashMap<sapling::Identifier, _> = HashMap::new();
    let mut round1_packages: HashMap<sapling::Identifier, _> = HashMap::new();
    for id in &identifiers {
        let (secret, pkg) = dkg::sapling_part1(*id, N_OPERATORS, THRESHOLD, &mut rng).unwrap();
        round1_secrets.insert(*id, secret);
        round1_packages.insert(*id, pkg);
    }

    // Round 2: every operator runs `part2` against everyone else's
    // round-1 broadcasts.
    let mut round2_secrets: HashMap<sapling::Identifier, frost_dkg::round2::SecretPackage<_>> =
        HashMap::new();
    let mut round2_outgoing: HashMap<
        sapling::Identifier,
        HashMap<sapling::Identifier, frost_dkg::round2::Package<_>>,
    > = HashMap::new();
    for id in &identifiers {
        let r1_secret = round1_secrets.remove(id).unwrap();
        let mut others = round1_packages.clone();
        others.remove(id);
        let (r2_secret, r2_out) = dkg::sapling_part2(r1_secret, &others).unwrap();
        round2_secrets.insert(*id, r2_secret);
        round2_outgoing.insert(*id, r2_out);
    }

    // Round 3: each operator gathers its incoming round-2 packages and
    // runs `part3` to derive its KeyPackage.
    let mut key_packages: HashMap<sapling::Identifier, sapling::KeyPackage> = HashMap::new();
    let mut shared_pubkey: Option<sapling::PublicKeyPackage> = None;
    for id in &identifiers {
        let mut incoming: HashMap<sapling::Identifier, _> = HashMap::new();
        for (other_id, out) in round2_outgoing.iter() {
            if other_id == id {
                continue;
            }
            if let Some(pkg) = out.get(id) {
                incoming.insert(*other_id, pkg.clone());
            }
        }
        let mut r1_for_part3 = round1_packages.clone();
        r1_for_part3.remove(id);
        let r2_secret = &round2_secrets[id];
        let (kp, pp) = dkg::sapling_part3(r2_secret, &r1_for_part3, &incoming).unwrap();
        if let Some(prev) = &shared_pubkey {
            assert_eq!(
                prev.group_public().serialize(),
                pp.group_public().serialize(),
                "every operator must derive the same group public key"
            );
        }
        shared_pubkey = Some(pp);
        key_packages.insert(*id, kp);
    }
    let pubkey_package = shared_pubkey.unwrap();

    // Now run a 5-of-7 round with the DKG-derived key packages.
    let message = b"causeway: dkg + threshold sign sapling";
    let randomized_params = RandomizedParams::new(&pubkey_package, &mut rng);
    let randomizer_point = randomized_params.randomizer_point();
    let participating: Vec<_> = identifiers.iter().take(THRESHOLD as usize).copied().collect();

    let mut nonces: HashMap<_, _> = HashMap::new();
    let mut commitments: std::collections::BTreeMap<_, _> = std::collections::BTreeMap::new();
    for id in &participating {
        let (n, c) = sapling::round1_commit(key_packages[id].secret_share(), &mut rng);
        nonces.insert(*id, n);
        commitments.insert(*id, c);
    }

    let signing_package = frost_jub::SigningPackage::new(commitments, message);

    let mut signature_shares: HashMap<_, _> = HashMap::new();
    for id in &participating {
        let s = sapling::round2_sign(
            &signing_package,
            &nonces[id],
            &key_packages[id],
            randomizer_point,
        )
        .unwrap();
        signature_shares.insert(*id, s);
    }

    let group_signature = sapling::aggregate(
        &signing_package,
        &signature_shares,
        &pubkey_package,
        &randomized_params,
    )
    .unwrap();

    let sig_bytes: [u8; 64] = group_signature
        .serialize()
        .as_slice()
        .try_into()
        .unwrap();
    let rk_bytes: [u8; 32] = randomized_params
        .randomized_group_public_key()
        .serialize()
        .as_slice()
        .try_into()
        .unwrap();
    sapling::verify_as_sapling_spend_auth(rk_bytes, sig_bytes, message).unwrap();
}
