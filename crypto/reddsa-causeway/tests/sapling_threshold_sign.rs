//! End-to-end FROST-RedJubjub 5-of-7 round produces a valid Sapling
//! spend-auth signature. Mirrors test 1 from the shielded spike at
//! `causeway-research/shielded-zec-spike/`, but exercising
//! `causeway-reddsa`'s wrappers.

use std::collections::{BTreeMap, HashMap};

use causeway_reddsa::sapling;
use frost_rerandomized::frost_core::Group;
use frost_rerandomized::RandomizedParams;
use rand::thread_rng;
use reddsa::frost::redjubjub::{self as frost_jub, keys};

const THRESHOLD: u16 = 5;
const N_OPERATORS: u16 = 7;

#[test]
fn five_of_seven_frost_redjubjub_produces_sapling_spend_auth_sig() {
    let mut rng = thread_rng();

    let (shares, pubkey_package) =
        keys::generate_with_dealer(N_OPERATORS, THRESHOLD, keys::IdentifierList::Default, &mut rng)
            .expect("dealer keygen");

    let mut key_packages: HashMap<sapling::Identifier, sapling::KeyPackage> = HashMap::new();
    for (id, share) in shares {
        let kp = sapling::KeyPackage::try_from(share).expect("validate share");
        key_packages.insert(id, kp);
    }

    let message = b"causeway: sapling sighash placeholder";
    let randomized_params = RandomizedParams::new(&pubkey_package, &mut rng);
    let randomizer_point = randomized_params.randomizer_point();

    // Pick the first 5 operators.
    let participating: Vec<_> = key_packages.keys().copied().take(THRESHOLD as usize).collect();

    let mut nonces: HashMap<_, _> = HashMap::new();
    let mut commitments: BTreeMap<_, _> = BTreeMap::new();
    for id in &participating {
        let kp = &key_packages[id];
        let (nonce, commitment) = sapling::round1_commit(kp.secret_share(), &mut rng);
        nonces.insert(*id, nonce);
        commitments.insert(*id, commitment);
    }

    let signing_package = frost_jub::SigningPackage::new(commitments, message);

    let mut signature_shares: HashMap<_, _> = HashMap::new();
    for id in &participating {
        let kp = &key_packages[id];
        let nonce = &nonces[id];
        let share = sapling::round2_sign(&signing_package, nonce, kp, randomizer_point)
            .expect("round2 sign");
        signature_shares.insert(*id, share);
    }

    let group_signature = sapling::aggregate(
        &signing_package,
        &signature_shares,
        &pubkey_package,
        &randomized_params,
    )
    .expect("aggregate");

    let sig_bytes_vec = group_signature.serialize();
    let sig_bytes: [u8; 64] = sig_bytes_vec
        .as_slice()
        .try_into()
        .expect("signature is 64 bytes");

    let rk_bytes_vec = randomized_params.randomized_group_public_key().serialize();
    let rk_bytes: [u8; 32] = rk_bytes_vec
        .as_slice()
        .try_into()
        .expect("rk is 32 bytes");

    sapling::verify_as_sapling_spend_auth(rk_bytes, sig_bytes, message)
        .expect("Sapling spend-auth verification");

    // Sanity: rerandomization actually happened.
    let ak_bytes_vec = pubkey_package.group_public().serialize();
    assert_ne!(ak_bytes_vec.as_slice(), &rk_bytes[..]);
}
