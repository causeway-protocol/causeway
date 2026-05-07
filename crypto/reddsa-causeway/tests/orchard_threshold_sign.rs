//! 5-of-7 FROST-RedPallas produces a valid Orchard spend-auth
//! signature. Mirrors the spike's test 23
//! (end_to_end_threshold_orchard_spend_through_running_zcashd).

use std::collections::{BTreeMap, HashMap};

use causeway_reddsa::orchard;
use frost_rerandomized::RandomizedParams;
use rand::thread_rng;
use reddsa::frost::redpallas::{self as frost_pal, keys};

const THRESHOLD: u16 = 5;
const N_OPERATORS: u16 = 7;

#[test]
fn five_of_seven_frost_redpallas_produces_orchard_spend_auth_sig() {
    let mut rng = thread_rng();

    let (shares, pubkey_package) =
        keys::generate_with_dealer(N_OPERATORS, THRESHOLD, keys::IdentifierList::Default, &mut rng)
            .expect("dealer keygen");

    let mut key_packages: HashMap<orchard::Identifier, orchard::KeyPackage> = HashMap::new();
    for (id, share) in shares {
        let kp = orchard::KeyPackage::try_from(share).expect("validate share");
        key_packages.insert(id, kp);
    }

    let message = b"causeway: orchard sighash placeholder";
    let randomized_params = RandomizedParams::new(&pubkey_package, &mut rng);
    let randomizer_point = randomized_params.randomizer_point();

    let participating: Vec<_> = key_packages.keys().copied().take(THRESHOLD as usize).collect();

    let mut nonces: HashMap<_, _> = HashMap::new();
    let mut commitments: BTreeMap<_, _> = BTreeMap::new();
    for id in &participating {
        let kp = &key_packages[id];
        let (nonce, commitment) = orchard::round1_commit(kp.secret_share(), &mut rng);
        nonces.insert(*id, nonce);
        commitments.insert(*id, commitment);
    }

    let signing_package = frost_pal::SigningPackage::new(commitments, message);

    let mut signature_shares: HashMap<_, _> = HashMap::new();
    for id in &participating {
        let kp = &key_packages[id];
        let nonce = &nonces[id];
        let share = orchard::round2_sign(&signing_package, nonce, kp, randomizer_point)
            .expect("round2 sign");
        signature_shares.insert(*id, share);
    }

    let group_signature = orchard::aggregate(
        &signing_package,
        &signature_shares,
        &pubkey_package,
        &randomized_params,
    )
    .expect("aggregate");

    let sig_bytes: [u8; 64] = group_signature.serialize().as_slice().try_into().unwrap();
    let rk_bytes: [u8; 32] = randomized_params
        .randomized_group_public_key()
        .serialize()
        .as_slice()
        .try_into()
        .unwrap();
    orchard::verify_as_orchard_spend_auth(rk_bytes, sig_bytes, message)
        .expect("Orchard spend-auth verification");

    let ak_bytes_vec = pubkey_package.group_public().serialize();
    assert_ne!(ak_bytes_vec.as_slice(), &rk_bytes[..]);
}
