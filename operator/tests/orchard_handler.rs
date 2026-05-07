//! 7-instance Orchard handler round-trip in-process.

use std::collections::{BTreeMap, HashMap};

use causeway_operator::orchard::handler::OrchardHandler;
use causeway_reddsa::orchard;
use frost_rerandomized::RandomizedParams;
use rand::thread_rng;
use reddsa::frost::redpallas::{self as frost_pal, keys};

#[tokio::test]
async fn seven_orchard_handlers_run_5_of_7_round_in_process() {
    let mut rng = thread_rng();

    let (shares, pubkey_package) =
        keys::generate_with_dealer(7, 5, keys::IdentifierList::Default, &mut rng).expect("dkg");

    let mut handlers: Vec<OrchardHandler> = Vec::new();
    let mut id_for_slot: Vec<orchard::Identifier> = Vec::new();
    for (id, share) in shares.into_iter() {
        let kp = orchard::KeyPackage::try_from(share).expect("kp");
        handlers.push(OrchardHandler::from_packages(id, kp, pubkey_package.clone()));
        id_for_slot.push(id);
    }

    let participating: Vec<usize> = (0..5).collect();
    let message = b"causeway: orchard handler in-process round";
    let randomized_params = RandomizedParams::new(&pubkey_package, &mut rng);
    let randomizer_point = randomized_params.randomizer_point();
    let round_id: [u8; 32] = [0xC2; 32];

    let mut commitments: BTreeMap<orchard::Identifier, orchard::SigningCommitments> =
        BTreeMap::new();
    for &slot in &participating {
        let mut local_rng = thread_rng();
        let c = handlers[slot].round1_commit(round_id, &mut local_rng).await.expect("round1");
        commitments.insert(id_for_slot[slot], c);
    }

    let signing_package = frost_pal::SigningPackage::new(commitments, message);

    let mut signature_shares: HashMap<orchard::Identifier, orchard::SignatureShare> = HashMap::new();
    for &slot in &participating {
        let s = handlers[slot]
            .round2_sign(round_id, &signing_package, randomizer_point)
            .await
            .expect("round2");
        signature_shares.insert(id_for_slot[slot], s);
    }

    let group_signature =
        orchard::aggregate(&signing_package, &signature_shares, &pubkey_package, &randomized_params)
            .expect("aggregate");
    let sig_bytes: [u8; 64] = group_signature.serialize().as_slice().try_into().unwrap();
    let rk_bytes: [u8; 32] = randomized_params
        .randomized_group_public_key()
        .serialize()
        .as_slice()
        .try_into()
        .unwrap();
    orchard::verify_as_orchard_spend_auth(rk_bytes, sig_bytes, message).expect("verify");
}
