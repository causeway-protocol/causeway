//! 7-instance Sapling handler round-trip in-process. Drives the
//! same shape the gRPC server will see in production: each handler
//! gets a share, runs round1::commit, the coordinator assembles the
//! SigningPackage, each handler runs round2::sign, the coordinator
//! aggregates, the result verifies as a Sapling spend-auth signature.

use std::collections::{BTreeMap, HashMap};

use causeway_operator::sapling::handler::SaplingHandler;
use causeway_reddsa::{sapling, share::SaplingShareFile};
use frost_rerandomized::RandomizedParams;
use rand::thread_rng;
use reddsa::frost::redjubjub::{self as frost_jub, keys};

#[tokio::test]
async fn seven_sapling_handlers_run_5_of_7_round_in_process() {
    let mut rng = thread_rng();

    let (shares, pubkey_package) =
        keys::generate_with_dealer(7, 5, keys::IdentifierList::Default, &mut rng).expect("dkg");

    // Build a SaplingHandler per operator slot. The participant_id
    // we pass to `from_packages` MUST match the FROST identifier we
    // got back from the dealer, otherwise round-2 aggregation can't
    // find this operator's share by id.
    let mut handlers: Vec<SaplingHandler> = Vec::new();
    let mut id_for_slot: Vec<sapling::Identifier> = Vec::new();
    for (id, share) in shares.into_iter() {
        let kp = sapling::KeyPackage::try_from(share).expect("kp");
        let pid = causeway_reddsa::share::identifier_to_u16(&id).expect("id u16");
        let file = SaplingShareFile::from_packages(pid, &kp, &pubkey_package).expect("share file");
        handlers.push(SaplingHandler::from_share_file(file).expect("handler"));
        id_for_slot.push(id);
    }

    // Pick the first 5 as the participating subset.
    let participating: Vec<usize> = (0..5).collect();
    let message = b"causeway: sapling sighash via SaplingHandler";

    let randomized_params = RandomizedParams::new(&pubkey_package, &mut rng);
    let randomizer_point = randomized_params.randomizer_point();

    let round_id: [u8; 32] = [0xC1; 32];

    // Round 1: each participating handler emits a SigningCommitments.
    let mut commitments: BTreeMap<sapling::Identifier, sapling::SigningCommitments> =
        BTreeMap::new();
    for &slot in &participating {
        let mut local_rng = thread_rng();
        let c = handlers[slot].round1_commit(round_id, &mut local_rng).await.expect("round1");
        commitments.insert(id_for_slot[slot], c);
    }

    // Coordinator builds the SigningPackage.
    let signing_package = frost_jub::SigningPackage::new(commitments, message);

    // Round 2: each handler signs.
    let mut signature_shares: HashMap<sapling::Identifier, sapling::SignatureShare> = HashMap::new();
    for &slot in &participating {
        let s = handlers[slot]
            .round2_sign(round_id, &signing_package, randomizer_point)
            .await
            .expect("round2");
        signature_shares.insert(id_for_slot[slot], s);
    }

    // Aggregate + verify.
    let group_signature =
        sapling::aggregate(&signing_package, &signature_shares, &pubkey_package, &randomized_params)
            .expect("aggregate");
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
    sapling::verify_as_sapling_spend_auth(rk_bytes, sig_bytes, message).expect("verify");
}
