//! Round-trip every Sapling FROST wire-payload type through
//! encode/decode and confirm equivalence by re-running aggregate
//! against the decoded values.

use std::collections::{BTreeMap, HashMap};

use causeway_reddsa::sapling;
use causeway_reddsa::wire_codec::{
    decode_sapling_commitment, decode_sapling_signature_share, encode_sapling_commitment,
    encode_sapling_signature_share,
};
use frost_rerandomized::RandomizedParams;
use rand::thread_rng;
use reddsa::frost::redjubjub::{self as frost_jub, keys};

#[test]
fn wire_codec_round_trip_preserves_threshold_signature() {
    let mut rng = thread_rng();

    let (shares, pubkey_package) =
        keys::generate_with_dealer(7, 5, keys::IdentifierList::Default, &mut rng).expect("dkg");

    let mut key_packages: HashMap<sapling::Identifier, sapling::KeyPackage> = HashMap::new();
    for (id, share) in shares {
        let kp = sapling::KeyPackage::try_from(share).expect("kp");
        key_packages.insert(id, kp);
    }

    let message = b"causeway: wire codec roundtrip sighash";
    let randomized_params = RandomizedParams::new(&pubkey_package, &mut rng);
    let randomizer_point = randomized_params.randomizer_point();

    let participating: Vec<_> = key_packages.keys().copied().take(5).collect();

    // Round 1: each operator commits, encodes, transmits.
    let mut nonces: HashMap<sapling::Identifier, sapling::SigningNonces> = HashMap::new();
    let mut commitments_wire: BTreeMap<sapling::Identifier, [u8; 64]> = BTreeMap::new();
    for id in &participating {
        let kp = &key_packages[id];
        let (nonce, commitment) = sapling::round1_commit(kp.secret_share(), &mut rng);
        let wire = encode_sapling_commitment(&commitment);
        nonces.insert(*id, nonce);
        commitments_wire.insert(*id, wire);
    }

    // Coordinator side: decode all commitments, build SigningPackage.
    let mut commitments: BTreeMap<sapling::Identifier, sapling::SigningCommitments> =
        BTreeMap::new();
    for (id, wire) in commitments_wire.iter() {
        let decoded = decode_sapling_commitment(wire).expect("decode commitment");
        commitments.insert(*id, decoded);
    }
    let signing_package = frost_jub::SigningPackage::new(commitments, message);

    // Round 2: each operator signs, encodes share, transmits.
    let mut shares_wire: HashMap<sapling::Identifier, [u8; 32]> = HashMap::new();
    for id in &participating {
        let kp = &key_packages[id];
        let nonce = &nonces[id];
        let share = sapling::round2_sign(&signing_package, nonce, kp, randomizer_point)
            .expect("round2");
        let wire = encode_sapling_signature_share(&share);
        shares_wire.insert(*id, wire);
    }

    // Coordinator side: decode all shares, aggregate.
    let mut signature_shares: HashMap<sapling::Identifier, sapling::SignatureShare> =
        HashMap::new();
    for (id, wire) in shares_wire.iter() {
        let decoded = decode_sapling_signature_share(wire).expect("decode share");
        signature_shares.insert(*id, decoded);
    }
    let group_signature = sapling::aggregate(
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
    sapling::verify_as_sapling_spend_auth(rk_bytes, sig_bytes, message)
        .expect("threshold sig must verify after wire round-trip");
}
