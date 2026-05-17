//! Round-trip every Orchard FROST wire-payload type through
//! encode/decode and confirm equivalence by re-running aggregate
//! against the decoded values. Mirror of `wire_codec_roundtrip.rs`
//! against the RedPallas ciphersuite.

use std::collections::{BTreeMap, HashMap};

use causeway_reddsa::orchard;
use causeway_reddsa::wire_codec::{
    decode_orchard_commitment, decode_orchard_signature_share, encode_orchard_commitment,
    encode_orchard_signature_share,
};
use frost_rerandomized::RandomizedParams;
use rand::thread_rng;
use reddsa::frost::redpallas::{self as frost_pal, keys};

#[test]
fn orchard_wire_codec_round_trip_preserves_threshold_signature() {
    let mut rng = thread_rng();

    let (shares, pubkey_package) =
        keys::generate_with_dealer(7, 5, keys::IdentifierList::Default, &mut rng).expect("dkg");

    let mut key_packages: HashMap<orchard::Identifier, orchard::KeyPackage> = HashMap::new();
    for (id, share) in shares {
        let kp = orchard::KeyPackage::try_from(share).expect("kp");
        key_packages.insert(id, kp);
    }

    let message = b"causeway: orchard wire codec roundtrip sighash";
    let randomized_params = RandomizedParams::new(&pubkey_package, &mut rng);
    let randomizer_point = randomized_params.randomizer_point();

    let participating: Vec<_> = key_packages.keys().copied().take(5).collect();

    // Round 1: each operator commits, encodes, transmits.
    let mut nonces: HashMap<orchard::Identifier, orchard::SigningNonces> = HashMap::new();
    let mut commitments_wire: BTreeMap<orchard::Identifier, [u8; 64]> = BTreeMap::new();
    for id in &participating {
        let kp = &key_packages[id];
        let (nonce, commitment) = orchard::round1_commit(kp.secret_share(), &mut rng);
        let wire = encode_orchard_commitment(&commitment);
        nonces.insert(*id, nonce);
        commitments_wire.insert(*id, wire);
    }

    // Coordinator side: decode all commitments, build SigningPackage.
    let mut commitments: BTreeMap<orchard::Identifier, orchard::SigningCommitments> =
        BTreeMap::new();
    for (id, wire) in commitments_wire.iter() {
        let decoded = decode_orchard_commitment(wire).expect("decode commitment");
        commitments.insert(*id, decoded);
    }
    let signing_package = frost_pal::SigningPackage::new(commitments, message);

    // Round 2: each operator signs, encodes share, transmits.
    let mut shares_wire: HashMap<orchard::Identifier, [u8; 32]> = HashMap::new();
    for id in &participating {
        let kp = &key_packages[id];
        let nonce = &nonces[id];
        let share = orchard::round2_sign(&signing_package, nonce, kp, randomizer_point)
            .expect("round2");
        let wire = encode_orchard_signature_share(&share);
        shares_wire.insert(*id, wire);
    }

    // Coordinator side: decode all shares, aggregate.
    let mut signature_shares: HashMap<orchard::Identifier, orchard::SignatureShare> =
        HashMap::new();
    for (id, wire) in shares_wire.iter() {
        let decoded = decode_orchard_signature_share(wire).expect("decode share");
        signature_shares.insert(*id, decoded);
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
        .expect("threshold sig must verify after wire round-trip");
}
