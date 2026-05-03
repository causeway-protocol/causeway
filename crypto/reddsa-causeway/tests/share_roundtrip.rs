//! Round-trip a Sapling FROST share through `SaplingShareFile` and
//! confirm the reconstructed KeyPackage / PublicKeyPackage produce
//! the same group public key as the originals.

use causeway_reddsa::sapling;
use causeway_reddsa::share::SaplingShareFile;

use rand::thread_rng;
use reddsa::frost::redjubjub::keys;

#[test]
fn share_file_roundtrips_through_disk_envelope() {
    let mut rng = thread_rng();
    let (shares, pubkey_package) = keys::generate_with_dealer(
        7,
        5,
        keys::IdentifierList::Default,
        &mut rng,
    )
    .expect("dealer keygen");

    // Pick the first share (participant_id = 1) and round-trip it.
    let (id, secret_share) = shares.into_iter().next().expect("at least one share");
    let kp = sapling::KeyPackage::try_from(secret_share).expect("KeyPackage");
    // FROST identifier 1 round-trips via our u16 helper.
    let id_u16 = causeway_reddsa::share::identifier_to_u16(&id).expect("id to u16");
    assert!(id_u16 >= 1 && id_u16 <= 7);

    let envelope = SaplingShareFile::from_packages(id_u16, &kp, &pubkey_package).expect("from_packages");
    let json = serde_json::to_string(&envelope).expect("to_string");

    // Deserialize and verify the group public key round-trips byte-identical.
    let parsed: SaplingShareFile = serde_json::from_str(&json).expect("from_str");
    let (id_back, kp_back, pp_back) = parsed.into_packages().expect("into_packages");

    assert_eq!(id, id_back);
    assert_eq!(
        kp.group_public().serialize(),
        kp_back.group_public().serialize(),
        "group public key must round-trip",
    );
    assert_eq!(
        pubkey_package.group_public().serialize(),
        pp_back.group_public().serialize(),
        "PublicKeyPackage group public must round-trip",
    );
    assert_eq!(
        kp.secret_share().serialize(),
        kp_back.secret_share().serialize(),
        "SigningShare must round-trip",
    );
}
