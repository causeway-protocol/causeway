//! Round-trip an Orchard FROST share through `OrchardShareFile` and
//! confirm the reconstructed KeyPackage / PublicKeyPackage produce
//! the same group public key as the originals.

use causeway_reddsa::orchard;
use causeway_reddsa::orchard_share::OrchardShareFile;

use rand::thread_rng;
use reddsa::frost::redpallas::keys;

#[test]
fn orchard_share_file_roundtrips_through_disk_envelope() {
    let mut rng = thread_rng();
    let (shares, pubkey_package) = keys::generate_with_dealer(
        7,
        5,
        keys::IdentifierList::Default,
        &mut rng,
    )
    .expect("dealer keygen");

    let (id, secret_share) = shares.into_iter().next().expect("at least one share");
    let kp = orchard::KeyPackage::try_from(secret_share).expect("KeyPackage");
    let id_u16 =
        causeway_reddsa::orchard_share::identifier_to_u16(&id).expect("id to u16");
    assert!(id_u16 >= 1 && id_u16 <= 7);

    let envelope =
        OrchardShareFile::from_packages(id_u16, &kp, &pubkey_package).expect("from_packages");
    let json = serde_json::to_string(&envelope).expect("to_string");

    let parsed: OrchardShareFile = serde_json::from_str(&json).expect("from_str");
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
