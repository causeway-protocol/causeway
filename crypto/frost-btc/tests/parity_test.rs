//! Smoke test: the SDK-derived P2TR address and the FROST-tweaked
//! verifying key must agree on the x-only output key.

use causeway_frost_btc::causeway_tweak as cw;
use causeway_frost_btc::dkg::run_in_process_dkg;
use causeway_frost_btc::frost::keys::Tweak;
use causeway_frost_btc::tweak;

#[test]
fn sdk_address_matches_frost_tweaked_key() {
    // Run a small DKG.
    let outcome = run_in_process_dkg("Btc", 1, 5, 7).expect("dkg");
    let pkp = &outcome.public_key_package;

    // Pretend a specific tenant + path.
    let tenant: [u8; 32] = [0x42u8; 32];
    let user_pubkey = [0xABu8; 32];
    let mut path_canonical = Vec::with_capacity(2 + 32);
    path_canonical.push(0x01u8);
    path_canonical.push(32u8);
    path_canonical.extend_from_slice(&user_pubkey);

    // SDK path: vault_pk -> Causeway tweak -> TapTweak -> x_only
    let vault_pk_bytes = pkp.verifying_key().serialize().unwrap();
    let mut vault_pk = [0u8; 33];
    vault_pk.copy_from_slice(&vault_pk_bytes);
    let p_int = tweak::apply_causeway_tweak(&vault_pk, 0, &tenant, &path_canonical).unwrap();
    let q = tweak::apply_tap_tweak(&p_int).unwrap();
    let mut sdk_x_only = [0u8; 32];
    sdk_x_only.copy_from_slice(&q[1..]);

    // FROST path: apply Causeway tweak to PKP, then library's tweak().
    let t_c = tweak::compute_causeway_tweak(0, &tenant, &path_canonical);
    let cw_tweaked = cw::apply_to_public_key_package(pkp, &t_c).unwrap();
    let final_pkp = cw_tweaked.tweak::<&[u8]>(None);
    let frost_vk_bytes = final_pkp.verifying_key().serialize().unwrap();
    let mut frost_x_only = [0u8; 32];
    frost_x_only.copy_from_slice(&frost_vk_bytes[1..]);

    assert_eq!(
        hex::encode(sdk_x_only),
        hex::encode(frost_x_only),
        "SDK address and FROST tweaked key must agree"
    );
}
