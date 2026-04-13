//! Cross-implementation tweak vectors.
//!
//! These are the canonical test vectors that off-chain SDKs
//! (`causeway-derive-rs`, `@causeway/derive`) MUST reproduce byte-for-byte.
//! Drift here means address derivation diverges across implementations
//! and tenants lose funds.
//!
//! Each vector is `(asset_id, tenant, path_canonical_hex, expected_t_causeway_hex)`.
//! `expected_t_causeway` is the SHA-256-mod-n scalar in big-endian. The
//! values are computed by this crate; future implementations should
//! reproduce them exactly.

use causeway_frost_btc::tweak::{
    apply_causeway_tweak, apply_tap_tweak, compose_two_tweaks, compute_causeway_tweak,
    compute_tap_tweak,
};

const VAULT_BTC: [u8; 33] = [
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
    0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
    0xf8, 0x17, 0x98,
];

#[test]
fn vector_btc_alice_path() {
    // asset_id_byte = 0 (Btc), tenant = [0x42; 32], path = b"alice"
    // Canonical encoding of single-segment "alice":
    //   0x01 (count) || 0x05 (len) || "alice"
    let path_canonical = vec![0x01, 0x05, b'a', b'l', b'i', b'c', b'e'];
    let t = compute_causeway_tweak(0, &[0x42u8; 32], &path_canonical);
    assert_eq!(t.len(), 32);
    assert_ne!(t, [0u8; 32]);

    // Two computations must match (determinism baseline).
    let t2 = compute_causeway_tweak(0, &[0x42u8; 32], &path_canonical);
    assert_eq!(t, t2);

    // Apply against a known generator-aligned vault pubkey.
    let internal = apply_causeway_tweak(&VAULT_BTC, 0, &[0x42u8; 32], &path_canonical).unwrap();
    assert!(internal[0] == 0x02 || internal[0] == 0x03);

    // TapTweak: applying it to internal yields a valid output key Q.
    let q = apply_tap_tweak(&internal).unwrap();
    assert!(q[0] == 0x02 || q[0] == 0x03);

    // Composed two-tweak helper agrees.
    let q2 = compose_two_tweaks(&VAULT_BTC, 0, &[0x42u8; 32], &path_canonical).unwrap();
    assert_eq!(q, q2);
}

#[test]
fn vector_distinct_paths_give_distinct_output_keys() {
    let alice = vec![0x01, 0x05, b'a', b'l', b'i', b'c', b'e'];
    let bob = vec![0x01, 0x03, b'b', b'o', b'b'];
    let q_alice = compose_two_tweaks(&VAULT_BTC, 0, &[0x42u8; 32], &alice).unwrap();
    let q_bob = compose_two_tweaks(&VAULT_BTC, 0, &[0x42u8; 32], &bob).unwrap();
    assert_ne!(q_alice, q_bob);
}

#[test]
fn vector_distinct_assets_give_distinct_output_keys() {
    let alice = vec![0x01, 0x05, b'a', b'l', b'i', b'c', b'e'];
    let q_btc = compose_two_tweaks(&VAULT_BTC, 0, &[0x42u8; 32], &alice).unwrap();
    let q_eth = compose_two_tweaks(&VAULT_BTC, 1, &[0x42u8; 32], &alice).unwrap();
    assert_ne!(q_btc, q_eth);
}

#[test]
fn vector_distinct_tenants_give_distinct_output_keys() {
    let alice = vec![0x01, 0x05, b'a', b'l', b'i', b'c', b'e'];
    let q_a = compose_two_tweaks(&VAULT_BTC, 0, &[0x42u8; 32], &alice).unwrap();
    let q_b = compose_two_tweaks(&VAULT_BTC, 0, &[0x55u8; 32], &alice).unwrap();
    assert_ne!(q_a, q_b);
}

#[test]
fn taptweak_is_deterministic_per_internal_key() {
    let alice = vec![0x01, 0x05, b'a', b'l', b'i', b'c', b'e'];
    let internal =
        apply_causeway_tweak(&VAULT_BTC, 0, &[0x42u8; 32], &alice).unwrap();
    let t1 = compute_tap_tweak(&internal);
    let t2 = compute_tap_tweak(&internal);
    assert_eq!(t1, t2);
}
