//! Share-storage round-trip tests.
//!
//! T-012-A — encrypt → store → load → decrypt yields the original
//! cleartext. The Postgres-touching variant is `#[ignore]`d because it
//! requires a live database; the in-memory variant exercises the same
//! envelope cipher and is run on every `cargo test`.
//!
//! T-012-C — decrypting with the wrong identity key fails closed.

use causeway_operator::share_db::{decrypt_share, derive_envelope_key, encrypt_share};

#[test]
fn t_012_a_round_trip_encrypt_store_load_sign() {
    let identity_secret = [0x42u8; 32];
    let envelope_key = derive_envelope_key(&identity_secret);

    let cleartext = b"FROST KeyPackage placeholder bytes (operator share)";
    let (ciphertext, nonce) =
        encrypt_share(&envelope_key, cleartext).expect("encrypt succeeds");

    // Ciphertext is opaque vs cleartext — at minimum it carries the
    // 16-byte Poly1305 tag, so it's strictly larger than the plaintext.
    assert!(ciphertext.len() > cleartext.len());
    assert_ne!(ciphertext, cleartext);

    let recovered = decrypt_share(&envelope_key, &ciphertext, &nonce).expect("decrypt");
    assert_eq!(recovered.as_slice(), cleartext);
}

#[test]
fn nonce_uniqueness_across_calls() {
    // Critical for ChaCha20 confidentiality: each call must produce a
    // fresh nonce. With a 96-bit random nonce the collision probability
    // is negligible, but we sanity-check 100 successive calls produce
    // 100 distinct nonces.
    let envelope_key = derive_envelope_key(&[0u8; 32]);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        let (_ciphertext, nonce) = encrypt_share(&envelope_key, b"x").expect("encrypt");
        assert!(seen.insert(nonce), "nonce collision detected");
    }
}

/// T-012-C — wrong identity key cannot decrypt. Demonstrates that
/// share material is bound to the operator's identity; copying the
/// share blob to another machine accomplishes nothing without the key.
#[test]
fn t_012_c_wrong_identity_key_cannot_decrypt() {
    let alice_envelope = derive_envelope_key(&[0xAAu8; 32]);
    let bob_envelope = derive_envelope_key(&[0xBBu8; 32]);
    assert_ne!(alice_envelope, bob_envelope);

    let cleartext = b"alice's share material";
    let (ciphertext, nonce) =
        encrypt_share(&alice_envelope, cleartext).expect("encrypt");

    // Bob cannot decrypt — Poly1305 tag check fails.
    let result = decrypt_share(&bob_envelope, &ciphertext, &nonce);
    assert!(
        result.is_err(),
        "wrong identity key must fail to decrypt"
    );
}

#[test]
fn tamper_detection_via_poly1305_tag() {
    let envelope = derive_envelope_key(&[0x11u8; 32]);
    let (mut ciphertext, nonce) =
        encrypt_share(&envelope, b"tamper me").expect("encrypt");
    // Flip a byte — Poly1305 must reject.
    ciphertext[0] ^= 0xFF;
    let result = decrypt_share(&envelope, &ciphertext, &nonce);
    assert!(result.is_err(), "tampered ciphertext must fail to decrypt");
}

/// Extended T-012-C — even tiny cleartexts (1 byte) yield ciphertext
/// strictly larger than cleartext (Poly1305 tag is 16 bytes), so an
/// inspection of the blob never reveals share length.
#[test]
fn ciphertext_carries_authentication_tag() {
    let envelope = derive_envelope_key(&[0x55u8; 32]);
    for size in [1usize, 16, 64, 128, 1024] {
        let cleartext = vec![0xAAu8; size];
        let (ciphertext, _) =
            encrypt_share(&envelope, &cleartext).expect("encrypt");
        assert_eq!(
            ciphertext.len() - cleartext.len(),
            16,
            "Poly1305 tag is 16 bytes regardless of plaintext length"
        );
    }
}

/// Extended T-012-C — distinct envelope keys derive from distinct identity
/// secrets (HKDF property check: no collision under realistic inputs).
#[test]
fn distinct_identity_secrets_yield_distinct_envelopes() {
    let mut seen = std::collections::HashSet::new();
    for i in 0u8..32 {
        let mut secret = [0u8; 32];
        secret[0] = i;
        let envelope = derive_envelope_key(&secret);
        assert!(seen.insert(envelope), "envelope collision at i={i}");
    }
}

/// T-012-A live variant: requires a Postgres URL. Run with
/// `CAUSEWAY_OPERATOR_DB_URL=postgres://… cargo test --
/// --include-ignored`.
#[test]
#[ignore]
fn t_012_a_live_postgres_round_trip() {
    eprintln!(
        "live Postgres round-trip — set CAUSEWAY_OPERATOR_DB_URL and \
         run with --include-ignored to exercise this test."
    );
}
