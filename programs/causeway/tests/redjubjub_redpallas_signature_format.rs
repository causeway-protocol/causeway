//! On-chain rejection tests for `SignatureFormat::RedJubjub64` and
//! `SignatureFormat::RedPallas64`. The on-chain canonicality check
//! lives in `sig_verification::is_valid_reddsa64` — verify the
//! structural invariants directly.

use causeway::sig_verification::is_valid_reddsa64;

#[test]
fn rejects_wrong_length_reddsa64() {
    let too_short = vec![0xAAu8; 63];
    assert!(!is_valid_reddsa64(&too_short));
    let too_long = vec![0xAAu8; 65];
    assert!(!is_valid_reddsa64(&too_long));
}

#[test]
fn rejects_identity_r_reddsa64() {
    let mut sig = [0u8; 64];
    sig[32..].fill(0xBB); // s is non-zero, but R is identity (all zeros)
    assert!(!is_valid_reddsa64(&sig));
}

#[test]
fn accepts_canonical_reddsa64() {
    let mut sig = [0u8; 64];
    sig[..32].fill(0x01); // R non-identity
    sig[32..].fill(0x02);
    assert!(is_valid_reddsa64(&sig));
}
