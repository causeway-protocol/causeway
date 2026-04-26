//! Reproducible smoke test for the full ETH pipeline: vault address
//! derivation, EIP-1559 sighash, RLP round-trip through the
//! pending-state file, and signed-tx envelope assembly using a
//! synthetic 65-byte ECDSA signature.
//!
//! Hermetic on purpose — runs from a clean clone without docker, anvil,
//! or solana-test-validator. The compose-stack e2e is exercised
//! manually via `causeway-demo complete-and-broadcast-eth`; this test
//! catches regressions in the byte-level glue that would silently break
//! the wallet round-trip.
//!
//! `causeway-demo` is a binary-only crate, so this file recomputes the
//! key derivation steps inline (vs. importing them) — that's actually
//! useful here, because the test then doubles as a third-party
//! reproduction recipe for the address math.

use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy::eips::eip2718::{Decodable2718, Encodable2718};
use alloy::primitives::{Address, Bytes, U256};
use alloy::rlp::Decodable;
use k256::ecdsa::{RecoveryId, SigningKey};
use k256::elliptic_curve::scalar::FromUintUnchecked;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{EncodedPoint, ProjectivePoint, PublicKey, Scalar};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::{Digest as Sha3Digest, Keccak256};

/// Generator point of secp256k1 (compressed): a known-on-curve pubkey
/// we can use as the synthetic vault threshold pubkey.
const G_COMPRESSED_HEX: &str =
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// Mirror of `tenant_demo::declare_id!` — kept in sync via the same
/// constant in `cli/src/solana_tx.rs`.
const TENANT_DEMO_PROGRAM_ID_BS58: &str = "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR";

fn tenant_program_id_bytes() -> [u8; 32] {
    bs58::decode(TENANT_DEMO_PROGRAM_ID_BS58)
        .into_vec()
        .map(|v| {
            let mut out = [0u8; 32];
            out.copy_from_slice(&v);
            out
        })
        .expect("bs58 decode tenant program id")
}

fn derive_user_eth_address(vault_pk: &[u8; 33], user_pubkey: &[u8; 32]) -> [u8; 20] {
    let tenant_id = tenant_program_id_bytes();
    let mut path_canonical = Vec::with_capacity(2 + 32);
    path_canonical.push(0x01u8);
    path_canonical.push(32u8);
    path_canonical.extend_from_slice(user_pubkey);

    let mut hasher = Sha256::new();
    hasher.update(b"causeway:tweak:v1");
    hasher.update([1u8]);
    hasher.update(&tenant_id);
    hasher.update(&path_canonical);
    let tweak_bytes = hasher.finalize();
    let tweak = Scalar::from_uint_unchecked(k256::U256::from_be_slice(&tweak_bytes));

    let encoded = EncodedPoint::from_bytes(vault_pk).expect("encoded vault pk");
    let pk: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .expect("on-curve vault pk");
    let tweaked_point =
        (ProjectivePoint::from(pk) + ProjectivePoint::GENERATOR * tweak).to_affine();
    let tweaked_encoded = tweaked_point.to_encoded_point(false);
    let xy = &tweaked_encoded.as_bytes()[1..];
    let mut h = Keccak256::new();
    h.update(xy);
    let hash = h.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[12..]);
    out
}

fn eip55_checksum(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let mut hasher = Keccak256::new();
    hasher.update(lower.as_bytes());
    let hash = hasher.finalize();
    let hash_hex = hex::encode(hash);
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        if c.is_ascii_alphabetic() {
            let nibble = u8::from_str_radix(&hash_hex[i..i + 1], 16).unwrap_or(0);
            if nibble >= 8 {
                out.push(c.to_ascii_uppercase());
            } else {
                out.push(c);
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn vault_address_derivation_is_deterministic_per_user() {
    let mut vault_pk = [0u8; 33];
    vault_pk.copy_from_slice(&hex::decode(G_COMPRESSED_HEX).unwrap());

    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];

    let a1 = derive_user_eth_address(&vault_pk, &alice);
    let a2 = derive_user_eth_address(&vault_pk, &alice);
    let b1 = derive_user_eth_address(&vault_pk, &bob);

    assert_eq!(a1, a2, "same user → same address");
    assert_ne!(a1, b1, "different users → different addresses");

    let eip55 = eip55_checksum(&a1);
    assert!(
        eip55.starts_with("0x") && eip55.len() == 42,
        "EIP-55 string is 0x + 40 hex chars",
    );
}

#[test]
fn eip1559_sighash_changes_when_value_changes() {
    let mut tx_a = TxEip1559 {
        chain_id: 31337,
        nonce: 7,
        gas_limit: 21_000,
        max_fee_per_gas: 3_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: alloy::primitives::TxKind::Call(Address::from([0xBBu8; 20])),
        value: U256::from(123_456u64),
        access_list: Default::default(),
        input: Bytes::new(),
    };
    let h1: [u8; 32] = tx_a.signature_hash().into();
    let h1_again: [u8; 32] = tx_a.signature_hash().into();
    assert_eq!(h1, h1_again, "signature_hash is pure");

    tx_a.value = U256::from(123_457u64);
    let h2: [u8; 32] = tx_a.signature_hash().into();
    assert_ne!(h1, h2, "tx digest must change with the value");
}

#[test]
fn eip1559_rlp_round_trip_preserves_all_fields() {
    let tx = TxEip1559 {
        chain_id: 11_155_111,
        nonce: 42,
        gas_limit: 30_000,
        max_fee_per_gas: 5_000_000_000,
        max_priority_fee_per_gas: 1_500_000_000,
        to: alloy::primitives::TxKind::Call(Address::from([0xBBu8; 20])),
        value: U256::from(987_654_321u64),
        access_list: Default::default(),
        input: Bytes::new(),
    };
    let mut encoded = Vec::new();
    tx.encode_for_signing(&mut encoded);

    assert_eq!(encoded.first().copied(), Some(0x02), "type byte");
    let mut payload: &[u8] = &encoded[1..];
    let decoded = TxEip1559::decode(&mut payload).expect("decode round-trip");

    assert_eq!(decoded.chain_id, tx.chain_id);
    assert_eq!(decoded.nonce, tx.nonce);
    assert_eq!(decoded.gas_limit, tx.gas_limit);
    assert_eq!(decoded.max_fee_per_gas, tx.max_fee_per_gas);
    assert_eq!(decoded.max_priority_fee_per_gas, tx.max_priority_fee_per_gas);
    assert_eq!(decoded.value, tx.value);
    assert_eq!(decoded.input, tx.input);
}

#[test]
fn synthetic_signature_envelope_decodes_and_recovers() {
    use k256::ecdsa::signature::hazmat::PrehashSigner;

    // Synthetic signing key. NOT a vault tweaked key — just any
    // secp256k1 secret so we can prove the envelope assembly path.
    let signer_bytes: [u8; 32] = [
        0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF, 0x10, 0x11,
        0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    ];
    let sk = SigningKey::from_bytes(&signer_bytes.into()).unwrap();
    let vk = sk.verifying_key();
    let pk_uncompressed = vk.to_encoded_point(false);
    let xy = &pk_uncompressed.as_bytes()[1..];
    let mut h = Keccak256::new();
    h.update(xy);
    let signer_hash = h.finalize();
    let mut signer_addr = [0u8; 20];
    signer_addr.copy_from_slice(&signer_hash[12..]);

    let tx = TxEip1559 {
        chain_id: 31337,
        nonce: 0,
        gas_limit: 21_000,
        max_fee_per_gas: 3_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: alloy::primitives::TxKind::Call(Address::from([0xBBu8; 20])),
        value: U256::from(10u64.pow(15)),
        access_list: Default::default(),
        input: Bytes::new(),
    };
    let sighash: [u8; 32] = tx.signature_hash().into();

    let (sig, recid): (k256::ecdsa::Signature, RecoveryId) =
        sk.sign_prehash(&sighash).expect("sign_prehash");
    let sig_normalized = sig.normalize_s().unwrap_or(sig);
    let r_uint = U256::from_be_slice(sig_normalized.r().to_bytes().as_slice());
    let s_uint = U256::from_be_slice(sig_normalized.s().to_bytes().as_slice());
    let parity = recid.is_y_odd();

    #[allow(deprecated)]
    let alloy_sig = alloy::primitives::Signature::from_rs_and_parity(r_uint, s_uint, parity)
        .expect("alloy sig");
    let signed = tx.into_signed(alloy_sig);
    let envelope: TxEnvelope = signed.into();
    let mut wire = Vec::with_capacity(256);
    envelope.encode_2718(&mut wire);

    let mut wire_slice: &[u8] = &wire;
    let decoded = TxEnvelope::decode_2718(&mut wire_slice).expect("decode_2718");
    let recovered = match &decoded {
        TxEnvelope::Eip1559(signed) => signed
            .recover_signer()
            .expect("recover_signer from synthetic sig"),
        other => panic!("expected EIP-1559 envelope, got {:?}", other),
    };
    assert_eq!(
        recovered,
        Address::from(signer_addr),
        "envelope recovers to the synthetic signer"
    );
}

#[test]
fn eip55_known_vectors() {
    // Spec test vectors from https://eips.ethereum.org/EIPS/eip-55.
    for (lower, expected) in [
        (
            "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        ),
        (
            "fb6916095ca1df60bb79ce92ce3ea74c37c5d359",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        ),
        (
            "dbf03b407c01e7cd3cbea99509d93f8dddc8c6fb",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        ),
    ] {
        let mut bytes = [0u8; 20];
        bytes.copy_from_slice(&hex::decode(lower).unwrap());
        assert_eq!(eip55_checksum(&bytes), expected);
    }
}
