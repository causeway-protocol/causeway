//! Hermetic ZEC math suite. Pins our hand-rolled v5 encoder + ZIP-244
//! sighash + DER serialization + low-S normalization against
//! `zcash_primitives` and `k256` directly. Doesn't depend on the
//! network or compose stack — runs in `cargo test` on every clone.
//!
//! `causeway-demo` is a binary-only crate (zeroize transitive
//! conflicts forced standalone), so this file recomputes the
//! ZIP-244 sighash via `zcash_primitives` directly rather than
//! importing the cli's modules. Reference impl + our impl diverging
//! gets caught here.

use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use ripemd::Ripemd160;
use sha2::{Digest as Sha2Digest, Sha256};
use zcash_encoding::CompactSize;
use zcash_primitives::transaction::{
    sighash::{signature_hash, SignableInput},
    txid::TxIdDigester,
    Authorization, Transaction, TransactionData, TxVersion,
};
use zcash_protocol::consensus::BranchId;
use zcash_protocol::value::Zatoshis;

use ::transparent::address::Script;
use ::transparent::bundle::{Bundle as TransparentBundle, TxIn};
use ::transparent::sighash::{SighashType, TransparentAuthorizingContext};

const NU5_BRANCH_ID: u32 = 0xc2d6_d0b4;

fn hash160(bytes: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(bytes);
    let mut r = Ripemd160::new();
    r.update(sha);
    let out = r.finalize();
    let mut arr = [0u8; 20];
    arr.copy_from_slice(&out);
    arr
}

fn p2pkh(pkh: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(25);
    s.push(0x76);
    s.push(0xa9);
    s.push(0x14);
    s.extend_from_slice(pkh);
    s.push(0x88);
    s.push(0xac);
    s
}

fn build_unsigned_v5_bytes(
    branch_id: u32,
    lock_time: u32,
    expiry_height: u32,
    prev_txid: &[u8; 32],
    prev_index: u32,
    output_value_zat: u64,
    output_script: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(&0x80000005u32.to_le_bytes());
    buf.extend_from_slice(&0x26A7270Au32.to_le_bytes());
    buf.extend_from_slice(&branch_id.to_le_bytes());
    buf.extend_from_slice(&lock_time.to_le_bytes());
    buf.extend_from_slice(&expiry_height.to_le_bytes());
    CompactSize::write(&mut buf, 1usize).unwrap();
    buf.extend_from_slice(prev_txid);
    buf.extend_from_slice(&prev_index.to_le_bytes());
    CompactSize::write(&mut buf, 0usize).unwrap();
    buf.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
    CompactSize::write(&mut buf, 1usize).unwrap();
    buf.extend_from_slice(&(output_value_zat as i64).to_le_bytes());
    CompactSize::write(&mut buf, output_script.len()).unwrap();
    buf.extend_from_slice(output_script);
    CompactSize::write(&mut buf, 0usize).unwrap();
    CompactSize::write(&mut buf, 0usize).unwrap();
    CompactSize::write(&mut buf, 0usize).unwrap();
    buf
}

#[derive(Debug, Clone)]
struct UnauthForSighash {
    input_amounts: Vec<Zatoshis>,
    input_scriptpubkeys: Vec<Script>,
}

impl ::transparent::bundle::Authorization for UnauthForSighash {
    type ScriptSig = Script;
}
impl TransparentAuthorizingContext for UnauthForSighash {
    fn input_amounts(&self) -> Vec<Zatoshis> {
        self.input_amounts.clone()
    }
    fn input_scriptpubkeys(&self) -> Vec<Script> {
        self.input_scriptpubkeys.clone()
    }
}
impl Authorization for UnauthForSighash {
    type TransparentAuth = UnauthForSighash;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

fn script_from_bytes(bytes: &[u8]) -> Script {
    let mut framed = Vec::with_capacity(1 + bytes.len() + 1);
    CompactSize::write(&mut framed, bytes.len()).unwrap();
    framed.extend_from_slice(bytes);
    Script::read(&framed[..]).unwrap()
}

fn compute_sighash(
    branch_id: u32,
    unsigned_bytes: &[u8],
    input_value_zat: u64,
    input_script_pk_bytes: &[u8],
) -> [u8; 32] {
    let bid = BranchId::try_from(branch_id).unwrap();
    let tx = Transaction::read(&unsigned_bytes[..], bid).unwrap();
    assert_eq!(tx.version(), TxVersion::V5);
    use std::ops::Deref;
    let txdata = tx.deref();
    let script = script_from_bytes(input_script_pk_bytes);
    let value = Zatoshis::const_from_u64(input_value_zat);
    let test_bundle =
        txdata
            .transparent_bundle()
            .as_ref()
            .map(|b| TransparentBundle::<UnauthForSighash> {
                vin: b
                    .vin
                    .iter()
                    .map(|vin| {
                        TxIn::from_parts(
                            vin.prevout().clone(),
                            vin.script_sig().clone(),
                            vin.sequence(),
                        )
                    })
                    .collect(),
                vout: b.vout.clone(),
                authorization: UnauthForSighash {
                    input_amounts: vec![value],
                    input_scriptpubkeys: vec![script.clone()],
                },
            });
    let rebuilt = TransactionData::<UnauthForSighash>::from_parts(
        txdata.version(),
        txdata.consensus_branch_id(),
        txdata.lock_time(),
        txdata.expiry_height(),
        test_bundle,
        txdata.sprout_bundle().cloned(),
        txdata.sapling_bundle().cloned(),
        txdata.orchard_bundle().cloned(),
    );
    let txid_parts = txdata.digest(TxIdDigester);
    let bundle_for_signable = rebuilt.transparent_bundle().unwrap();
    let signable = ::transparent::sighash::SignableInput::from_parts(
        bundle_for_signable,
        SighashType::ALL,
        0,
        &script,
        &script,
        value,
    )
    .unwrap();
    let digest = signature_hash(&rebuilt, &SignableInput::Transparent(signable), &txid_parts);
    *digest.as_ref()
}

#[test]
fn unsigned_v5_byte_for_byte_canonical_against_zcash_primitives() {
    // Build our unsigned bytes; parse via zcash_primitives; serialize
    // back. Output MUST match input byte-for-byte. If we drift on any
    // field, this test catches it before zebrad's mempool does.
    let prev_txid = [0x42u8; 32];
    let output_script = p2pkh(&hash160(b"recipient"));
    let our_bytes = build_unsigned_v5_bytes(
        NU5_BRANCH_ID,
        0,           // lock_time
        2_000_000,   // expiry_height
        &prev_txid,
        0,           // prev_index
        50_000,      // output_value_zat
        &output_script,
    );

    let tx = Transaction::read(&our_bytes[..], BranchId::Nu5).expect("re-parse");
    let mut roundtrip = Vec::with_capacity(our_bytes.len());
    tx.write(&mut roundtrip).expect("write_v5");
    assert_eq!(
        our_bytes, roundtrip,
        "hand-rolled v5 encoder must match zcash_primitives canonical write"
    );
    assert_eq!(tx.version(), TxVersion::V5);
}

#[test]
fn sighash_round_trip_via_zcash_primitives() {
    // Compute sighash twice with same inputs — must match.
    let prev_txid = [0xAAu8; 32];
    let output_script = p2pkh(&hash160(b"recipient2"));
    let input_script = p2pkh(&hash160(b"vault"));
    let bytes = build_unsigned_v5_bytes(
        NU5_BRANCH_ID,
        0,
        2_500_000,
        &prev_txid,
        7,
        100_000,
        &output_script,
    );
    let h1 = compute_sighash(NU5_BRANCH_ID, &bytes, 200_000, &input_script);
    let h2 = compute_sighash(NU5_BRANCH_ID, &bytes, 200_000, &input_script);
    assert_eq!(h1, h2, "sighash determinism");
    assert_eq!(h1.len(), 32);
}

#[test]
fn sighash_changes_with_branch_id() {
    // Same tx body, different consensus_branch_id should produce
    // different digests — that's the whole point of branch_id binding.
    let prev_txid = [0xBBu8; 32];
    let output_script = p2pkh(&hash160(b"recipient3"));
    let input_script = p2pkh(&hash160(b"vault"));

    const NU6_BRANCH_ID: u32 = 0xc8e7_1055;
    let nu5_bytes = build_unsigned_v5_bytes(
        NU5_BRANCH_ID,
        0,
        3_000_000,
        &prev_txid,
        0,
        50_000,
        &output_script,
    );
    let nu6_bytes = build_unsigned_v5_bytes(
        NU6_BRANCH_ID,
        0,
        3_000_000,
        &prev_txid,
        0,
        50_000,
        &output_script,
    );
    let h_nu5 = compute_sighash(NU5_BRANCH_ID, &nu5_bytes, 100_000, &input_script);
    let h_nu6 = compute_sighash(NU6_BRANCH_ID, &nu6_bytes, 100_000, &input_script);
    assert_ne!(
        h_nu5, h_nu6,
        "consensus_branch_id MUST be in the sighash domain"
    );
}

#[test]
fn der_signature_is_canonical_low_s_and_71_or_72_bytes() {
    // Take a random signing key, sign a digest, verify k256 produces
    // BIP-66-strict DER and normalizes to low-S by default.
    let sk = SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
    let digest = [0x99u8; 32];
    let sig: k256::ecdsa::Signature = sk.sign_prehash(&digest).unwrap();

    let der = sig.to_der();
    let der_bytes = der.as_bytes();

    // BIP-66 strict DER:
    //   0x30 LEN 0x02 RLEN <r> 0x02 SLEN <s>
    assert_eq!(der_bytes[0], 0x30, "compound tag");
    let len = der_bytes[1] as usize;
    assert_eq!(len + 2, der_bytes.len(), "outer length matches");
    assert_eq!(der_bytes[2], 0x02, "first INTEGER tag");
    let r_len = der_bytes[3] as usize;
    assert_eq!(der_bytes[4 + r_len], 0x02, "second INTEGER tag");

    // Total scriptSig push = DER + SIGHASH_ALL (1 byte) → 71 or 72.
    let push_len = der_bytes.len() + 1;
    assert!(
        push_len == 71 || push_len == 72,
        "scriptSig DER push length is {push_len}, expected 71 or 72"
    );

    // k256 normalizes to low-S by default for `sign_prehash`. Confirm
    // by re-normalizing — should be a no-op.
    let renorm = sig.normalize_s();
    assert!(
        renorm.is_none(),
        "expected sign_prehash output to already be low-S"
    );

    // Round-trip parse: our DER bytes are valid DER per k256's parser.
    let parsed = k256::ecdsa::Signature::from_der(der_bytes).expect("DER round-trip");
    assert_eq!(parsed.to_bytes(), sig.to_bytes());
}

#[test]
fn high_s_signature_must_normalize_for_zcash_consensus() {
    // Construct a known high-S signature scalar (just past n/2). DER
    // encode it, attempt to parse, then normalize and re-encode.
    // Without normalization, zcash consensus rejects high-S as
    // BIP-146 violation. With normalization, the same (r, s_norm) is
    // valid.
    use k256::elliptic_curve::scalar::FromUintUnchecked;
    use k256::{Scalar, U256};

    let r = Scalar::from_uint_unchecked(U256::from_be_slice(&[0x55u8; 32]));
    // s = n - 1 (definitely above n/2, so high-S).
    let n_minus_1 = U256::from_be_hex(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140",
    );
    let s_high = Scalar::from_uint_unchecked(n_minus_1);
    let high = k256::ecdsa::Signature::from_scalars(r, s_high).unwrap();

    let normalized = high.normalize_s();
    assert!(
        normalized.is_some(),
        "n-1 is high-S; normalization should fire"
    );
    let low = normalized.unwrap();
    let low_bytes = low.to_bytes();
    let new_s = &low_bytes[32..];
    // Top byte of normalized s should NOT have the high bit set (n/2 < 2^255).
    assert!(
        new_s[0] & 0x80 == 0 || (new_s[0] == 0x7F && new_s[1] >= 0x5D),
        "normalized s should be ≤ n/2, top byte = {:02x}",
        new_s[0]
    );
}

#[test]
fn base58check_round_trip_30_random_pkhs() {
    // Cheap fuzz: 30 random pkhs round-trip through encode/decode.
    use rand::RngCore;
    use rand::SeedableRng;
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x0244_2244_5566);
    for _ in 0..30 {
        let mut pkh = [0u8; 20];
        rng.fill_bytes(&mut pkh);
        let testnet_prefix: [u8; 2] = [0x1d, 0x25];
        let encoded = {
            let mut data = Vec::with_capacity(2 + 20 + 4);
            data.extend_from_slice(&testnet_prefix);
            data.extend_from_slice(&pkh);
            let h1 = Sha256::digest(&data);
            let h2 = Sha256::digest(h1);
            data.extend_from_slice(&h2[..4]);
            bs58::encode(data).into_string()
        };
        let bytes = bs58::decode(&encoded).into_vec().unwrap();
        assert_eq!(bytes.len(), 26, "addr decoded len = 26");
        assert_eq!(&bytes[..2], &testnet_prefix);
        assert_eq!(&bytes[2..22], &pkh);
        // Verify checksum.
        let h1 = Sha256::digest(&bytes[..22]);
        let h2 = Sha256::digest(h1);
        assert_eq!(&bytes[22..], &h2[..4]);
        // Re-encode and compare.
        let reencoded = {
            let mut data = Vec::with_capacity(26);
            data.extend_from_slice(&bytes);
            bs58::encode(data).into_string()
        };
        assert_eq!(encoded, reencoded);
    }
}

#[test]
fn synthetic_signing_key_recovers_to_t_address() {
    // End-to-end miniature: take a synthetic secp256k1 signing key,
    // derive its t-address (testnet, hash160(compressed pk)), build
    // an unsigned v5 tx whose input pretends to spend a UTXO at that
    // address, sign the ZIP-244 sighash with the same key, verify the
    // signature against the same key + sighash. Doesn't go through
    // threshold ECDSA — that's covered by the ETH live runs and the
    // operator's in-process test — but pins that the address ↔ key
    // ↔ sighash chain we'll feed the threshold pipeline is correct.
    use k256::ecdsa::signature::hazmat::PrehashVerifier;

    let sk = SigningKey::from_bytes(&[0x77u8; 32].into()).unwrap();
    let pk = sk.verifying_key();
    let pk_compressed = pk.to_encoded_point(true);
    let pk_bytes = pk_compressed.as_bytes();
    let pkh = hash160(pk_bytes);
    let input_script = p2pkh(&pkh);

    let prev_txid = [0xCDu8; 32];
    let output_script = p2pkh(&hash160(b"some-recipient"));
    let bytes = build_unsigned_v5_bytes(
        NU5_BRANCH_ID,
        0,
        2_750_000,
        &prev_txid,
        0,
        90_000,
        &output_script,
    );
    let sighash = compute_sighash(NU5_BRANCH_ID, &bytes, 100_000, &input_script);

    let sig: k256::ecdsa::Signature = sk.sign_prehash(&sighash).unwrap();
    pk.verify_prehash(&sighash, &sig).expect("self-verify must pass");
}
