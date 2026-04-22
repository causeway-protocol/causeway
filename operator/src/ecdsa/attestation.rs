//! I4 attestation for ETH signing flows.
//!
//! Each operator signs the canonical complete_signing payload with
//! its **secp256k1 ETH identity** (separate from the FROST share, see
//! §6.4 of the spec). The on-chain `complete_signing_eth` handler
//! uses the secp256k1 precompile to verify these per-operator
//! signatures and bind each one to the corresponding entry in
//! `vault.eth_operator_addresses`.
//!
//! Distinction from BTC: BTC uses the Ed25519 identity for I4
//! attestation (and the ed25519_program sysvar walk on chain). ETH
//! uses the secp256k1 identity (and the secp256k1_program sysvar
//! walk on chain).
//!
//! The payload bytes are byte-identical to BTC's I4 payload —
//! deliberate. Only the SignatureFormat byte (0=BtcSchnorr64,
//! 1=EthEcdsa65) and the signature_blob bytes (the active 64 or 65
//! bytes) differ between BTC and ETH attestations.

use crate::attestation::{build_payload_hash, AttestationInputs};
use ecdsa::SigningKey as EcdsaSigningKey;
use k256::Secp256k1;
use sha3::{Digest, Keccak256};

/// Sign the I4 payload hash with the operator's secp256k1 ETH
/// identity. Returns (r, s) — the precompile expects 64 bytes; the
/// operator-side caller pairs this with the operator's 20-byte ETH
/// address derived from the same secret.
pub fn sign_eth_attestation(
    eth_secret: &k256::SecretKey,
    inputs: &AttestationInputs<'_>,
) -> [u8; 64] {
    use ecdsa::signature::hazmat::PrehashSigner;
    let payload_hash = build_payload_hash(inputs);
    // The secp256k1 precompile uses the message bytes directly (it
    // hashes them with keccak256 internally). To match what the
    // precompile will verify, we hash the I4 payload with keccak256
    // here too, then sign that prehash.
    let keccak_msg = keccak256(&payload_hash);
    let signing_key: EcdsaSigningKey<Secp256k1> = EcdsaSigningKey::from(eth_secret);
    let signature: ecdsa::Signature<Secp256k1> = signing_key
        .sign_prehash(&keccak_msg)
        .expect("sign_prehash on a 32-byte input never fails");
    let bytes = signature.to_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(bytes.as_slice());
    out
}

/// 20-byte Ethereum address from this operator's ETH identity public key.
pub fn eth_address_from_secret(secret: &k256::SecretKey) -> [u8; 20] {
    let pk = secret.public_key();
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let encoded = pk.to_encoded_point(false);
    let xy = &encoded.as_bytes()[1..];
    let h = keccak256(xy);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..]);
    out
}

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(bytes);
    let h = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&h);
    out
}

/// Pack the (r, s, v) signature into the 80-byte signature_blob
/// slot used by `causeway::state::CompletedSignature`. Returns the
/// blob plus the active length (65 for EthEcdsa65).
pub fn pack_eth_signature_blob(r: &[u8; 32], s: &[u8; 32], v: u8) -> ([u8; 80], u8) {
    let mut blob = [0u8; 80];
    blob[0..32].copy_from_slice(r);
    blob[32..64].copy_from_slice(s);
    blob[64] = v;
    (blob, 65)
}
