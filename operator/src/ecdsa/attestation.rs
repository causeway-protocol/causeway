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
/// identity. Returns 65 bytes: `r || s || v` — the secp256k1 precompile
/// reads `recovery_id` as the byte directly after the 64-byte sig, so
/// we ship them concatenated. The CLI splits these back out before
/// embedding in the precompile ix.
pub fn sign_eth_attestation(
    eth_secret: &k256::SecretKey,
    inputs: &AttestationInputs<'_>,
) -> [u8; 65] {
    let payload_hash = build_payload_hash(inputs);
    // The secp256k1 precompile keccak256-hashes its message argument
    // before verifying ECDSA. So the operator signs over
    // `keccak256(payload_hash)` and the CLI passes `payload_hash`
    // (raw) as the precompile's message — the precompile keccaks it
    // back into what we signed.
    let keccak_msg = keccak256(&payload_hash);

    let signing_key: EcdsaSigningKey<Secp256k1> = EcdsaSigningKey::from(eth_secret);
    let (sig, recid) = signing_key
        .sign_prehash_recoverable(&keccak_msg)
        .expect("sign_prehash_recoverable on a 32-byte input never fails");
    let sig_bytes = sig.to_bytes();
    let recid_byte = recid.to_byte();

    let mut out = [0u8; 65];
    out[..64].copy_from_slice(sig_bytes.as_slice());
    out[64] = recid_byte;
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

/// Pack the DER-encoded ECDSA signature (70-72 bytes) into the
/// 80-byte signature_blob slot. Returns the blob plus the active
/// length. Used for ZEC-T attestations — the on-chain handler stores
/// this DER blob as the aggregate signature, and `broadcast-zec`
/// reads it back, prepends the SIGHASH_ALL byte, and pushes into the
/// scriptSig of input 0 of the v5 transparent tx.
pub fn pack_zec_signature_blob(der_bytes: &[u8]) -> Result<([u8; 80], u8), String> {
    if !(70..=72).contains(&der_bytes.len()) {
        return Err(format!(
            "DER signature length {} out of range [70, 72]",
            der_bytes.len()
        ));
    }
    let mut blob = [0u8; 80];
    blob[..der_bytes.len()].copy_from_slice(der_bytes);
    Ok((blob, der_bytes.len() as u8))
}

/// Build the DER aggregate signature_blob from raw (r, s) — applies
/// low-S normalization en route. cait-sith's threshold sign returns
/// raw scalars without enforcing low-S, so we MUST normalize before
/// DER-encoding (BIP-66 / Zcash consensus rejects high-S).
pub fn pack_zec_signature_blob_from_rs(r: &[u8; 32], s: &[u8; 32]) -> Result<([u8; 80], u8), String> {
    use k256::ecdsa::Signature;
    use k256::elliptic_curve::scalar::FromUintUnchecked;
    use k256::{Scalar, U256};

    let r_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(r));
    let s_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(s));
    let raw = Signature::from_scalars(r_scalar, s_scalar)
        .map_err(|e| format!("invalid (r, s): {e}"))?;
    let normalized = raw.normalize_s().unwrap_or(raw);
    let der = normalized.to_der();
    pack_zec_signature_blob(der.as_bytes())
}
