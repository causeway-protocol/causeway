//! Per-user transparent ZEC (`tm…` testnet, `t1…` mainnet) address
//! derivation.
//!
//! Inputs:
//!   * vault threshold pubkey (33-byte compressed secp256k1) — read
//!     from `bootstrap/public-key-zec.hex`
//!   * tenant program id (32 bytes) — committed `tenant-demo` program ID
//!   * derivation path canonical bytes — for the per-user demo this is
//!     `[0x01, 0x20, ...alice.pubkey]` (single-segment user pubkey)
//!
//! Output: 20-byte pubkey hash + Base58Check-encoded `tm…` / `t1…` string.
//!
//! Math (mirrors `coordinator::compute_tweaked_zec_pubkey`, identical
//! shape to ETH except for the asset byte):
//!
//!     P_int = vault_pk + t_causeway · G
//!         where t_causeway = SHA256("causeway:tweak:v1" || 0x02
//!                                    || tenant_program_id
//!                                    || derivation_path_canonical) mod n
//!     pkh   = RIPEMD160(SHA256(compressed(P_int)))
//!     addr  = Base58Check(network_prefix || pkh)
//!
//! Unlike ETH, the t-address depends on the COMPRESSED public key
//! (incl. parity prefix). The tweaked point is deterministic, so its
//! parity is fixed for the lifetime of the vault — no instability from
//! low-S normalization (which mutates signatures, not keys).

use std::path::Path;

use anyhow::{Context, Result};
use k256::elliptic_curve::scalar::FromUintUnchecked;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{EncodedPoint, ProjectivePoint, PublicKey, Scalar, U256};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::solana_tx::tenant_demo_program_id;

/// Network prefix bytes for transparent P2PKH addresses
/// (Zcash protocol §5.6.1.1).
pub const TESTNET_P2PKH_PREFIX: [u8; 2] = [0x1d, 0x25]; // "tm…"
pub const MAINNET_P2PKH_PREFIX: [u8; 2] = [0x1c, 0xb8]; // "t1…"

/// Pick the right prefix bytes for a network name.
pub fn network_prefix(network: &str) -> Result<[u8; 2]> {
    match network {
        "testnet" | "regtest" => Ok(TESTNET_P2PKH_PREFIX),
        "mainnet" => Ok(MAINNET_P2PKH_PREFIX),
        other => anyhow::bail!("unknown zec network '{other}', expected testnet|mainnet|regtest"),
    }
}

/// Derive the per-user transparent ZEC vault address for `(vault_pubkey,
/// tenant, path_canonical)`. Returns `(20-byte pkh, base58check
/// address string, 33-byte compressed tweaked pubkey)`.
pub fn derive_user_zec_address(
    bootstrap_dir: &Path,
    user_pubkey: &solana_sdk::pubkey::Pubkey,
    network: &str,
) -> Result<([u8; 20], String, [u8; 33])> {
    let vault_pk = read_zec_vault_pubkey(bootstrap_dir)?;
    let tenant_id = tenant_demo_program_id()?.to_bytes();

    let user_bytes: [u8; 32] = user_pubkey.to_bytes();
    let mut path_canonical = Vec::with_capacity(2 + 32);
    path_canonical.push(0x01u8); // 1 segment
    path_canonical.push(32u8); // segment length
    path_canonical.extend_from_slice(&user_bytes);

    let tweaked = compute_tweaked(&vault_pk, &tenant_id, &path_canonical)?;
    let pkh = hash160(&tweaked);
    let prefix = network_prefix(network)?;
    let addr_str = base58check_encode(&prefix, &pkh);
    Ok((pkh, addr_str, tweaked))
}

pub fn read_zec_vault_pubkey(bootstrap_dir: &Path) -> Result<[u8; 33]> {
    let path = bootstrap_dir.join("public-key-zec.hex");
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("read {}", path.display()))?;
    let bytes = hex::decode(raw.trim()).context("decode public-key-zec hex")?;
    if bytes.len() != 33 {
        anyhow::bail!("public-key-zec.hex must be 33 bytes, got {}", bytes.len());
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Compute the tweaked vault public key for ZEC-T (asset byte = 0x02).
///
/// `vault_pk + t·G` where `t = SHA256("causeway:tweak:v1" || 0x02 ||
/// tenant_program_id || derivation_path_canonical) mod n`.
pub fn compute_tweaked(
    vault_pubkey: &[u8; 33],
    tenant_program_id: &[u8; 32],
    derivation_path_canonical: &[u8],
) -> Result<[u8; 33]> {
    let mut hasher = Sha256::new();
    hasher.update(b"causeway:tweak:v1");
    hasher.update([2u8]); // AssetId::ZecT = 2
    hasher.update(tenant_program_id);
    hasher.update(derivation_path_canonical);
    let tweak_bytes = hasher.finalize();
    let tweak = Scalar::from_uint_unchecked(U256::from_be_slice(&tweak_bytes));

    let encoded =
        EncodedPoint::from_bytes(vault_pubkey).context("decode vault pubkey")?;
    let pk: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .context("invalid vault pubkey on curve")?;
    let tweaked_point =
        (ProjectivePoint::from(pk) + ProjectivePoint::GENERATOR * tweak).to_affine();
    let tweaked_encoded = tweaked_point.to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(tweaked_encoded.as_bytes());
    Ok(out)
}

/// Bitcoin-style HASH160 = RIPEMD160(SHA256(bytes)).
pub fn hash160(bytes: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(bytes);
    let mut r = Ripemd160::new();
    r.update(sha);
    let out = r.finalize();
    let mut arr = [0u8; 20];
    arr.copy_from_slice(&out);
    arr
}

/// Base58Check-encode `prefix || payload || checksum` where
/// `checksum = SHA256(SHA256(prefix || payload))[..4]`.
pub fn base58check_encode(prefix: &[u8; 2], payload: &[u8; 20]) -> String {
    let mut data = Vec::with_capacity(2 + 20 + 4);
    data.extend_from_slice(prefix);
    data.extend_from_slice(payload);
    let h1 = Sha256::digest(&data);
    let h2 = Sha256::digest(h1);
    data.extend_from_slice(&h2[..4]);
    bs58::encode(data).into_string()
}

/// Decode a Base58Check t-address string. Returns `(prefix, pkh)` on
/// success. Used by `parse_t_address` in `zec_tx` (Day 2) but exposed
/// here so the negative tests can drive bad inputs through it.
pub fn base58check_decode(s: &str) -> Result<([u8; 2], [u8; 20])> {
    let bytes = bs58::decode(s)
        .into_vec()
        .context("base58 decode failed")?;
    if bytes.len() != 2 + 20 + 4 {
        anyhow::bail!(
            "t-address must be 26 bytes after base58 decode, got {}",
            bytes.len()
        );
    }
    let body = &bytes[..22];
    let cksum = &bytes[22..];
    let h1 = Sha256::digest(body);
    let h2 = Sha256::digest(h1);
    if &h2[..4] != cksum {
        anyhow::bail!("t-address checksum mismatch");
    }
    let mut prefix = [0u8; 2];
    prefix.copy_from_slice(&body[..2]);
    let mut payload = [0u8; 20];
    payload.copy_from_slice(&body[2..]);
    Ok((prefix, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::pubkey::Pubkey;

    /// SECP256K1 generator point (compressed). Convenient on-curve
    /// pubkey for tests without bringing up the bootstrap pipeline.
    const G_COMPRESSED_HEX: &str =
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn write_zec_pubkey(dir: &std::path::Path, hex_str: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("public-key-zec.hex"), hex_str).unwrap();
    }

    fn tmpdir() -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("causeway-zec-test-{nanos}"));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn base58check_round_trip_known_mainnet_vector() {
        // t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs is a publicly-known
        // burn-style address (all-zero pkh) — round-trip MUST recover
        // 1c b8 prefix and zero pkh.
        let known = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs";
        let (prefix, pkh) = base58check_decode(known).expect("decode");
        assert_eq!(prefix, MAINNET_P2PKH_PREFIX);
        assert_eq!(pkh, [0u8; 20]);
        let reencoded = base58check_encode(&MAINNET_P2PKH_PREFIX, &pkh);
        assert_eq!(reencoded, known);
    }

    #[test]
    fn base58check_round_trip_known_testnet_vector() {
        // tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU — historical testnet
        // address with stable pkh 3535cd15...
        let known = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
        let (prefix, pkh) = base58check_decode(known).expect("decode");
        assert_eq!(prefix, TESTNET_P2PKH_PREFIX);
        assert_eq!(
            hex::encode(pkh),
            "3535cd15f4209a68a92d1dcd59e949d6c656fc99"
        );
        let reencoded = base58check_encode(&TESTNET_P2PKH_PREFIX, &pkh);
        assert_eq!(reencoded, known);
    }

    #[test]
    fn base58check_decode_rejects_bad_checksum() {
        // Flip the last char of a known-good address to corrupt the
        // checksum.
        let bad = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLba"; // ends 'a' not 's'
        assert!(base58check_decode(bad).is_err());
    }

    #[test]
    fn derive_user_zec_address_is_deterministic_per_user() {
        let dir = tmpdir();
        write_zec_pubkey(&dir, G_COMPRESSED_HEX);
        let alice = Pubkey::new_from_array([0x11u8; 32]);
        let bob = Pubkey::new_from_array([0x22u8; 32]);

        let (alice_pkh1, alice_addr1, alice_tweak1) =
            derive_user_zec_address(&dir, &alice, "testnet").expect("alice 1");
        let (alice_pkh2, alice_addr2, alice_tweak2) =
            derive_user_zec_address(&dir, &alice, "testnet").expect("alice 2");
        let (bob_pkh, bob_addr, _) =
            derive_user_zec_address(&dir, &bob, "testnet").expect("bob");

        assert_eq!(alice_pkh1, alice_pkh2, "same user → same pkh");
        assert_eq!(alice_addr1, alice_addr2, "same user → same address");
        // Review #37: tweaked pubkey is fully deterministic, so its
        // y-parity is fixed; the compressed bytes (incl. 0x02/0x03
        // prefix) must be byte-for-byte identical across calls.
        assert_eq!(
            alice_tweak1, alice_tweak2,
            "tweaked pubkey is parity-stable"
        );
        assert_ne!(alice_pkh1, bob_pkh, "different users → different pkh");
        assert_ne!(
            alice_addr1, bob_addr,
            "different users → different address"
        );
        assert!(
            alice_addr1.starts_with("tm"),
            "testnet addresses start with 'tm', got {alice_addr1}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn testnet_and_mainnet_prefixes_produce_different_addresses() {
        let dir = tmpdir();
        write_zec_pubkey(&dir, G_COMPRESSED_HEX);
        let alice = Pubkey::new_from_array([0x33u8; 32]);

        let (_, addr_test, _) =
            derive_user_zec_address(&dir, &alice, "testnet").unwrap();
        let (_, addr_main, _) =
            derive_user_zec_address(&dir, &alice, "mainnet").unwrap();

        assert!(addr_test.starts_with("tm"), "testnet starts with tm");
        assert!(addr_main.starts_with("t1"), "mainnet starts with t1");
        assert_ne!(addr_test, addr_main);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unknown_network_rejected() {
        assert!(network_prefix("garbage").is_err());
        assert!(network_prefix("").is_err());
    }
}
