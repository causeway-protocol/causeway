//! P2TR address derivation (BIP-341 / BIP-350 bech32m).
//!
//! For a Causeway tenant-derived address:
//! 1. Compute the BIP-341 output key `Q = TapTweak(P_internal)` via
//!    `tweak::compose_two_tweaks`.
//! 2. Take `x_only(Q)` (32 bytes).
//! 3. Encode as a bech32m segwit-v1 address: `hrp || 1 || segwit_v1 || x_only(Q)`.
//!
//! HRPs:
//!   * mainnet: `bc`
//!   * testnet/signet: `tb`
//!   * regtest: `bcrt`

use bech32::{primitives::decode::CheckedHrpstring, Bech32m, Hrp};

use crate::tweak::{compose_two_tweaks, x_only, TweakError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Signet,
    Regtest,
}

impl Network {
    fn hrp(self) -> Hrp {
        match self {
            Network::Mainnet => Hrp::parse_unchecked("bc"),
            Network::Signet => Hrp::parse_unchecked("tb"),
            Network::Regtest => Hrp::parse_unchecked("bcrt"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AddressError {
    #[error("tweak composition failed: {0}")]
    Tweak(#[from] TweakError),
    #[error("bech32m encoding failed: {0}")]
    Encode(String),
}

/// Encode `x_only(Q)` as a bech32m P2TR address. Witness version is 1
/// (Taproot), program is the 32-byte x-only output key.
pub fn encode_p2tr(x_only_output_key: &[u8; 32], network: Network) -> Result<String, AddressError> {
    use bech32::{segwit, Fe32};
    let witness_version = Fe32::try_from(1u8)
        .map_err(|e| AddressError::Encode(format!("invalid witness version: {e}")))?;
    let s = segwit::encode(network.hrp(), witness_version, x_only_output_key)
        .map_err(|e| AddressError::Encode(format!("{e}")))?;
    Ok(s)
}

/// Top-level: from a vault pubkey + tenant context + network → bech32m
/// P2TR address. Byte-identical with the off-chain SDK derivation.
pub fn derive_btc_address(
    vault_pubkey: &[u8; 33],
    asset_id_byte: u8,
    tenant_program_id: &[u8; 32],
    path_canonical: &[u8],
    network: Network,
) -> Result<String, AddressError> {
    let q = compose_two_tweaks(vault_pubkey, asset_id_byte, tenant_program_id, path_canonical)?;
    let x = x_only(&q);
    encode_p2tr(&x, network)
}

/// Decode a bech32m P2TR address back to the 32-byte x-only output key.
/// Used by tests + tooling. Returns `(network_hrp, x_only)`.
pub fn decode_p2tr(address: &str) -> Result<(String, [u8; 32]), AddressError> {
    let parsed = CheckedHrpstring::new::<Bech32m>(address)
        .map_err(|e| AddressError::Encode(format!("checksum/format: {e}")))?;
    let hrp = parsed.hrp().as_str().to_string();
    let mut bytes_iter = parsed.byte_iter();
    let _witness_version = bytes_iter
        .next()
        .ok_or_else(|| AddressError::Encode("missing witness version".into()))?;
    let program: Vec<u8> = bytes_iter.collect();
    if program.len() != 32 {
        return Err(AddressError::Encode(format!(
            "expected 32-byte witness program, got {}",
            program.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&program);
    Ok((hrp, out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::group::GroupEncoding;
    use k256::ProjectivePoint;

    fn vault_one() -> [u8; 33] {
        let gen = ProjectivePoint::GENERATOR.to_affine().to_bytes();
        let mut out = [0u8; 33];
        out.copy_from_slice(gen.as_slice());
        out
    }

    #[test]
    fn signet_address_starts_with_tb1p() {
        let addr = derive_btc_address(
            &vault_one(),
            0,
            &[0x42u8; 32],
            b"\x01\x05alice",
            Network::Signet,
        )
        .unwrap();
        assert!(addr.starts_with("tb1p"), "expected tb1p prefix, got {addr}");
    }

    #[test]
    fn mainnet_address_starts_with_bc1p() {
        let addr = derive_btc_address(
            &vault_one(),
            0,
            &[0x42u8; 32],
            b"\x01\x05alice",
            Network::Mainnet,
        )
        .unwrap();
        assert!(addr.starts_with("bc1p"), "expected bc1p prefix, got {addr}");
    }

    #[test]
    fn regtest_address_starts_with_bcrt1p() {
        let addr = derive_btc_address(
            &vault_one(),
            0,
            &[0x42u8; 32],
            b"\x01\x05alice",
            Network::Regtest,
        )
        .unwrap();
        assert!(addr.starts_with("bcrt1p"), "expected bcrt1p prefix, got {addr}");
    }

    #[test]
    fn round_trip_decode() {
        let addr = derive_btc_address(
            &vault_one(),
            0,
            &[0x42u8; 32],
            b"\x01\x05alice",
            Network::Signet,
        )
        .unwrap();
        let (hrp, x_only_bytes) = decode_p2tr(&addr).unwrap();
        assert_eq!(hrp, "tb");
        assert_eq!(x_only_bytes.len(), 32);
    }

    #[test]
    fn distinct_paths_yield_distinct_addresses() {
        let a = derive_btc_address(&vault_one(), 0, &[0x42u8; 32], b"\x01\x05alice", Network::Signet)
            .unwrap();
        let b = derive_btc_address(&vault_one(), 0, &[0x42u8; 32], b"\x01\x03bob", Network::Signet)
            .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn deterministic_address_for_same_inputs() {
        let a = derive_btc_address(&vault_one(), 0, &[0x42u8; 32], b"\x01\x05alice", Network::Signet)
            .unwrap();
        let b = derive_btc_address(&vault_one(), 0, &[0x42u8; 32], b"\x01\x05alice", Network::Signet)
            .unwrap();
        assert_eq!(a, b);
    }
}
