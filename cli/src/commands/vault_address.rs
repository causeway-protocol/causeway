//! `causeway-demo vault-address` — print the testnet4 P2TR address that
//! the FROST 5-of-7 quorum controls.
//!
//! The address is the BIP-341 Taproot output of the DKG verifying key
//! with an empty merkle root (key-spend only, no script tree). Send
//! testnet4 BTC to this address and the operators can spend it via a
//! threshold signing round.

use std::path::Path;

use anyhow::{Context, Result};
use causeway_derive::{btc as derive_btc, Network};
use causeway_frost_btc::frost;
use causeway_frost_btc::frost::keys::Tweak;

pub fn run(bootstrap_dir: &Path, network: &str) -> Result<(String, [u8; 32], [u8; 33])> {
    let pkp_hex_path = bootstrap_dir.join("public-key-package.hex");
    let pkp_hex = std::fs::read_to_string(&pkp_hex_path)
        .with_context(|| format!("read {}", pkp_hex_path.display()))?;
    let pkp_bytes = hex::decode(pkp_hex.trim()).context("decode public-key-package hex")?;
    let pkp = frost::keys::PublicKeyPackage::deserialize(&pkp_bytes)
        .context("deserialize PublicKeyPackage")?;

    // Apply BIP-341 TapTweak with no merkle root.
    let tweaked = pkp.clone().tweak::<&[u8]>(None);
    let vk_bytes = tweaked
        .verifying_key()
        .serialize()
        .context("serialize tweaked verifying key")?;
    if vk_bytes.len() != 33 {
        anyhow::bail!(
            "expected 33-byte compressed pubkey from frost, got {}",
            vk_bytes.len()
        );
    }
    let mut tweaked_compressed = [0u8; 33];
    tweaked_compressed.copy_from_slice(&vk_bytes);
    let mut x_only = [0u8; 32];
    x_only.copy_from_slice(&vk_bytes[1..]);

    let net = match network {
        "testnet4" | "testnet" | "signet" => Network::Testnet4,
        "mainnet" => Network::Mainnet,
        other => anyhow::bail!("unsupported network {other}"),
    };
    let address = derive_btc::encode_p2tr(&x_only, net)
        .map_err(|e| anyhow::anyhow!("encode_p2tr: {e}"))?;
    Ok((address, x_only, tweaked_compressed))
}
