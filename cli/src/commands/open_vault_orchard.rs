//! `causeway-demo open-vault-orchard` — derive the per-user Orchard
//! payment address from the vault FVK + the coordinator-held
//! `(nk, rivk)` and print it.
//!
//! Reads `<bootstrap_dir>/orchard-vault-fvk.json` (written by
//! `bootstrap-operators-orchard`), reconstructs the FullViewingKey
//! from the `(ak, nk, rivk)` triple, then computes the per-user
//! diversifier via SHA256("causeway:orchard-diversifier:v1" ‖
//! tenant ‖ user ‖ counter)[..11] — same domain tag as
//! `coordinator/src/orchard/diversifier.rs`.

use anyhow::{anyhow, Context, Result};
use orchard::keys::{Diversifier, FullViewingKey, Scope};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::Path;

const DOMAIN_TAG: &[u8] = b"causeway:orchard-diversifier:v1";

#[derive(Deserialize)]
struct OrchardVaultFvkJson {
    ak_hex: String,
    nk_hex: String,
    rivk_hex: String,
    #[serde(default)]
    network: String,
}

pub fn run(bootstrap_dir: &Path, network: &str, user_pubkey_bs58: &str) -> Result<()> {
    let fvk_path = bootstrap_dir.join("orchard-vault-fvk.json");
    let raw = std::fs::read_to_string(&fvk_path)
        .with_context(|| format!("read {}", fvk_path.display()))?;
    let json: OrchardVaultFvkJson =
        serde_json::from_str(&raw).context("parse orchard-vault-fvk.json")?;

    let ak_bytes: [u8; 32] = decode_hex32(&json.ak_hex, "ak_hex")?;
    let nk_bytes: [u8; 32] = decode_hex32(&json.nk_hex, "nk_hex")?;
    let rivk_bytes: [u8; 32] = decode_hex32(&json.rivk_hex, "rivk_hex")?;
    let mut bytes = [0u8; 96];
    bytes[..32].copy_from_slice(&ak_bytes);
    bytes[32..64].copy_from_slice(&nk_bytes);
    bytes[64..96].copy_from_slice(&rivk_bytes);
    let fvk = FullViewingKey::from_bytes(&bytes)
        .ok_or_else(|| anyhow!("FullViewingKey::from_bytes rejected vault triple"))?;

    let tenant_program_id = read_tenant_program_id(bootstrap_dir)?;
    let user_pubkey = solana_sdk::pubkey::Pubkey::try_from(user_pubkey_bs58)
        .map_err(|e| anyhow!("parse user pubkey: {e}"))?
        .to_bytes();

    let div = derive_diversifier(&tenant_program_id, &user_pubkey, 0);
    let addr = fvk.address(div, Scope::External);
    let raw43 = addr.to_raw_address_bytes();

    let hrp = match network {
        "mainnet" => "uorchardmain",
        "testnet" => "uorchardtest",
        "regtest" | "" => "uorchardreg",
        other => anyhow::bail!(
            "unknown orchard network '{other}'; expected regtest|testnet|mainnet"
        ),
    };
    let encoded = bech32::encode::<bech32::Bech32m>(
        bech32::Hrp::parse(hrp).map_err(|e| anyhow!("hrp: {e}"))?,
        &raw43,
    )
    .map_err(|e| anyhow!("bech32m encode: {e}"))?;

    println!("user                : {user_pubkey_bs58}");
    println!("diversifier (hex)   : {}", hex::encode(div.as_array()));
    println!("orchard address     : {encoded}");
    Ok(())
}

fn derive_diversifier(
    tenant_program_id: &[u8; 32],
    user_pubkey: &[u8; 32],
    counter: u8,
) -> Diversifier {
    let mut h = Sha256::new();
    h.update(DOMAIN_TAG);
    h.update(tenant_program_id);
    h.update(user_pubkey);
    h.update([counter]);
    let digest = h.finalize();
    let mut bytes = [0u8; 11];
    bytes.copy_from_slice(&digest[..11]);
    Diversifier::from_bytes(bytes)
}

fn decode_hex32(s: &str, label: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(s).with_context(|| format!("decode hex for {label}"))?;
    if raw.len() != 32 {
        return Err(anyhow!("{label} not 32 bytes (got {})", raw.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

fn read_tenant_program_id(bootstrap_dir: &Path) -> Result<[u8; 32]> {
    let path = bootstrap_dir.join("tenant-program-id.bs58");
    let bs58_str = if path.exists() {
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?
    } else {
        std::env::var("CAUSEWAY_TENANT_PROGRAM_ID_BS58")
            .map_err(|_| anyhow!("set CAUSEWAY_TENANT_PROGRAM_ID_BS58 or write tenant-program-id.bs58"))?
    };
    let id = solana_sdk::pubkey::Pubkey::try_from(bs58_str.trim())
        .map_err(|e| anyhow!("parse tenant program id: {e}"))?;
    Ok(id.to_bytes())
}
