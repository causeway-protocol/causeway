//! `causeway-demo derive-address` — print the testnet4 P2TR address for
//! `(vault_pubkey, tenant_program_id, path)`.
//!
//! For the demo we use a placeholder vault pubkey (the secp256k1
//! generator point) and the committed tenant-demo program ID. A real
//! deploy flow loads `vault_pubkey` from the on-chain `Vault` account
//! and the `tenant_program_id` from the deployed tenant.

use anyhow::Result;
use causeway_derive::{derive_address, AssetId, Network};

/// Hard-coded for the demo. Once `init-vault` runs, the CLI fetches
/// the on-chain `Vault.threshold_pubkey` and uses that instead.
const DEMO_VAULT_PUBKEY: [u8; 33] = [
    // Compressed encoding of the secp256k1 generator point — a known
    // valid pubkey we can use as a placeholder.
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
    0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17,
    0x98,
];

/// `tenant-demo`'s on-chain program ID (committed alongside the source
/// in `programs/tenant-demo/keypair.json`).
const TENANT_DEMO_PROGRAM_ID_BS58: &str = "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR";

pub fn run(path: &str) -> Result<String> {
    let tenant = decode_program_id(TENANT_DEMO_PROGRAM_ID_BS58)?;
    let segments: Vec<&[u8]> = vec![path.as_bytes()];
    let address = derive_address(
        AssetId::Btc,
        &DEMO_VAULT_PUBKEY,
        &tenant,
        &segments,
        Network::Testnet4,
    )?;
    Ok(address)
}

/// Decode a 32-byte base58 program ID. Doesn't pull a full bs58 dep —
/// we hand-roll the small alphabet table since this is the only call
/// site.
fn decode_program_id(s: &str) -> Result<[u8; 32]> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut decoded = vec![0u8; 32 + 8]; // some headroom for leading-zero handling
    let mut top = decoded.len();
    let bytes = s.as_bytes();
    for &c in bytes {
        let idx = ALPHABET
            .iter()
            .position(|&a| a == c)
            .ok_or_else(|| anyhow::anyhow!("bad bs58 char: {}", c as char))?;
        let mut carry = idx as u32;
        for j in (top..decoded.len()).rev() {
            carry += (decoded[j] as u32) * 58;
            decoded[j] = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            top -= 1;
            decoded[top] = (carry & 0xFF) as u8;
            carry >>= 8;
        }
    }
    // Account for leading '1's → leading zero bytes.
    let mut leading_zeros = 0;
    for &c in bytes {
        if c == b'1' {
            leading_zeros += 1;
        } else {
            break;
        }
    }
    let result_start = top.saturating_sub(leading_zeros);
    let result = &decoded[result_start..];
    if result.len() != 32 {
        anyhow::bail!(
            "decoded program id length {} != 32 (input '{}')",
            result.len(),
            s
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(result);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_program_id_round_trips_for_known_pubkey() {
        let bytes = decode_program_id(TENANT_DEMO_PROGRAM_ID_BS58).unwrap();
        assert_eq!(bytes.len(), 32);
        // The generated tenant-demo keypair lives at
        // programs/tenant-demo/keypair.json. We assert the decoded
        // bytes are non-zero and stable.
        assert_ne!(bytes, [0u8; 32]);
        let bytes_again = decode_program_id(TENANT_DEMO_PROGRAM_ID_BS58).unwrap();
        assert_eq!(bytes, bytes_again);
    }

    #[test]
    fn rejects_invalid_bs58_chars() {
        let err = decode_program_id("0OIl").unwrap_err();
        assert!(err.to_string().contains("bad bs58"));
    }

    #[test]
    fn produces_testnet4_p2tr_address() {
        let addr = run("alice").expect("derive");
        assert!(
            addr.starts_with("tb1p"),
            "expected tb1p prefix, got {addr}"
        );
    }

    #[test]
    fn distinct_paths_yield_distinct_addresses() {
        let a = run("alice").unwrap();
        let b = run("bob").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn deterministic_address_for_same_path() {
        let a = run("alice").unwrap();
        let b = run("alice").unwrap();
        assert_eq!(a, b);
    }
}
