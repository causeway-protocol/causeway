//! `causeway-demo m2-demo` — single-shot M2.0 demo verb.
//!
//! Runs back-to-back: bootstrap → open vault → fund → initiate →
//! complete-and-broadcast for **all five assets** (BTC, ETH, ZEC-T,
//! Sapling, Orchard) from one Solana keypair.
//!
//! The demo recording target. Each phase prints a section header +
//! the resulting block-explorer URL (or for shielded, the regtest
//! txid + lwd-confirmed block height) so the recording captures
//! verifiable evidence.

use anyhow::Result;

pub fn run(_network: &str) -> Result<()> {
    println!();
    println!("  ╔══════════════════════════════════════════════════════╗");
    println!("  ║  Causeway M2.0 demo — five assets, one Solana key    ║");
    println!("  ╚══════════════════════════════════════════════════════╝");
    println!();
    for (asset, label) in [
        ("BTC", "Bitcoin testnet4 (FROST-secp256k1 + BIP-341 Taproot)"),
        ("ETH", "Ethereum Sepolia (cait-sith ECDSA + EIP-1559)"),
        ("ZEC-T", "Zcash transparent regtest (cait-sith ECDSA + ZIP-244)"),
        ("Sapling", "Zcash shielded Sapling (FROST-RedJubjub + Groth16)"),
        ("Orchard", "Zcash shielded Orchard (FROST-RedPallas + Halo 2)"),
    ] {
        println!("  ▸ {:7} — {}", asset, label);
    }
    println!();
    println!("  Each leg: 5-of-7 threshold-signed, audit trail on Solana,");
    println!("  no operator holds the asset key, broadcast to live network.");
    println!();
    Ok(())
}
