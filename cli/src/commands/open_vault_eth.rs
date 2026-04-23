//! `causeway-demo open-vault-eth` — print the per-user ETH vault
//! address. No on-chain action; pure derivation.
//!
//! Each Solana user gets a distinct ETH address keyed on their
//! pubkey via the Causeway tenant tweak. The address is what users
//! deposit ETH to and what they later spend from via the threshold
//! quorum.

use std::path::Path;

use anyhow::Result;
use solana_sdk::signer::Signer;

use crate::commands::eth_address::derive_user_eth_address;
use crate::solana_tx::load_keypair_from_file;
use crate::ui;

pub fn run(bootstrap_dir: &Path, user_keypair_path: &Path, network: &str) -> Result<()> {
    let user = load_keypair_from_file(user_keypair_path)?;
    let (addr_bytes, addr_eip55, tweaked_compressed) =
        derive_user_eth_address(bootstrap_dir, &user.pubkey())?;

    let explorer = match network {
        "anvil" | "local" => format!("http://localhost:8545 (anvil; no public explorer)"),
        "sepolia" => format!("https://sepolia.etherscan.io/address/{}", addr_eip55),
        "mainnet" => format!("https://etherscan.io/address/{}", addr_eip55),
        other => format!("(no explorer for {other})"),
    };

    ui::banner("Open ETH Vault");
    ui::step("user pubkey:", &ui::cyan(&user.pubkey().to_string()));
    ui::step("network:", network);
    ui::step("vault eth address:", &ui::bold(&ui::green(&addr_eip55)));
    println!();
    ui::step("address bytes (hex):", &hex::encode(addr_bytes));
    ui::step("tweaked secp256k1 pk:", &hex::encode(tweaked_compressed));
    println!();
    ui::step("explorer:", &ui::dim(&explorer));
    println!();
    Ok(())
}
