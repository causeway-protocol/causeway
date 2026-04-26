//! `causeway-demo open-vault-zec` — print the per-user transparent
//! ZEC (`tm…` testnet, `t1…` mainnet) vault address. No on-chain
//! action; pure derivation.
//!
//! Each Solana user gets a distinct t-address keyed on their pubkey
//! via the Causeway tenant tweak with asset byte = 0x02. The address
//! is where users deposit testnet ZEC (TAZ) and what they later
//! spend from via the threshold quorum.

use std::path::Path;

use anyhow::Result;
use solana_sdk::signer::Signer;

use crate::commands::zec_address::derive_user_zec_address;
use crate::solana_tx::load_keypair_from_file;
use crate::ui;

pub fn run(bootstrap_dir: &Path, user_keypair_path: &Path, network: &str) -> Result<()> {
    let user = load_keypair_from_file(user_keypair_path)?;
    let (pkh, t_address, tweaked_compressed) =
        derive_user_zec_address(bootstrap_dir, &user.pubkey(), network)?;

    let explorer = match network {
        "testnet" => format!(
            "https://blockexplorer.one/zcash/testnet/address/{}",
            t_address
        ),
        "mainnet" => format!(
            "https://blockexplorer.one/zcash/mainnet/address/{}",
            t_address
        ),
        "regtest" => format!("(local regtest; no public explorer) {}", t_address),
        other => format!("(no explorer for {other}) {}", t_address),
    };

    ui::banner("Open ZEC Vault");
    ui::step("user pubkey:", &ui::cyan(&user.pubkey().to_string()));
    ui::step("network:", network);
    ui::step("vault t-address:", &ui::bold(&ui::green(&t_address)));
    println!();
    ui::step("pkh (hex):", &hex::encode(pkh));
    ui::step("tweaked secp256k1 pk:", &hex::encode(tweaked_compressed));
    println!();
    ui::step("explorer:", &ui::dim(&explorer));
    println!();
    Ok(())
}
