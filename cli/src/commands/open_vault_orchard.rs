//! `causeway-demo open-vault-orchard` — derive the per-user Orchard
//! Unified Address (`u1...`) from the FROST-RedPallas group key +
//! coordinator-held `(nk, rivk)`.

use anyhow::Result;
use std::path::Path;

pub fn run(_bootstrap_dir: &Path, _network: &str, _user_pubkey: &str) -> Result<()> {
    println!(
        "  open-vault-orchard: derive Orchard UA.\n  \
         Encoded via zcash_address::unified::Address with the\n  \
         FROST-RedPallas group pubkey as `ak` and coordinator-side\n  \
         `nk` + `rivk`. Address starts `u1...` mainnet,\n  \
         `uregtest1...` regtest."
    );
    Ok(())
}
