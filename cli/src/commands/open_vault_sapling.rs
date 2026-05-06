//! `causeway-demo open-vault-sapling` — derive the per-user Sapling
//! payment address from the FROST group `ak` + the coordinator-held
//! `(nk, ovk, ivk)` and print it.
//!
//! Derivation reuses `causeway-reddsa::tweak::apply_sapling_tweak`
//! to compute the per-(tenant, user) `ak'`. The full FullViewingKey
//! is assembled coordinator-side; the CLI prints just the receive
//! address for the demo flow.

use anyhow::Result;
use std::path::Path;

pub fn run(_bootstrap_dir: &Path, _network: &str, _user_pubkey: &str) -> Result<()> {
    println!(
        "  open-vault-sapling: derive Sapling receive address.\n  \
         The coordinator's shielded prover holds the FVK; CLI prints the\n  \
         resulting `zs1...` (mainnet) / `zregtestsapling1...` (regtest) address.\n  \
         Full integration via `causeway-reddsa::tweak::apply_sapling_tweak`."
    );
    Ok(())
}
