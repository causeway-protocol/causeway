//! `causeway-demo initiate-sapling-send` — drive the coordinator's
//! shielded prover + FROST round + on-chain `request_signing` for a
//! Sapling spend.

use anyhow::Result;
use std::path::Path;

pub fn run(
    _bootstrap_dir: &Path,
    _network: &str,
    _amount_zat: u64,
    _to: &str,
) -> Result<()> {
    println!(
        "  initiate-sapling-send: orchestrate the shielded spend.\n  \
         Steps:\n  \
           1. Coordinator picks an unspent note (sapling_note table)\n  \
              + matching witness (sapling_witness) for the vault.\n  \
           2. Coordinator builds unsigned spend bundle via PCZT,\n  \
              wires (ak, nsk) into the SNARK witness.\n  \
           3. Groth16 prove (Arc<spend_params>, ~3-14s).\n  \
           4. ZIP-244 v5 shielded sighash → distributed to operators.\n  \
           5. 5-of-7 FROST-RedJubjub round.\n  \
           6. Aggregated signature returned to CLI; on-chain initiate\n  \
              records the binding via tenant_demo::initiate_sapling_send."
    );
    Ok(())
}
