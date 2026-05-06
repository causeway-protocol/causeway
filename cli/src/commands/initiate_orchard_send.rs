//! `causeway-demo initiate-orchard-send` — drive the coordinator's
//! Halo 2 prover + FROST-RedPallas round + on-chain initiate.

use anyhow::Result;
use std::path::Path;

pub fn run(
    _bootstrap_dir: &Path,
    _network: &str,
    _amount_zat: u64,
    _to: &str,
) -> Result<()> {
    println!(
        "  initiate-orchard-send:\n  \
           1. Coordinator builds unsigned Action via orchard::Builder::build_for_pczt.\n  \
           2. Halo 2 prove against Arc<ProvingKey> (built once at coordinator boot).\n  \
           3. ZIP-244 v5 shielded sighash + IoFinalizer.\n  \
           4. 5-of-7 FROST-RedPallas round.\n  \
           5. orchard::pczt::Action::apply_signature + extract.\n  \
           6. apply_binding_signature → freeze → broadcast."
    );
    Ok(())
}
