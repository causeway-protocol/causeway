//! `causeway-demo complete-and-broadcast-orchard` — same shape as
//! complete_and_broadcast_sapling with `SignatureFormat::RedPallas64`.

use anyhow::Result;
use std::path::Path;

pub fn run(_bootstrap_dir: &Path, _network: &str, _request_id: &str) -> Result<()> {
    println!(
        "  complete-and-broadcast-orchard: same shape as sapling but\n  \
         with SignatureFormat::RedPallas64. Coordinator returns the\n  \
         finalised v5 tx with the orchard.actions array; lightwalletd\n  \
         broadcasts it."
    );
    Ok(())
}
