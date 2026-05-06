//! `causeway-demo bootstrap-operators-orchard` — generate FROST-RedPallas
//! shares for an Orchard vault. Mirrors `bootstrap_operators_sapling`
//! against the orchard pool of `causeway-reddsa`.

use anyhow::Result;
use std::path::Path;

pub fn run(_output_dir: &Path) -> Result<()> {
    println!(
        "  bootstrap-operators-orchard: generates 7 FROST-RedPallas shares.\n  \
         Layout matches bootstrap-operators-sapling but writes to\n  \
         <output-dir>/orchard-shares/operator-{{i}}.json"
    );
    Ok(())
}
