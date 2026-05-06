//! `causeway-demo complete-and-broadcast-sapling` — submit
//! `complete_signing` (with the ed25519-precompile attestation
//! sweep) + broadcast the finalised v5 transaction via lightwalletd.

use anyhow::Result;
use std::path::Path;

pub fn run(_bootstrap_dir: &Path, _network: &str, _request_id: &str) -> Result<()> {
    println!(
        "  complete-and-broadcast-sapling: finalise + broadcast.\n  \
         Steps:\n  \
           1. Build complete_signing ix with SignatureFormat::RedJubjub64.\n  \
           2. Splice ed25519-precompile attestations (one per\n  \
              participating operator) into the same tx.\n  \
           3. Submit on Solana; on-chain canonicality + length check\n  \
              accepts the 64-byte RedJubjub Schnorr sig.\n  \
           4. Coordinator returns the finalised v5 transaction bytes\n  \
              (post apply_signature + apply_binding_signature).\n  \
           5. lightwalletd `SendTransaction` → mined → confirmed."
    );
    Ok(())
}
