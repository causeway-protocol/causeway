//! `causeway-demo dkg` — run the 5-of-7 FROST DKG ceremony.
//!
//! For the demo we use the in-process variant of the DKG (one process
//! orchestrating all 7 participants). The real production flow has
//! each operator's daemon participate over gRPC; that path is wired
//! up in M2 alongside the per-operator hardware-key story.
//!
//! Output: prints the resulting verifying-key pubkey + transcript hash
//! and writes the per-operator `KeyPackage` blobs to a directory the
//! operator daemons can mount.

use std::path::Path;

use anyhow::{Context, Result};
use causeway_frost_btc::dkg::{outcome_audit_hashes, run_in_process_dkg};

/// 5-of-7 — matches the M1 freeze in the on-chain program and the
/// coordinator's `select_subset`.
pub const M1_K_SIG: u16 = 5;
pub const M1_N_OP: u16 = 7;

pub fn run(asset: &str, epoch: u32, output_dir: &Path) -> Result<DkgResult> {
    tracing::info!(
        ?asset,
        ?epoch,
        ?output_dir,
        "running in-process FROST DKG"
    );
    let outcome = run_in_process_dkg(asset, epoch, M1_K_SIG, M1_N_OP)
        .context("FROST DKG failed")?;

    std::fs::create_dir_all(output_dir)?;

    // Persist per-operator share metadata. The actual `KeyPackage`
    // serialisation goes here in M2; for the demo we just dump the
    // transcript JSON so the share-storage path can be exercised.
    let transcript_path = output_dir.join("dkg-transcript.json");
    let transcript_bytes = outcome.transcript.canonical_bytes();
    std::fs::write(&transcript_path, &transcript_bytes)?;

    let (transcript_hash, commitments_hash) = outcome_audit_hashes(&outcome);
    let verifying_key_hex = outcome.transcript.verifying_key_hex.clone();

    Ok(DkgResult {
        transcript_path: transcript_path.display().to_string(),
        transcript_hash,
        commitments_hash,
        verifying_key_hex,
        n_op: outcome.shares.len(),
    })
}

#[derive(Debug, Clone)]
pub struct DkgResult {
    pub transcript_path: String,
    pub transcript_hash: String,
    pub commitments_hash: String,
    pub verifying_key_hex: String,
    pub n_op: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dkg_produces_a_consistent_outcome() {
        let dir = std::env::temp_dir().join(format!(
            "causeway-dkg-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let result = run("Btc", 1, &dir).expect("dkg");
        assert_eq!(result.n_op, 7);
        // Verifying key is a 33-byte compressed secp256k1 point → 66 hex chars.
        assert_eq!(result.verifying_key_hex.len(), 66);
        // Transcript hash is 32 bytes → 64 hex chars.
        assert_eq!(result.transcript_hash.len(), 64);
        assert_eq!(result.commitments_hash.len(), 64);
        // Transcript file got written.
        assert!(std::path::Path::new(&result.transcript_path).exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
