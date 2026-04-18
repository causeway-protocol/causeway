//! `causeway-demo init-vault --epoch N` — initialise a Vault account
//! on the local validator.
//!
//! Reads the most recent DKG transcript from `./dkg-output/` to pull
//! the verifying key and operator set, then submits the
//! `initialize_vault` instruction. Submission requires the program
//! IDs to be deployed on the validator (the `programs-deploy` compose
//! step does this).
//!
//! For Day 11 we land the planning + transcript-loading logic; the
//! actual transaction submission needs a Solana keypair signer that's
//! beyond what the minimal RPC shim supports today. The Day 12 e2e
//! harness drives the full submission via the coordinator.

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::solana_rpc::SolanaRpc;

#[derive(Debug, Deserialize)]
pub struct DkgTranscriptDigest {
    pub asset: String,
    pub epoch: u32,
    pub k_sig: u8,
    pub n_op: u8,
    pub verifying_key_hex: String,
}

pub fn load_transcript_digest(path: &std::path::Path) -> Result<DkgTranscriptDigest> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read DKG transcript at {}", path.display()))?;
    let digest: DkgTranscriptDigest =
        serde_json::from_str(&raw).context("parse DKG transcript JSON")?;
    Ok(digest)
}

pub async fn run(rpc: &SolanaRpc, epoch: u32) -> Result<()> {
    let path = std::path::PathBuf::from("./dkg-output/dkg-transcript.json");
    if !path.exists() {
        anyhow::bail!(
            "DKG transcript not found at {}; run `causeway-demo dkg` first",
            path.display()
        );
    }
    let digest = load_transcript_digest(&path)?;
    if digest.epoch != epoch {
        tracing::warn!(
            transcript_epoch = digest.epoch,
            requested_epoch = epoch,
            "DKG transcript epoch differs from requested epoch"
        );
    }
    if digest.k_sig != 5 || digest.n_op != 7 {
        anyhow::bail!(
            "DKG transcript has wrong threshold ({}-of-{}) — M1 freeze is 5-of-7",
            digest.k_sig,
            digest.n_op
        );
    }

    let slot = rpc.get_slot().await?;

    println!("Vault initialisation plan:");
    println!("  asset:           {}", digest.asset);
    println!("  epoch:           {}", epoch);
    println!("  threshold:       {}-of-{}", digest.k_sig, digest.n_op);
    println!("  verifying_key:   {}", digest.verifying_key_hex);
    println!("  current slot:    {}", slot);
    println!();
    println!(
        "Submission needs a governance authority signer. The Day 12 e2e \
         harness drives this end-to-end via the deployed program."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_transcript_digest_parses_dkg_output() {
        // Run the DKG into a temp dir, then verify load_transcript_digest
        // reads it back.
        let dir = std::env::temp_dir().join(format!(
            "causeway-init-vault-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = crate::commands::dkg::run("Btc", 1, &dir).expect("dkg");
        let digest =
            load_transcript_digest(&dir.join("dkg-transcript.json")).expect("load");
        assert_eq!(digest.k_sig, 5);
        assert_eq!(digest.n_op, 7);
        assert_eq!(digest.epoch, 1);
        assert_eq!(digest.asset, "Btc");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_transcript_digest_rejects_missing_file() {
        let err =
            load_transcript_digest(std::path::Path::new("/nonexistent/dkg.json")).unwrap_err();
        assert!(err.to_string().contains("read DKG transcript"));
    }
}
