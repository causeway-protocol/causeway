//! Sapling Groth16 prover host. Loads `sapling-spend.params` and
//! `sapling-output.params` once at coordinator boot via
//! sapling-crypto's typed wrappers (`SpendParameters` /
//! `OutputParameters`), exposes them through `Arc<...>` so per-prove
//! dispatch via `tokio::task::spawn_blocking` can clone the Arc
//! cheaply.
//!
//! Per spike G this takes ~3s release / ~14s debug per prove, so all
//! prove invocations must run on the blocking pool to keep the gRPC
//! executor free.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use sapling_crypto::circuit::{OutputParameters, SpendParameters};

pub struct SaplingProverHost {
    pub spend_params: Arc<SpendParameters>,
    pub output_params: Arc<OutputParameters>,
    pub prove_cache:
        Arc<tokio::sync::Mutex<std::collections::HashMap<[u8; 32], Vec<u8>>>>,
}

impl SaplingProverHost {
    pub async fn load_from_paths(spend_path: &Path, output_path: &Path) -> Result<Self> {
        let spend_path = spend_path.to_path_buf();
        let output_path = output_path.to_path_buf();
        let (spend, output) = tokio::task::spawn_blocking(move || -> Result<_> {
            let f_spend = std::fs::File::open(&spend_path)
                .with_context(|| format!("open {}", spend_path.display()))?;
            let mut r_spend = std::io::BufReader::with_capacity(1 << 20, f_spend);
            let spend_params = SpendParameters::read(&mut r_spend, false)
                .context("parse sapling-spend.params")?;
            let f_out = std::fs::File::open(&output_path)
                .with_context(|| format!("open {}", output_path.display()))?;
            let mut r_out = std::io::BufReader::with_capacity(1 << 20, f_out);
            let output_params =
                OutputParameters::read(&mut r_out, false).context("parse sapling-output.params")?;
            Ok((spend_params, output_params))
        })
        .await
        .context("spawn_blocking join")??;

        Ok(Self {
            spend_params: Arc::new(spend),
            output_params: Arc::new(output),
            prove_cache: Arc::new(tokio::sync::Mutex::new(Default::default())),
        })
    }
}

/// Bounded blocking-task pool for Sapling Groth16 proving.
pub struct ProverPool {
    pub semaphore: Arc<tokio::sync::Semaphore>,
}

impl ProverPool {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(max_concurrent)),
        }
    }
}
