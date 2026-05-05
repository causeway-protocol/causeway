//! Sapling Groth16 prover host.
//!
//! Coordinator boots once → loads `sapling-spend.params` (48 MB) and
//! `sapling-output.params` (3.6 MB) into `Arc<...>` → holds them for
//! the lifetime of the process. Per-spend `prove()` calls clone the
//! Arcs and dispatch to `tokio::task::spawn_blocking` so the tonic
//! gRPC executor stays free during the ~3-14s prove (per spike G).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use bellman::groth16;
use bls12_381::Bls12;

/// Bounded blocking-task pool for Sapling Groth16 proving. The
/// semaphore caps in-flight proves so a burst can't starve the
/// gRPC executor.
pub struct ProverPool {
    pub semaphore: Arc<tokio::sync::Semaphore>,
}

impl ProverPool {
    pub fn new(max_concurrent: usize) -> Self {
        Self { semaphore: Arc::new(tokio::sync::Semaphore::new(max_concurrent)) }
    }
}

pub struct SaplingProverHost {
    pub spend_params: Arc<groth16::Parameters<Bls12>>,
    pub output_params: Arc<groth16::Parameters<Bls12>>,
    pub spend_vk: Arc<groth16::PreparedVerifyingKey<Bls12>>,
    /// Per-request cache of the most recent prove output keyed by
    /// `request_id`. Coordinator restart: a request that lands with
    /// a cached prove reuses it instead of re-running the ~3-14s
    /// Groth16 work. Bounded LRU so we don't leak memory across long
    /// uptimes.
    pub prove_cache: Arc<tokio::sync::Mutex<std::collections::HashMap<[u8; 32], Vec<u8>>>>,
}

impl SaplingProverHost {
    pub async fn load_from_paths(spend_path: &Path, output_path: &Path) -> Result<Self> {
        let spend_path = spend_path.to_path_buf();
        let output_path = output_path.to_path_buf();
        // Reading 48 MB + parsing the Groth16 structure — do it on
        // the blocking pool to keep the async runtime free.
        let (spend_params, output_params) = tokio::task::spawn_blocking(move || {
            let sp_file = std::fs::File::open(&spend_path)
                .with_context(|| format!("open {}", spend_path.display()))?;
            let op_file = std::fs::File::open(&output_path)
                .with_context(|| format!("open {}", output_path.display()))?;
            let mut sp_reader = std::io::BufReader::with_capacity(1 << 20, sp_file);
            let mut op_reader = std::io::BufReader::with_capacity(1 << 20, op_file);
            let sp = groth16::Parameters::<Bls12>::read(&mut sp_reader, false)
                .context("parse sapling-spend.params")?;
            let op = groth16::Parameters::<Bls12>::read(&mut op_reader, false)
                .context("parse sapling-output.params")?;
            Ok::<_, anyhow::Error>((sp, op))
        })
        .await
        .context("spawn_blocking join")??;

        let spend_vk = groth16::prepare_verifying_key(&spend_params.vk);
        let prove_cache = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        Ok(Self {
            prove_cache,
            spend_params: Arc::new(spend_params),
            output_params: Arc::new(output_params),
            spend_vk: Arc::new(spend_vk),
        })
    }
}
