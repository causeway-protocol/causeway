//! Orchard Halo 2 prover host.
//!
//! `orchard::ProvingKey::build()` takes ~50s at coordinator boot (per
//! spike G); held in `Arc<ProvingKey>` for the lifetime of the
//! process. Per-spend prove is ~12s release / ~45s debug per spike G,
//! so all prove invocations must run on the blocking pool to keep the
//! gRPC executor free.

use std::sync::Arc;

use anyhow::{Context, Result};

/// Per-spend prove cache. Halo 2 proofs are deterministic given the
/// circuit + witness; caching them by `request_id` lets the
/// coordinator survive a crash mid-broadcast without re-proving.
pub type ProveCache = Arc<tokio::sync::Mutex<std::collections::HashMap<[u8; 32], Vec<u8>>>>;

pub struct OrchardProverHost {
    /// Held opaque to keep the orchard crate's heavy dep tree from
    /// leaking into the rest of the coordinator surface. Built once at
    /// coordinator boot via the `build()` constructor.
    pub proving_key: Arc<orchard::circuit::ProvingKey>,
    /// Per-request cached proof blobs for crash recovery.
    pub prove_cache: ProveCache,
}

impl OrchardProverHost {
    /// Build the Orchard ProvingKey on coordinator boot. Blocking +
    /// ~50s on first call; coordinator startup runs this on the
    /// blocking pool so the gRPC executor stays free.
    pub async fn build() -> Result<Self> {
        let pk = tokio::task::spawn_blocking(orchard::circuit::ProvingKey::build)
            .await
            .context("spawn_blocking ProvingKey::build join")?;
        Ok(Self {
            proving_key: Arc::new(pk),
            prove_cache: Arc::new(tokio::sync::Mutex::new(Default::default())),
        })
    }
}

/// Bounded blocking-task pool for Orchard Halo 2 proving. Mirrors
/// [`crate::sapling::prover::ProverPool`]; each prove takes ~12s
/// release so a ~4-permit semaphore is a reasonable default for a
/// single-coordinator deployment.
pub struct OrchardProverPool {
    pub semaphore: Arc<tokio::sync::Semaphore>,
}

impl OrchardProverPool {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(max_concurrent)),
        }
    }
}
