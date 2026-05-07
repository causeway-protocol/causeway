//! Orchard Halo 2 prover host.
//!
//! `orchard::ProvingKey::build()` runs ~50s at coordinator boot
//! (per spike G); held in `Arc<ProvingKey>` for the lifetime of
//! the process. Per-spend prove is ~12s release.

use std::sync::Arc;

use anyhow::{Context, Result};

pub struct OrchardProverHost {
    /// Held opaque to keep the orchard crate's heavy dep tree from
    /// leaking into the rest of the coordinator surface.
    pub proving_key: Arc<orchard::circuit::ProvingKey>,
}

impl OrchardProverHost {
    /// Build the Orchard ProvingKey on coordinator boot. Blocking +
    /// ~50s on first call; coordinator startup runs this on the
    /// blocking pool so the gRPC executor stays free.
    pub async fn build() -> Result<Self> {
        let pk = tokio::task::spawn_blocking(|| orchard::circuit::ProvingKey::build())
            .await
            .context("spawn_blocking ProvingKey::build join")?;
        Ok(Self { proving_key: Arc::new(pk) })
    }
}
