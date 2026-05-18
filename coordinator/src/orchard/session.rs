//! In-memory session cache for the two-phase Orchard spend flow.
//!
//! `PrepareUserOrchardSpend` builds the PCZT bundle, runs Halo 2,
//! computes the ZIP-244 sighash, then stashes the finalized bundle +
//! α + anchor under a fresh `OrchardSessionId`. `RunOrchardSigningRound`
//! looks up the session, runs FROST-RedPallas, applies signatures, and
//! removes the entry.
//!
//! State is process-local. Coordinator restart between Prepare and
//! Run invalidates pending sessions — callers must retry from Prepare.
//! Entries expire after `SESSION_TTL` to bound memory growth.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use orchard::pczt::Bundle as PcztBundle;
use rand::RngCore;
use tokio::sync::Mutex;
use zcash_protocol::consensus::BranchId;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OrchardSessionId(pub [u8; 16]);

impl std::fmt::Debug for OrchardSessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OrchardSessionId(0x{})", hex::encode(self.0))
    }
}

/// Per-session cached state. Holds the unsigned PCZT bundle (post
/// `create_proof` + `finalize_io`) and all loose context the Run
/// phase needs.
pub struct OrchardSession {
    pub vault: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub pczt_bundle: PcztBundle,
    /// Post-shuffle action index of the user's real spend. Orchard
    /// pads + shuffles bundles for indistinguishability; finalize
    /// has to apply_signature at the right index.
    pub spend_action_index: usize,
    /// 32-byte spend-auth randomizer (pallas::Scalar little-endian).
    /// Pulled out of `pczt_bundle.actions()[spend_action_index].spend().alpha()`
    /// after `build_for_pczt`. The FROST round MUST use this value.
    pub alpha_bytes: [u8; 32],
    /// 32-byte ZIP-244 shielded sighash.
    pub sighash_bytes: [u8; 32],
    /// Anchor height the merkle path is rooted at.
    pub anchor_height: u32,
    /// ZIP-244 consensus branch id pinned at Prepare; reused at Run.
    pub branch_id: BranchId,
    /// `BlockHeight` to bind into the v5 envelope at freeze time.
    pub expiry_height: u32,
    pub created_at: Instant,
}

impl std::fmt::Debug for OrchardSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrchardSession")
            .field("vault", &hex::encode(self.vault))
            .field("derivation_path_hash", &hex::encode(self.derivation_path_hash))
            .field("anchor_height", &self.anchor_height)
            .field("expiry_height", &self.expiry_height)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

const SESSION_TTL: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Default)]
pub struct OrchardSessionCache {
    inner: Arc<Mutex<HashMap<OrchardSessionId, OrchardSession>>>,
}

impl OrchardSessionCache {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn insert<R: RngCore>(
        &self,
        rng: &mut R,
        session: OrchardSession,
    ) -> OrchardSessionId {
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        let id = OrchardSessionId(bytes);
        let mut g = self.inner.lock().await;
        let now = Instant::now();
        g.retain(|_, s| now.duration_since(s.created_at) < SESSION_TTL);
        g.insert(id, session);
        id
    }

    pub async fn take(&self, id: OrchardSessionId) -> Option<OrchardSession> {
        let mut g = self.inner.lock().await;
        let entry = g.remove(&id)?;
        if Instant::now().duration_since(entry.created_at) >= SESSION_TTL {
            return None;
        }
        Some(entry)
    }

    /// Non-consuming read of the cached sighash for a session id.
    /// Used by the Run handler to derive the canonical round_id
    /// before calling `take()` inside the round driver. Returns
    /// `None` if the id is unknown or expired.
    pub async fn peek_sighash(&self, id: OrchardSessionId) -> Option<[u8; 32]> {
        let g = self.inner.lock().await;
        let entry = g.get(&id)?;
        if Instant::now().duration_since(entry.created_at) >= SESSION_TTL {
            return None;
        }
        Some(entry.sighash_bytes)
    }

    pub async fn len(&self) -> usize {
        self.inner.lock().await.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unknown_session_id_returns_none() {
        let cache = OrchardSessionCache::new();
        assert!(cache.take(OrchardSessionId([0u8; 16])).await.is_none());
    }

    #[tokio::test]
    async fn session_cache_is_initially_empty() {
        let cache = OrchardSessionCache::new();
        assert_eq!(cache.len().await, 0);
    }
}
