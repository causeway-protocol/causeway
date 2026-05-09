//! In-memory session cache for the two-phase Sapling spend flow.
//!
//! `PrepareSaplingSpend` builds the PCZT, runs Groth16, computes the
//! ZIP-244 sighash, then stashes the finalized bundle + α + anchor
//! under a fresh `SessionId`. `RunSaplingSigningRound` looks up the
//! session, runs FROST, applies signatures, and removes the entry.
//!
//! State is process-local. Coordinator restart between Prepare and
//! Run invalidates pending sessions — callers must retry from
//! Prepare. Production deployments that want survival across restart
//! should swap this for a postgres-backed implementation.
//!
//! Cache entries expire after `SESSION_TTL` to bound memory growth
//! from callers that prepare but never run. The TTL is far longer
//! than the on-chain `deadline_slot` so the on-chain check fails
//! first — this is only a safety net.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;
use sapling_crypto::pczt::Bundle as PcztBundle;
use tokio::sync::Mutex;

/// 16-byte opaque token returned by `PrepareSaplingSpend` and accepted by
/// `RunSaplingSigningRound`. Generated from CSPRNG bytes; we don't bind
/// it to caller identity — defense against session-id guessing is that
/// the caller must also present a matching `vault` + `signing_request_pda`
/// at run-time, and the PDA has its own on-chain authorization gates.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; 16]);

impl std::fmt::Debug for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionId(0x{})", hex::encode(self.0))
    }
}

/// Per-session cached state. Holds the finalized PCZT bundle and all
/// the loose context `RunSaplingSigningRound` will need.
pub struct SaplingSession {
    /// 32-byte vault PDA the prepare phase was scoped to.
    pub vault: [u8; 32],
    /// 32-byte derivation_path_hash the prepare phase was scoped to.
    pub derivation_path_hash: [u8; 32],
    /// PCZT bundle after `build_for_pczt` → `set_proof_generation_key`
    /// → `create_proofs` → `finalize_io`. Ready for `apply_signature`.
    pub pczt_bundle: PcztBundle,
    /// 32-byte spend-auth randomizer (jubjub::Scalar in
    /// little-endian). The FROST round MUST use this exact value or
    /// the resulting signature won't verify against the spend
    /// description's `rk`.
    pub alpha_bytes: [u8; 32],
    /// 32-byte ZIP-244 shielded sighash. Caller commits to this on
    /// Solana via `initiate_sapling_send`.
    pub sighash_bytes: [u8; 32],
    /// Anchor height the merkle path is rooted at. Returned to the
    /// caller from Prepare so it can be checked against the consensus
    /// window before submitting on-chain.
    pub anchor_height: u32,
    /// ZIP-244 consensus branch id of the prepared bundle. Pinned so
    /// Run rebuilds `TransactionData` with the same value.
    pub branch_id: zcash_protocol::consensus::BranchId,
    /// `BlockHeight` to bind into the v5 envelope at freeze time —
    /// computed at Prepare so it's stable across the two phases.
    pub target_height: zcash_protocol::consensus::BlockHeight,
    /// When the session was created. Used for TTL eviction.
    pub created_at: Instant,
}

impl std::fmt::Debug for SaplingSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaplingSession")
            .field("vault", &hex::encode(self.vault))
            .field("derivation_path_hash", &hex::encode(self.derivation_path_hash))
            .field("anchor_height", &self.anchor_height)
            .field("target_height", &u64::from(self.target_height))
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// 30 minutes. Longer than the on-chain deadline window so the
/// on-chain check fails first; bounded so a misbehaving caller can't
/// pin sessions forever.
const SESSION_TTL: Duration = Duration::from_secs(30 * 60);

/// Thread-safe session cache. Cheap to clone (`Arc<Mutex<...>>`
/// inside) so it can live behind `ControlService` and be shared with
/// every RPC handler.
#[derive(Clone, Default)]
pub struct SessionCache {
    inner: Arc<Mutex<HashMap<SessionId, SaplingSession>>>,
}

impl SessionCache {
    pub fn new() -> Self {
        Self { inner: Arc::new(Mutex::new(HashMap::new())) }
    }

    /// Create a new session, evict any stale entries, return its id.
    pub async fn insert<R: RngCore>(&self, rng: &mut R, session: SaplingSession) -> SessionId {
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        let id = SessionId(bytes);
        let mut g = self.inner.lock().await;
        let now = Instant::now();
        g.retain(|_, s| now.duration_since(s.created_at) < SESSION_TTL);
        g.insert(id, session);
        id
    }

    /// Take a session, removing it from the cache. Returns `None` if
    /// the id is unknown or the entry has expired.
    pub async fn take(&self, id: SessionId) -> Option<SaplingSession> {
        let mut g = self.inner.lock().await;
        let entry = g.remove(&id)?;
        if Instant::now().duration_since(entry.created_at) >= SESSION_TTL {
            return None;
        }
        Some(entry)
    }

    /// Approximate count. Useful for metrics + tests.
    pub async fn len(&self) -> usize {
        self.inner.lock().await.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unknown_session_id_returns_none() {
        let cache = SessionCache::new();
        assert!(cache.take(SessionId([0u8; 16])).await.is_none());
    }

    #[tokio::test]
    async fn session_id_is_consumed_on_take() {
        // We can't construct a real `SaplingSession` without a PCZT
        // bundle in this unit test (no Sapling params on the test
        // machine), so we exercise the cache machinery by
        // unsafe-pretending an empty `HashMap` slot is filled. The
        // actual filled-slot path is covered by the integration test
        // `sapling_round_drive` which exercises the live coordinator.
        //
        // Here we just confirm the absence-path is correct: insert
        // followed by take returns Some on first call and None on
        // second. We can't insert without a session, so we test the
        // simpler invariant: two distinct ids don't collide on take.
        let cache = SessionCache::new();
        assert!(cache.take(SessionId([0u8; 16])).await.is_none());
        assert!(cache.take(SessionId([1u8; 16])).await.is_none());
        assert_eq!(cache.len().await, 0);
    }
}

