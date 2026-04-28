//! In-memory session map for ECDSA threshold signing flows.
//!
//! Each session corresponds to one signing flow that the coordinator
//! drives end-to-end. Lifecycle:
//!
//!   OpenPresignSession  — insert PresignDriver entry
//!   PumpPresignSession  — repeatedly drive the driver; on Return,
//!                         transition the entry to PresignOutputStashed
//!   OpenSignSession     — read PresignOutputStashed, replace with
//!                         SignDriver entry
//!   PumpSignSession     — repeatedly drive the driver; on Return,
//!                         transition to SignedReady
//!   CloseSession        — drain SignedReady + delete entry
//!
//! All transitions happen inside RPC handlers; the store itself just
//! holds the variants under a Tokio Mutex.

use std::collections::HashMap;
use std::sync::Arc;

use cait_sith::protocol::Protocol;
use cait_sith::{FullSignature, PresignOutput};
use k256::{AffinePoint, Secp256k1};
use tokio::sync::Mutex;

/// Coordinator-chosen session id (32 bytes; deterministic from the
/// SigningRequest PDA + attempt_index).
pub type SessionId = [u8; 32];

/// One session's state, evolving as RPCs land.
///
/// Every active variant carries `asset_byte` so that CloseSession (and
/// any other late-stage handler) can route to the right per-asset
/// state without rediscovering it from request fields. Cleaner than
/// a parallel "session asset" map.
pub enum SessionEntry {
    /// Presign protocol is live; coordinator pumping.
    PresignDriver {
        protocol: Box<dyn Protocol<Output = PresignOutput<Secp256k1>> + Send>,
        /// Cached so OpenSignSession can re-derive.
        tweaked_pk: AffinePoint,
        participants: Vec<cait_sith::protocol::Participant>,
        me: cait_sith::protocol::Participant,
        asset_byte: u8,
    },

    /// Presign returned; PresignOutput stashed locally awaiting Sign open.
    /// PresignOutput contains secret nonce-related material — must
    /// never leave the operator process.
    PresignOutputStashed {
        presign_output: PresignOutput<Secp256k1>,
        tweaked_pk: AffinePoint,
        participants: Vec<cait_sith::protocol::Participant>,
        me: cait_sith::protocol::Participant,
        asset_byte: u8,
    },

    /// Sign protocol is live; coordinator pumping.
    SignDriver {
        protocol: Box<dyn Protocol<Output = FullSignature<Secp256k1>> + Send>,
        tweaked_pk: AffinePoint,
        asset_byte: u8,
    },

    /// Sign returned; final signature ready for CloseSession to drain.
    SignedReady {
        signature: FullSignature<Secp256k1>,
        tweaked_pk: AffinePoint,
        asset_byte: u8,
    },

    /// Terminal error in either phase. CloseSession returns the message.
    Errored {
        message: String,
    },
}

#[derive(Default)]
pub struct EcdsaSessionStore {
    sessions: HashMap<SessionId, Arc<Mutex<SessionEntry>>>,
}

impl EcdsaSessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, id: SessionId, entry: SessionEntry) -> bool {
        if self.sessions.contains_key(&id) {
            return false;
        }
        self.sessions.insert(id, Arc::new(Mutex::new(entry)));
        true
    }

    pub fn get(&self, id: &SessionId) -> Option<Arc<Mutex<SessionEntry>>> {
        self.sessions.get(id).cloned()
    }

    pub fn remove(&mut self, id: &SessionId) -> Option<Arc<Mutex<SessionEntry>>> {
        self.sessions.remove(id)
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }
}
