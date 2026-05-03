//! Per-round transient state.

use causeway_reddsa::sapling;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RoundError {
    #[error("no such round id")]
    NoSuchRound,
    #[error("nonce already consumed for this round (replay or double-sign attempt)")]
    NonceAlreadyConsumed,
    #[error("frost: {0}")]
    Frost(String),
}

pub struct RoundState {
    /// Per-round signing nonce. `take()` consumes it on round 2 so a
    /// replay attempt fails with `NonceAlreadyConsumed`.
    pub nonce: Option<sapling::SigningNonces>,
}
