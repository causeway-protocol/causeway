use causeway_reddsa::orchard;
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
    pub nonce: Option<orchard::SigningNonces>,
}
