//! Transcript repository: typed wrapper over the `rounds` Postgres table.
//!
//! The state machine in `round.rs` is the single source of truth for
//! transition rules; this module just persists the result. Every
//! function here is async because Postgres is, and intentionally
//! returns `anyhow::Result` so the gRPC handlers can map errors to
//! their wire protocol uniformly.

use anyhow::{Context, Result};
use sqlx::Row;

use crate::db::DbPool;
use crate::round::{RoundId, RoundState, Terminal};

/// Rich row view returned by `lookup_active`. The state strings come
/// straight from the on-disk encoding — see `state_to_str` /
/// `state_from_str` for the canonical mapping.
#[derive(Debug, Clone)]
pub struct ActiveRound {
    pub round_id: RoundId,
    pub signing_request_pda: [u8; 32],
    pub attempt_index: u8,
    pub participating_bitmask: u8,
    pub sighash_to_sign: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub state: RoundState,
}

/// Cached final-signature payload for replay/resume.
#[derive(Debug, Clone)]
pub struct CompletedRoundPayload {
    pub final_signature: Vec<u8>,
    pub operator_attestation: [u8; 64],
}

/// Insert a fresh row in `Initialized` state. Returns the row count
/// inserted (1 on success; 0 if the round_id already existed and we
/// silently kept the existing row).
pub async fn insert_initialized(
    pool: &DbPool,
    round_id: &RoundId,
    signing_request_pda: &[u8; 32],
    attempt_index: u8,
    participating_bitmask: u8,
    sighash_to_sign: &[u8; 32],
    derivation_path_hash: &[u8; 32],
) -> Result<u64> {
    let result = sqlx::query(
        r#"
        INSERT INTO rounds
            (round_id, signing_request_pda, attempt_index,
             participating_bitmask, sighash_to_sign, derivation_path_hash,
             state)
        VALUES ($1, $2, $3, $4, $5, $6, 'Initialized')
        ON CONFLICT (round_id) DO NOTHING
        "#,
    )
    .bind(&round_id[..])
    .bind(&signing_request_pda[..])
    .bind(attempt_index as i16)
    .bind(participating_bitmask as i16)
    .bind(&sighash_to_sign[..])
    .bind(&derivation_path_hash[..])
    .execute(pool)
    .await
    .context("insert_initialized")?;
    Ok(result.rows_affected())
}

/// Look up the unique non-terminal round for a PDA, if any.
///
/// The partial index `idx_rounds_active_per_pda` covers exactly
/// `state IN ('Initialized', 'InProgress')`, so this query is cheap
/// even with millions of historical rounds.
pub async fn lookup_active(
    pool: &DbPool,
    signing_request_pda: &[u8; 32],
) -> Result<Option<ActiveRound>> {
    let row_opt = sqlx::query(
        r#"
        SELECT round_id, signing_request_pda, attempt_index,
               participating_bitmask, sighash_to_sign,
               derivation_path_hash, state
        FROM rounds
        WHERE signing_request_pda = $1
          AND state IN ('Initialized', 'InProgress')
        LIMIT 1
        "#,
    )
    .bind(&signing_request_pda[..])
    .fetch_optional(pool)
    .await
    .context("lookup_active")?;
    let Some(row) = row_opt else { return Ok(None) };
    Ok(Some(decode_active(row)?))
}

/// Look up a round by its `round_id` directly. Used for replay-on-
/// duplicate-dispatch: the same round_id from another coordinator
/// returns the cached attestation without redoing crypto.
pub async fn lookup_by_round_id(
    pool: &DbPool,
    round_id: &RoundId,
) -> Result<Option<ActiveRound>> {
    let row_opt = sqlx::query(
        r#"
        SELECT round_id, signing_request_pda, attempt_index,
               participating_bitmask, sighash_to_sign,
               derivation_path_hash, state
        FROM rounds
        WHERE round_id = $1
        LIMIT 1
        "#,
    )
    .bind(&round_id[..])
    .fetch_optional(pool)
    .await
    .context("lookup_by_round_id")?;
    let Some(row) = row_opt else { return Ok(None) };
    Ok(Some(decode_active(row)?))
}

/// Atomic transition from `Initialized` → `InProgress`. Other transitions
/// land in `transition_terminal` so the SQL can guard against state
/// reversal at the database level.
pub async fn mark_in_progress(pool: &DbPool, round_id: &RoundId) -> Result<u64> {
    let result = sqlx::query(
        r#"
        UPDATE rounds
        SET state = 'InProgress',
            last_updated_at = NOW()
        WHERE round_id = $1
          AND state = 'Initialized'
        "#,
    )
    .bind(&round_id[..])
    .execute(pool)
    .await
    .context("mark_in_progress")?;
    Ok(result.rows_affected())
}

/// Atomic transition to a terminal state. Returns the row count
/// updated; 0 means we lost the race to another writer (e.g. a parallel
/// timeout firing).
pub async fn transition_terminal(
    pool: &DbPool,
    round_id: &RoundId,
    terminal: Terminal,
    final_signature: Option<&[u8]>,
    operator_attestation: Option<&[u8; 64]>,
) -> Result<u64> {
    let (state_str, aborted_index) = match terminal {
        Terminal::Completed => ("Terminal::Completed", None::<i16>),
        Terminal::TimedOut => ("Terminal::TimedOut", None),
        Terminal::IdentifiableAbort { aborted_operator_index } => (
            "Terminal::IdentifiableAbort",
            Some(aborted_operator_index as i16),
        ),
    };
    let result = sqlx::query(
        r#"
        UPDATE rounds
        SET state = $2,
            final_signature = $3,
            operator_attestation = $4,
            aborted_operator_index = $5,
            last_updated_at = NOW()
        WHERE round_id = $1
          AND state IN ('Initialized', 'InProgress')
        "#,
    )
    .bind(&round_id[..])
    .bind(state_str)
    .bind(final_signature)
    .bind(operator_attestation.map(|a| &a[..]))
    .bind(aborted_index)
    .execute(pool)
    .await
    .context("transition_terminal")?;
    Ok(result.rows_affected())
}

/// Fetch the cached final-signature payload for a `Terminal::Completed`
/// round. Returns `None` if the round isn't completed (or doesn't exist).
pub async fn cached_completed_payload(
    pool: &DbPool,
    round_id: &RoundId,
) -> Result<Option<CompletedRoundPayload>> {
    let row_opt = sqlx::query(
        r#"
        SELECT final_signature, operator_attestation
        FROM rounds
        WHERE round_id = $1
          AND state = 'Terminal::Completed'
        LIMIT 1
        "#,
    )
    .bind(&round_id[..])
    .fetch_optional(pool)
    .await
    .context("cached_completed_payload")?;
    let Some(row) = row_opt else { return Ok(None) };
    let final_signature: Vec<u8> = row.get(0);
    let attestation_bytes: Vec<u8> = row.get(1);
    if attestation_bytes.len() != 64 {
        anyhow::bail!(
            "stored attestation has wrong length: {}",
            attestation_bytes.len()
        );
    }
    let mut attestation = [0u8; 64];
    attestation.copy_from_slice(&attestation_bytes);
    Ok(Some(CompletedRoundPayload {
        final_signature,
        operator_attestation: attestation,
    }))
}

fn decode_active(row: sqlx::postgres::PgRow) -> Result<ActiveRound> {
    let round_id_bytes: Vec<u8> = row.get(0);
    let pda_bytes: Vec<u8> = row.get(1);
    let attempt_index: i16 = row.get(2);
    let participating_bitmask: i16 = row.get(3);
    let sighash_bytes: Vec<u8> = row.get(4);
    let path_hash_bytes: Vec<u8> = row.get(5);
    let state_str: String = row.get(6);

    let mut round_id = [0u8; 32];
    let mut pda = [0u8; 32];
    let mut sighash = [0u8; 32];
    let mut path_hash = [0u8; 32];
    if round_id_bytes.len() == 32 {
        round_id.copy_from_slice(&round_id_bytes);
    } else {
        anyhow::bail!("round_id wrong length: {}", round_id_bytes.len());
    }
    if pda_bytes.len() == 32 {
        pda.copy_from_slice(&pda_bytes);
    } else {
        anyhow::bail!("pda wrong length: {}", pda_bytes.len());
    }
    if sighash_bytes.len() == 32 {
        sighash.copy_from_slice(&sighash_bytes);
    } else {
        anyhow::bail!("sighash wrong length: {}", sighash_bytes.len());
    }
    if path_hash_bytes.len() == 32 {
        path_hash.copy_from_slice(&path_hash_bytes);
    } else {
        anyhow::bail!("path_hash wrong length: {}", path_hash_bytes.len());
    }

    let state = state_from_str(&state_str)
        .ok_or_else(|| anyhow::anyhow!("unknown state: {state_str}"))?;
    Ok(ActiveRound {
        round_id,
        signing_request_pda: pda,
        attempt_index: attempt_index as u8,
        participating_bitmask: participating_bitmask as u8,
        sighash_to_sign: sighash,
        derivation_path_hash: path_hash,
        state,
    })
}

// ---- In-memory repo for tests ------------------------------------------
//
// Mirrors the `lookup_active` / `mark_in_progress` / `transition_terminal`
// contract without touching Postgres. The state machine in `round.rs` is
// the authoritative reference; this struct just records transitions and
// supports the same lookup interface so tests can assert behaviour
// against a deterministic in-memory backing store.

#[derive(Debug, Default)]
pub struct InMemoryTranscriptStore {
    by_round_id: std::collections::BTreeMap<RoundId, ActiveRound>,
    completed: std::collections::BTreeMap<RoundId, CompletedRoundPayload>,
}

impl InMemoryTranscriptStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_initialized(
        &mut self,
        round_id: RoundId,
        signing_request_pda: [u8; 32],
        attempt_index: u8,
        participating_bitmask: u8,
        sighash_to_sign: [u8; 32],
        derivation_path_hash: [u8; 32],
    ) -> bool {
        if self.by_round_id.contains_key(&round_id) {
            return false;
        }
        self.by_round_id.insert(
            round_id,
            ActiveRound {
                round_id,
                signing_request_pda,
                attempt_index,
                participating_bitmask,
                sighash_to_sign,
                derivation_path_hash,
                state: RoundState::Initialized,
            },
        );
        true
    }

    pub fn lookup_active(&self, pda: &[u8; 32]) -> Option<ActiveRound> {
        self.by_round_id
            .values()
            .find(|r| &r.signing_request_pda == pda && !r.state.is_terminal())
            .cloned()
    }

    pub fn lookup_by_round_id(&self, round_id: &RoundId) -> Option<ActiveRound> {
        self.by_round_id.get(round_id).cloned()
    }

    pub fn mark_in_progress(&mut self, round_id: &RoundId) -> bool {
        let Some(r) = self.by_round_id.get_mut(round_id) else {
            return false;
        };
        match crate::round::enter_in_progress(r.state) {
            Ok(next) => {
                r.state = next;
                true
            }
            Err(_) => false,
        }
    }

    pub fn transition_terminal(
        &mut self,
        round_id: &RoundId,
        terminal: Terminal,
        final_signature: Option<Vec<u8>>,
        operator_attestation: Option<[u8; 64]>,
    ) -> bool {
        let Some(r) = self.by_round_id.get_mut(round_id) else {
            return false;
        };
        match crate::round::enter_terminal(r.state, terminal) {
            Ok(next) => {
                r.state = next;
                if let (Some(sig), Some(att)) = (final_signature, operator_attestation) {
                    if matches!(terminal, Terminal::Completed) {
                        self.completed.insert(
                            *round_id,
                            CompletedRoundPayload {
                                final_signature: sig,
                                operator_attestation: att,
                            },
                        );
                    }
                }
                true
            }
            Err(_) => false,
        }
    }

    pub fn cached_completed_payload(
        &self,
        round_id: &RoundId,
    ) -> Option<CompletedRoundPayload> {
        self.completed.get(round_id).cloned()
    }
}

fn state_from_str(s: &str) -> Option<RoundState> {
    Some(match s {
        "Initialized" => RoundState::Initialized,
        "InProgress" => RoundState::InProgress,
        "Terminal::Completed" => RoundState::Terminal(Terminal::Completed),
        "Terminal::TimedOut" => RoundState::Terminal(Terminal::TimedOut),
        "Terminal::IdentifiableAbort" => {
            RoundState::Terminal(Terminal::IdentifiableAbort {
                aborted_operator_index: 0,
            })
        }
        _ => return None,
    })
}
