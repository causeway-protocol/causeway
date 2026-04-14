-- Per-round operator state. One row per round_id; lookup by
-- (signing_request_pda, attempt_index) is also supported for the
-- "what's the active round for this PDA?" query that the duplicate-
-- dispatch deduplicator needs (spec §8.1).
--
-- The state machine for `state`:
--   'Initialized'   ← row created at BeginSigningRound
--   'InProgress'    ← nonces generated (round-1 commit phase complete)
--   'Terminal::Completed'         ← signature aggregated successfully
--   'Terminal::TimedOut'          ← round-2 timer fired before completion
--   'Terminal::IdentifiableAbort' ← FROST aggregation flagged a bad share
--
-- `nonce_data` is encrypted with the same chacha20poly1305 envelope used
-- for shares. Plaintext FROST nonce material never touches disk.

CREATE TABLE IF NOT EXISTS rounds (
    round_id              BYTEA   PRIMARY KEY,           -- 32 bytes
    signing_request_pda   BYTEA   NOT NULL,              -- 32 bytes
    attempt_index         SMALLINT NOT NULL,             -- 0..=MAX_RETRIES (3)
    participating_bitmask SMALLINT NOT NULL,             -- low 7 bits set per M1 5-of-7
    sighash_to_sign       BYTEA   NOT NULL,              -- 32 bytes
    derivation_path_hash  BYTEA   NOT NULL,              -- 32 bytes

    state                 TEXT    NOT NULL,
    nonce_data            BYTEA,                         -- encrypted; populated in InProgress
    nonce_data_nonce      BYTEA,                         -- 12-byte chacha20 nonce

    final_signature       BYTEA,                         -- 64-80 bytes; Terminal::Completed only
    operator_attestation  BYTEA,                         -- 64-byte ed25519; Terminal::Completed only
    aborted_operator_index SMALLINT,                     -- Terminal::IdentifiableAbort only

    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rounds_pda_attempt
    ON rounds (signing_request_pda, attempt_index);

CREATE INDEX IF NOT EXISTS idx_rounds_active_per_pda
    ON rounds (signing_request_pda)
    WHERE state IN ('Initialized', 'InProgress');

CREATE INDEX IF NOT EXISTS idx_rounds_state
    ON rounds (state);
