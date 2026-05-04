-- Index over spent nullifiers. Coordinator marks a note spent when
-- it sees the corresponding nullifier in a mined block — either via
-- its own broadcast or via an off-platform spend (rare, but possible
-- if the FVK is somehow leaked).

CREATE INDEX IF NOT EXISTS sapling_note_by_nullifier
    ON sapling_note (nullifier);

CREATE TABLE IF NOT EXISTS sapling_seen_nullifier (
    nullifier BYTEA PRIMARY KEY,
    seen_at_height BIGINT NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
