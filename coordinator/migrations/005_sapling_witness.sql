-- IncrementalWitness for each spendable Sapling note. Per spike-G's
-- WitnessRecord schema: store the auth path bytes directly rather
-- than persisting the whole BridgeTree, so coordinator restarts
-- avoid full chain rescans.

CREATE TABLE IF NOT EXISTS sapling_witness (
    vault_pda           BYTEA NOT NULL,
    note_cmu            BYTEA NOT NULL,
    -- 32 levels × 32-byte node hashes = 1024 bytes total. Storing as
    -- a flat blob since the consumer (`Builder::add_spend`) wants a
    -- `MerklePath` it can build from the same bytes anyway.
    auth_path           BYTEA NOT NULL,
    -- Position in the Sapling commitment tree.
    position            BIGINT NOT NULL,
    -- The anchor (commitment-tree root) this auth_path is valid against.
    -- Re-org detection: if the live finalized root no longer matches,
    -- the witness is stale and must be regenerated.
    anchor_root         BYTEA NOT NULL,
    -- Block height the witness was last advanced to.
    advanced_to_height  BIGINT NOT NULL,
    PRIMARY KEY (vault_pda, note_cmu)
);
