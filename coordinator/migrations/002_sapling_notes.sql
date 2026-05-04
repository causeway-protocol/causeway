-- Decrypted Sapling notes scanned from compact blocks. Per-vault.
-- Notes are inserted as the lwd subscription discovers them; spent
-- notes get their `spent_at_height` set so the available-balance
-- query is a simple `WHERE spent_at_height IS NULL`.

CREATE TABLE IF NOT EXISTS sapling_note (
    vault_pda           BYTEA       NOT NULL,
    -- 32-byte note commitment (cmu).
    note_cmu            BYTEA       NOT NULL,
    -- 32-byte nullifier the spend would publish.
    nullifier           BYTEA       NOT NULL,
    -- Plaintext note value in zatoshi.
    value_zat           BIGINT      NOT NULL,
    -- 32-byte rcm (commitment randomness).
    rcm                 BYTEA       NOT NULL,
    -- Position in the commitment tree at the time of insertion.
    position            BIGINT      NOT NULL,
    -- Block height at which this note's commitment landed.
    created_at_height   BIGINT      NOT NULL,
    -- Set when the note is spent. NULL = available.
    spent_at_height     BIGINT,
    PRIMARY KEY (vault_pda, note_cmu)
);

CREATE INDEX IF NOT EXISTS sapling_note_by_vault_unspent
    ON sapling_note (vault_pda) WHERE spent_at_height IS NULL;
