CREATE TABLE IF NOT EXISTS sapling_anchor (
    vault_pda BYTEA NOT NULL,
    height    BIGINT NOT NULL,
    root      BYTEA NOT NULL,
    PRIMARY KEY (vault_pda, height)
);
