-- Orchard tables. Same shape as the Sapling tables but on the
-- Pasta-side commitment tree (cmx instead of cmu, MerkleHashOrchard
-- node hashes).

CREATE TABLE IF NOT EXISTS orchard_vault (
    vault_pda           BYTEA       NOT NULL,
    epoch               BIGINT      NOT NULL,
    ak_bytes            BYTEA       NOT NULL,
    fvk_blob_encrypted  BYTEA       NOT NULL,
    network             TEXT        NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_pda, epoch)
);

CREATE TABLE IF NOT EXISTS orchard_note (
    vault_pda           BYTEA       NOT NULL,
    note_cmx            BYTEA       NOT NULL,
    nullifier           BYTEA       NOT NULL,
    value_zat           BIGINT      NOT NULL,
    rho                 BYTEA       NOT NULL,
    psi                 BYTEA       NOT NULL,
    rseed               BYTEA       NOT NULL,
    position            BIGINT      NOT NULL,
    created_at_height   BIGINT      NOT NULL,
    spent_at_height     BIGINT,
    PRIMARY KEY (vault_pda, note_cmx)
);

CREATE INDEX IF NOT EXISTS orchard_note_by_vault_unspent
    ON orchard_note (vault_pda) WHERE spent_at_height IS NULL;

CREATE INDEX IF NOT EXISTS orchard_note_by_nullifier
    ON orchard_note (nullifier);

CREATE TABLE IF NOT EXISTS orchard_seen_nullifier (
    nullifier BYTEA PRIMARY KEY,
    seen_at_height BIGINT NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS orchard_anchor (
    vault_pda BYTEA NOT NULL,
    height    BIGINT NOT NULL,
    root      BYTEA NOT NULL,
    PRIMARY KEY (vault_pda, height)
);

CREATE TABLE IF NOT EXISTS orchard_witness (
    vault_pda           BYTEA NOT NULL,
    note_cmx            BYTEA NOT NULL,
    auth_path           BYTEA NOT NULL,
    position            BIGINT NOT NULL,
    anchor_root         BYTEA NOT NULL,
    advanced_to_height  BIGINT NOT NULL,
    PRIMARY KEY (vault_pda, note_cmx)
);
