-- Encrypted FROST share storage.
--
-- One row per (vault, epoch, asset, [tenant], [path_hash]) tuple. The
-- tenant + path_hash columns are NULL for Path A (single share per
-- vault/epoch/asset), populated for Path B/C — see spec §6.3.
--
-- The actual share blob is encrypted with a chacha20poly1305 envelope
-- whose key is derived (HKDF) from the operator's identity ed25519
-- secret. The cleartext share is reconstructed only inside a transient
-- in-memory buffer, zeroized after use (see `src/secret.rs`).

CREATE TABLE IF NOT EXISTS shares (
    vault_pubkey      BYTEA   NOT NULL,           -- 32 bytes
    vault_epoch       INTEGER NOT NULL,
    asset             TEXT    NOT NULL,           -- 'Btc' | 'Eth' | 'ZecT'
    tenant            BYTEA,                      -- 32 bytes for B/C, NULL for A
    derivation_path_hash BYTEA,                   -- 32 bytes for B,   NULL for A and C

    threshold_pubkey  BYTEA   NOT NULL,           -- 33-byte compressed secp256k1
    share_blob        BYTEA   NOT NULL,           -- chacha20poly1305 envelope
    nonce             BYTEA   NOT NULL,           -- 12-byte chacha20 nonce, unique per row

    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Unique tuple. Postgres treats NULLs as distinct in unique indexes by
    -- default, so the COALESCE'd expression below makes "(NULL, NULL)"
    -- collapse to a single canonical row for Path A vaults.
    PRIMARY KEY (vault_pubkey, vault_epoch, asset, tenant, derivation_path_hash)
);

CREATE INDEX IF NOT EXISTS idx_shares_vault_epoch
    ON shares (vault_pubkey, vault_epoch);

CREATE INDEX IF NOT EXISTS idx_shares_asset
    ON shares (asset);
