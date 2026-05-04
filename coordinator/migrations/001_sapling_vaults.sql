-- Sapling vaults known to this coordinator. One row per
-- (vault_pda, epoch). The FVK material (`nsk`, `nk`, `ovk`, `ivk`)
-- is held off-chain by the coordinator only; encrypted at rest with
-- a chacha20poly1305 key derived from the coordinator's identity
-- keystore. Operators do NOT have access to the FVK; they only
-- ever see FROST shares.

CREATE TABLE IF NOT EXISTS sapling_vault (
    vault_pda           BYTEA       NOT NULL,
    epoch               BIGINT      NOT NULL,
    -- Group public key `ak` from the FROST DKG, hex-encoded for parity
    -- with the bootstrap CLI's on-disk share files.
    ak_bytes            BYTEA       NOT NULL,
    -- Encrypted (`nsk`, `nk`, `ovk`, `ivk`) bundle. Layout: 12-byte nonce
    -- || ciphertext || 16-byte tag. Caller decrypts via
    -- `coordinator::sapling::vault::open_fvk`.
    fvk_blob_encrypted  BYTEA       NOT NULL,
    -- Network the vault lives on. `regtest` | `testnet` | `mainnet`.
    network             TEXT        NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (vault_pda, epoch)
);
