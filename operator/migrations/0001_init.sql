-- Causeway operator initial migration.
--
-- Sets up the schema version table and a trivial sentinel row so a
-- freshly-installed operator has a non-empty database to point at.
-- Real schemas (shares, rounds) land in subsequent migrations.

CREATE TABLE IF NOT EXISTS operator_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO operator_meta (key, value)
VALUES ('schema_initialised_at', NOW()::TEXT)
ON CONFLICT (key) DO NOTHING;
