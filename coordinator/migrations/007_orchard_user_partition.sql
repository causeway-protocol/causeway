-- Per-user partitioning for Orchard notes. The note scanner derives
-- the recipient's 11-byte diversifier as it decrypts each Action and
-- stores it so the GetUserOrchardBalance / PrepareUserOrchardSpend
-- RPCs can partition notes by user without re-decrypting.

ALTER TABLE orchard_note ADD COLUMN IF NOT EXISTS recipient_diversifier BYTEA;

CREATE INDEX IF NOT EXISTS orchard_note_by_user_unspent
    ON orchard_note (vault_pda, recipient_diversifier)
    WHERE spent_at_height IS NULL;
