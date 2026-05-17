//! Write-through bridge between the in-memory Orchard scanner and
//! Postgres (`orchard_note`, `orchard_witness`, `orchard_anchor`).
//!
//! The scanner is the source of truth at runtime — this module exists
//! so a crash mid-stream doesn't lose state. On restart we rehydrate
//! everything from these tables and resume from `last_seen_height + 1`.

use anyhow::Result;
use sqlx::PgPool;

use crate::orchard::anchor;
use crate::orchard::note_scanner::{OrchardScannerHandle, ScannedOrchardNote};
use crate::orchard::note_store::{self, OrchardNoteRow};
use crate::orchard::witness_store::{self, WitnessRecord};

/// Snapshot the scanner's current state and persist note/witness/anchor
/// rows for `vault_pda`. Idempotent — re-running over the same height
/// is a no-op thanks to the table-level UPSERT constraints.
pub async fn flush_scanner_state(
    pool: &PgPool,
    vault_pda: &[u8; 32],
    handle: &OrchardScannerHandle,
) -> Result<()> {
    let s = handle.state.read().await;
    if let Some((height, root)) = s.current_anchor {
        anchor::upsert_anchor(pool, vault_pda, height as i64, &root).await?;
    }
    for n in s.notes.iter() {
        let row = note_row_from_scanned(*vault_pda, n, &handle.fvk);
        note_store::upsert(pool, &row).await?;

        let witness_bytes = serialize_witness_path(n);
        let anchor_root = s.current_anchor.map(|(_, r)| r).unwrap_or([0u8; 32]);
        let wrec = WitnessRecord {
            vault_pda: *vault_pda,
            note_cmx: cmx_bytes_of(n),
            auth_path: witness_bytes,
            position: u64::from(n.position) as i64,
            anchor_root,
            advanced_to_height: s.last_seen_height as i64,
        };
        witness_store::upsert(pool, &wrec).await?;
    }
    Ok(())
}

fn note_row_from_scanned(
    vault_pda: [u8; 32],
    n: &ScannedOrchardNote,
    fvk: &orchard::keys::FullViewingKey,
) -> OrchardNoteRow {
    let cmx = cmx_bytes_of(n);
    let nullifier = n.note.nullifier(fvk).to_bytes();
    let value_zat = n.note.value().inner() as i64;
    let rho = n.note.rho().to_bytes();
    let rseed = *n.note.rseed().as_bytes();
    // `psi` is derived from (rho, rseed) — recoverable from on-chain
    // state. Persist as zeros for forward-compat; consumers re-derive.
    let psi = [0u8; 32];
    OrchardNoteRow {
        vault_pda,
        note_cmx: cmx,
        nullifier,
        value_zat,
        rho,
        psi,
        rseed,
        position: u64::from(n.position) as i64,
        created_at_height: n.created_at_height as i64,
        spent_at_height: n.spent_at_height.map(|h| h as i64),
        recipient_diversifier: Some(n.recipient_diversifier),
    }
}

fn cmx_bytes_of(n: &ScannedOrchardNote) -> [u8; 32] {
    let cmx: orchard::note::ExtractedNoteCommitment = n.note.commitment().into();
    cmx.to_bytes()
}

fn serialize_witness_path(n: &ScannedOrchardNote) -> Vec<u8> {
    let path = match n.witness.path() {
        Some(p) => p,
        None => return Vec::new(),
    };
    let siblings = path.path_elems();
    let mut out = Vec::with_capacity(siblings.len() * 32);
    for sib in siblings {
        out.extend_from_slice(&sib.to_bytes());
    }
    out
}
