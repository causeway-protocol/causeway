//! In-memory Orchard note scanner.
//!
//! Mirror of [`crate::sapling::note_scanner`] against the Pasta-side
//! commitment tree. Streams compact blocks from lightwalletd,
//! trial-decrypts each Orchard Action against the vault's IVK, and
//! maintains an `IncrementalWitness` over `MerkleHashOrchard` for
//! every detected unspent note.
//!
//! State lives in `OrchardScannerState` behind an `Arc<RwLock<...>>`
//! so the coordinator gRPC handlers can clone notes + paths
//! atomically while the scanner keeps streaming.

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use incrementalmerkletree::{
    frontier::CommitmentTree as FrontierTree, witness::IncrementalWitness, Position,
};
use orchard::{
    keys::{FullViewingKey, IncomingViewingKey, PreparedIncomingViewingKey},
    note::ExtractedNoteCommitment,
    note_encryption::{CompactAction, OrchardDomain},
    tree::MerkleHashOrchard,
    Anchor, Note,
};
use tokio::sync::RwLock;
use zcash_note_encryption::try_compact_note_decryption;

use crate::sapling::lwd_subscribe::{pb::CompactBlock, LwdClient};

#[derive(Clone)]
pub struct ScannedOrchardNote {
    pub note: Note,
    pub position: Position,
    pub witness: IncrementalWitness<MerkleHashOrchard, 32>,
    pub created_at_height: u64,
    /// `None` until the scanner observes a spend nullifier matching this note.
    pub spent_at_height: Option<u64>,
    /// 11-byte Orchard diversifier of the note's recipient address.
    /// Lets us partition unspent notes by user without re-decrypting.
    pub recipient_diversifier: [u8; 11],
}

pub struct OrchardScannerState {
    pub tree: FrontierTree<MerkleHashOrchard, 32>,
    pub notes: Vec<ScannedOrchardNote>,
    pub last_seen_height: u64,
    pub current_anchor: Option<(u64, [u8; 32])>,
}

impl OrchardScannerState {
    pub fn new() -> Self {
        Self {
            tree: FrontierTree::empty(),
            notes: Vec::new(),
            last_seen_height: 0,
            current_anchor: None,
        }
    }

    pub fn unspent_notes(&self) -> Vec<&ScannedOrchardNote> {
        self.notes
            .iter()
            .filter(|n| n.spent_at_height.is_none())
            .collect()
    }

    pub fn unspent_balance_zat(&self) -> u64 {
        self.unspent_notes()
            .iter()
            .map(|n| n.note.value().inner())
            .sum()
    }

    pub fn unspent_notes_for_diversifier(&self, div: &[u8; 11]) -> Vec<&ScannedOrchardNote> {
        self.notes
            .iter()
            .filter(|n| n.spent_at_height.is_none() && &n.recipient_diversifier == div)
            .collect()
    }

    pub fn unspent_balance_for_diversifier(&self, div: &[u8; 11]) -> u64 {
        self.unspent_notes_for_diversifier(div)
            .iter()
            .map(|n| n.note.value().inner())
            .sum()
    }
}

impl Default for OrchardScannerState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct OrchardScannerHandle {
    pub state: Arc<RwLock<OrchardScannerState>>,
    pub ivk: IncomingViewingKey,
    /// FullViewingKey needed to compute our notes' nullifiers at scan
    /// time so we can match against on-chain `CompactAction.nullifier`
    /// and flip `spent_at_height`.
    pub fvk: FullViewingKey,
}

impl OrchardScannerHandle {
    pub fn new(ivk: IncomingViewingKey, fvk: FullViewingKey) -> Self {
        Self {
            state: Arc::new(RwLock::new(OrchardScannerState::new())),
            ivk,
            fvk,
        }
    }

    /// Latest block height the scanner has fully ingested. Used to gate
    /// anchor staleness at Prepare + Run: orchard accepts anchors only
    /// within `MAX_NOTE_COMMITMENT_TREE_AGE` (100) blocks of tip, so
    /// callers refuse spends whose anchor is too far behind tip.
    pub async fn tip_height(&self) -> u64 {
        self.state.read().await.last_seen_height
    }

    /// Snapshot one unspent note + its auth-path, by value descending.
    pub async fn pick_note_for_spend(
        &self,
        min_value_zat: u64,
    ) -> Option<(
        Note,
        Position,
        incrementalmerkletree::MerklePath<MerkleHashOrchard, 32>,
        u64,
        [u8; 32],
    )> {
        let s = self.state.read().await;
        let anchor = s.current_anchor?;
        let mut candidates: Vec<&ScannedOrchardNote> = s.unspent_notes();
        candidates.sort_by_key(|n| std::cmp::Reverse(n.note.value().inner()));
        for n in candidates {
            if n.note.value().inner() >= min_value_zat {
                let path = n.witness.path()?;
                let cmx: ExtractedNoteCommitment = n.note.commitment().into();
                let cmx_node = MerkleHashOrchard::from_cmx(&cmx);
                let path_root: Anchor = path.root(cmx_node).into();
                let path_root_bytes = path_root.to_bytes();
                if path_root_bytes != anchor.1 {
                    tracing::error!(
                        position = u64::from(n.position),
                        path_root = %hex::encode(path_root_bytes),
                        anchor_root = %hex::encode(anchor.1),
                        "pick_note_for_spend (orchard): path root ≠ anchor root — skipping note"
                    );
                    continue;
                }
                return Some((n.note, n.position, path, anchor.0, anchor.1));
            }
        }
        None
    }

    pub async fn pick_note_for_spend_by_diversifier(
        &self,
        recipient_diversifier: &[u8; 11],
        min_value_zat: u64,
    ) -> Option<(
        Note,
        Position,
        incrementalmerkletree::MerklePath<MerkleHashOrchard, 32>,
        u64,
        [u8; 32],
    )> {
        let s = self.state.read().await;
        let anchor = s.current_anchor?;
        let mut candidates: Vec<&ScannedOrchardNote> =
            s.unspent_notes_for_diversifier(recipient_diversifier);
        candidates.sort_by_key(|n| std::cmp::Reverse(n.note.value().inner()));
        for n in candidates {
            if n.note.value().inner() >= min_value_zat {
                let path = n.witness.path()?;
                let cmx: ExtractedNoteCommitment = n.note.commitment().into();
                let cmx_node = MerkleHashOrchard::from_cmx(&cmx);
                let path_root: Anchor = path.root(cmx_node).into();
                let path_root_bytes = path_root.to_bytes();
                if path_root_bytes != anchor.1 {
                    tracing::error!(
                        position = u64::from(n.position),
                        path_root = %hex::encode(path_root_bytes),
                        anchor_root = %hex::encode(anchor.1),
                        "pick_note_for_spend_by_diversifier (orchard): path root ≠ anchor root — skipping note"
                    );
                    continue;
                }
                return Some((n.note, n.position, path, anchor.0, anchor.1));
            }
        }
        None
    }
}

pub async fn run_scanner_loop(handle: OrchardScannerHandle, lwd_url: String) -> Result<()> {
    let mut lwd = LwdClient::connect(&lwd_url)
        .await
        .with_context(|| format!("connect lwd at {lwd_url}"))?;
    let prepared_ivk = PreparedIncomingViewingKey::new(&handle.ivk);

    let configured_start: u64 = std::env::var("CAUSEWAY_ORCHARD_SCANNER_START_HEIGHT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if configured_start > 0 {
        let seed_height = configured_start - 1;
        let tree_hex = lwd
            .get_orchard_tree_state(seed_height)
            .await
            .with_context(|| format!("seed orchard tree at height {seed_height}"))?;
        if !tree_hex.trim().is_empty() {
            let tree_bytes =
                hex::decode(tree_hex.trim()).context("decode orchard_tree hex from lwd")?;
            let seeded_tree: FrontierTree<MerkleHashOrchard, 32> =
                zcash_primitives::merkle_tree::read_commitment_tree::<MerkleHashOrchard, _, 32>(
                    std::io::Cursor::new(&tree_bytes),
                )
                .context("deserialize orchard commitment tree from lwd")?;
            let seed_root_bytes = {
                let root: Anchor = seeded_tree.root().into();
                root.to_bytes()
            };
            let mut s = handle.state.write().await;
            if s.last_seen_height < configured_start {
                s.tree = seeded_tree;
                s.current_anchor = Some((seed_height, seed_root_bytes));
                s.last_seen_height = seed_height;
                tracing::info!(
                    start_at = configured_start,
                    seed_height,
                    tree_bytes = tree_bytes.len(),
                    seed_root_hex = %hex::encode(seed_root_bytes),
                    "scanner (orchard): seeded commitment tree from lwd GetTreeState"
                );
            }
        } else {
            tracing::warn!(
                seed_height,
                "scanner (orchard): empty orchard_tree at seed height — assuming pre-NU5"
            );
        }
    }

    loop {
        let tip = match lwd.current_tip().await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "lwd current_tip (orchard) failed; retry in 5s");
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                continue;
            }
        };
        let start = {
            let s = handle.state.read().await;
            s.last_seen_height + 1
        };
        if start > tip {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            continue;
        }
        tracing::debug!(start, tip, "scanner (orchard): pulling compact blocks");
        let mut stream = match lwd.block_range(start, tip).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "block_range (orchard) failed; retry");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
        };
        loop {
            match stream.message().await {
                Ok(Some(block)) => {
                    if let Err(e) = ingest_block(&handle, &prepared_ivk, &block).await {
                        tracing::warn!(error = %e, "ingest_block (orchard) failed");
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(error = %e, "stream error (orchard); reconnecting");
                    break;
                }
            }
        }
    }
}

async fn ingest_block(
    handle: &OrchardScannerHandle,
    prepared_ivk: &PreparedIncomingViewingKey,
    block: &CompactBlock,
) -> Result<()> {
    let height = block.height;
    let mut s = handle.state.write().await;
    for tx in &block.vtx {
        for compact_action in &tx.actions {
            let cmx_bytes: [u8; 32] = compact_action
                .cmx
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("compact action cmx not 32 bytes"))?;
            let cmx_extracted = ExtractedNoteCommitment::from_bytes(&cmx_bytes)
                .into_option()
                .ok_or_else(|| anyhow!("ExtractedNoteCommitment::from_bytes (orchard)"))?;
            let cmx_node = MerkleHashOrchard::from_cmx(&cmx_extracted);

            let nullifier_bytes: [u8; 32] = compact_action
                .nullifier
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("compact action nullifier not 32 bytes"))?;
            let ephemeral_key_bytes: [u8; 32] = compact_action
                .ephemeral_key
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("ephemeral_key not 32 bytes"))?;
            let ciphertext: [u8; 52] = compact_action
                .ciphertext
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("orchard compact action ciphertext not 52 bytes"))?;

            let nullifier = orchard::note::Nullifier::from_bytes(&nullifier_bytes)
                .into_option()
                .ok_or_else(|| anyhow!("Nullifier::from_bytes"))?;
            let action = CompactAction::from_parts(
                nullifier,
                cmx_extracted,
                zcash_note_encryption::EphemeralKeyBytes(ephemeral_key_bytes),
                ciphertext,
            );
            let domain = OrchardDomain::for_compact_action(&action);
            let decrypted = try_compact_note_decryption(&domain, prepared_ivk, &action);

            // Bump every active witness BEFORE deciding whether to
            // start a new witness for our own output.
            for n in s.notes.iter_mut() {
                if n.spent_at_height.is_none() {
                    let _ = n.witness.append(cmx_node);
                }
            }

            if let Some((note, recipient)) = decrypted {
                s.tree
                    .append(cmx_node)
                    .map_err(|e| anyhow!("orchard tree append: {e:?}"))?;
                let position = (s.tree.size() - 1) as u64;
                let witness = IncrementalWitness::from_tree(s.tree.clone())
                    .ok_or_else(|| anyhow!("IncrementalWitness::from_tree (orchard) returned None"))?;
                let recipient_diversifier = *recipient.diversifier().as_array();
                s.notes.push(ScannedOrchardNote {
                    note,
                    position: Position::from(position),
                    witness,
                    created_at_height: height,
                    spent_at_height: None,
                    recipient_diversifier,
                });
                tracing::info!(
                    height,
                    position,
                    diversifier = %hex::encode(recipient_diversifier),
                    "scanner (orchard): detected vault note (compact decryption succeeded)"
                );
            } else {
                s.tree
                    .append(cmx_node)
                    .map_err(|e| anyhow!("orchard tree append: {e:?}"))?;
            }

            // Process spends — orchard puts nullifier + output cmx on
            // the SAME action, so walk every action's nullifier.
            for n in s.notes.iter_mut() {
                if n.spent_at_height.is_none() {
                    let our_nf = n.note.nullifier(&handle.fvk).to_bytes();
                    if our_nf == nullifier_bytes {
                        n.spent_at_height = Some(height);
                        tracing::info!(
                            height,
                            position = u64::from(n.position),
                            "scanner (orchard): vault note marked spent (nullifier match)"
                        );
                    }
                }
            }
        }
    }
    s.last_seen_height = height;
    let root_bytes = {
        let anchor: Anchor = s.tree.root().into();
        anchor.to_bytes()
    };
    s.current_anchor = Some((height, root_bytes));
    Ok(())
}
