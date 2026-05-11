//! In-memory Sapling note scanner.
//!
//! Streams compact blocks from lightwalletd, trial-decrypts each
//! Sapling output against the vault's IVK, and maintains an
//! `IncrementalWitness` for every detected unspent note.
//!
//! State lives in `ScannerState` behind an `Arc<RwLock<...>>` so the
//! coordinator gRPC handlers can clone notes + paths atomically while
//! the scanner keeps streaming. Persistence is deferred — on restart
//! the scanner replays from height 1.

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use incrementalmerkletree::{
    frontier::CommitmentTree as FrontierTree, witness::IncrementalWitness, Position,
};
use sapling_crypto::{
    keys::{NullifierDerivingKey, PreparedIncomingViewingKey, SaplingIvk},
    note_encryption::{try_sapling_compact_note_decryption, CompactOutputDescription, Zip212Enforcement},
    Anchor, Node, Note,
};
use tokio::sync::RwLock;

use crate::sapling::lwd_subscribe::{pb::CompactBlock, LwdClient};

#[derive(Clone)]
pub struct ScannedNote {
    pub note: Note,
    pub position: Position,
    pub witness: IncrementalWitness<Node, 32>,
    pub created_at_height: u64,
    /// `None` until the scanner observes a spend nullifier matching this note.
    pub spent_at_height: Option<u64>,
    /// 11-byte Sapling diversifier of the note's recipient address.
    /// Lets us partition unspent notes by user without re-decrypting.
    pub recipient_diversifier: [u8; 11],
}

pub struct ScannerState {
    pub tree: FrontierTree<Node, 32>,
    pub notes: Vec<ScannedNote>,
    pub last_seen_height: u64,
    pub current_anchor: Option<(u64, [u8; 32])>,
}

impl ScannerState {
    pub fn new() -> Self {
        Self {
            tree: FrontierTree::empty(),
            notes: Vec::new(),
            last_seen_height: 0,
            current_anchor: None,
        }
    }

    pub fn unspent_notes(&self) -> Vec<&ScannedNote> {
        self.notes.iter().filter(|n| n.spent_at_height.is_none()).collect()
    }

    pub fn unspent_balance_zat(&self) -> u64 {
        self.unspent_notes()
            .iter()
            .map(|n| n.note.value().inner())
            .sum()
    }

    pub fn unspent_notes_for_diversifier(&self, div: &[u8; 11]) -> Vec<&ScannedNote> {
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

#[derive(Clone)]
pub struct SaplingScannerHandle {
    pub state: Arc<RwLock<ScannerState>>,
    pub ivk: SaplingIvk,
    /// NullifierDerivingKey needed to compute our notes' nullifiers
    /// at scan time so we can match against on-chain `CompactSaplingSpend.nf`
    /// and flip `spent_at_height`. The vault FVK provides this; it
    /// never leaves the coordinator process.
    pub nk: NullifierDerivingKey,
}

impl SaplingScannerHandle {
    pub fn new(ivk: SaplingIvk, nk: NullifierDerivingKey) -> Self {
        Self {
            state: Arc::new(RwLock::new(ScannerState::new())),
            ivk,
            nk,
        }
    }

    /// Snapshot a list of unspent notes by value, descending. Returns
    /// `(note, position, merkle_path, anchor_height, anchor_root)`.
    pub async fn pick_note_for_spend(
        &self,
        min_value_zat: u64,
    ) -> Option<(
        Note,
        Position,
        incrementalmerkletree::MerklePath<Node, 32>,
        u64,
        [u8; 32],
    )> {
        let s = self.state.read().await;
        let anchor = s.current_anchor?;
        let mut candidates: Vec<&ScannedNote> = s.unspent_notes();
        candidates.sort_by_key(|n| std::cmp::Reverse(n.note.value().inner()));
        for n in candidates {
            if n.note.value().inner() >= min_value_zat {
                let path = n.witness.path()?;
                // Diagnostic: the merkle path must verify against the anchor we're
                // pairing it with. If they don't agree, zcashd will reject with
                // -25 (missing inputs) even though both look individually sane.
                let cmu_bytes: [u8; 32] = n.note.cmu().to_bytes();
                let leaf_node = Node::from_bytes(cmu_bytes)
                    .into_option()
                    .expect("note cmu must be a valid Node");
                let path_root: Anchor = path.root(leaf_node).into();
                let path_root_bytes = path_root.to_bytes();
                if path_root_bytes != anchor.1 {
                    tracing::error!(
                        position = u64::from(n.position),
                        path_root = %hex::encode(path_root_bytes),
                        anchor_root = %hex::encode(anchor.1),
                        "pick_note_for_spend: path root ≠ anchor root — spend will be rejected"
                    );
                } else {
                    tracing::info!(
                        position = u64::from(n.position),
                        root = %hex::encode(anchor.1),
                        "pick_note_for_spend: path root matches anchor"
                    );
                }
                return Some((n.note.clone(), n.position, path, anchor.0, anchor.1));
            }
        }
        None
    }

    /// Same as `pick_note_for_spend` but restricted to notes addressed to
    /// a specific diversifier (per-user vault address). Returns `None`
    /// when the user has no unspent note ≥ `min_value_zat`.
    pub async fn pick_note_for_spend_by_diversifier(
        &self,
        recipient_diversifier: &[u8; 11],
        min_value_zat: u64,
    ) -> Option<(
        Note,
        Position,
        incrementalmerkletree::MerklePath<Node, 32>,
        u64,
        [u8; 32],
    )> {
        let s = self.state.read().await;
        let anchor = s.current_anchor?;
        let mut candidates: Vec<&ScannedNote> = s.unspent_notes_for_diversifier(recipient_diversifier);
        candidates.sort_by_key(|n| std::cmp::Reverse(n.note.value().inner()));
        for n in candidates {
            if n.note.value().inner() >= min_value_zat {
                let path = n.witness.path()?;
                return Some((n.note.clone(), n.position, path, anchor.0, anchor.1));
            }
        }
        None
    }
}

pub async fn run_scanner_loop(
    handle: SaplingScannerHandle,
    lwd_url: String,
) -> Result<()> {
    let mut lwd = LwdClient::connect(&lwd_url)
        .await
        .with_context(|| format!("connect lwd at {lwd_url}"))?;
    let prepared_ivk = PreparedIncomingViewingKey::new(&handle.ivk);

    // Optional starting height — set via CAUSEWAY_SAPLING_SCANNER_START_HEIGHT
    // env. On mainnet the full ~2.7M-block replay from height 1 is
    // pointless when the vault was funded at some recent block H; the
    // operator can pin `start = H - 1` so the scanner only fetches
    // blocks from H onwards. Defaults to 0 (full replay) on regtest.
    let configured_start: u64 = std::env::var("CAUSEWAY_SAPLING_SCANNER_START_HEIGHT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if configured_start > 0 {
        // Pin scanner past genesis: bootstrap the local FrontierTree
        // from lightwalletd's GetTreeState at `start - 1` so the first
        // cmu we append builds on top of the real chain-wide tree, not
        // an empty one. Without this seed our local anchor never
        // matches the network's, and spends are rejected as missing
        // inputs.
        let seed_height = configured_start - 1;
        let tree_hex = lwd
            .get_sapling_tree_state(seed_height)
            .await
            .with_context(|| format!("seed sapling tree at height {seed_height}"))?;
        let tree_bytes = hex::decode(tree_hex.trim())
            .context("decode sapling_tree hex from lwd")?;
        let seeded_tree: FrontierTree<Node, 32> =
            zcash_primitives::merkle_tree::read_commitment_tree::<Node, _, 32>(
                std::io::Cursor::new(&tree_bytes),
            )
            .context("deserialize sapling commitment tree from lwd")?;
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
                "scanner: seeded commitment tree from lwd GetTreeState"
            );
        }
    }

    loop {
        let tip = match lwd.current_tip().await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "lwd current_tip failed; retry in 5s");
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
        tracing::info!(start, tip, "scanner: pulling compact blocks");
        let mut stream = match lwd.block_range(start, tip).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "block_range failed; retry");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
        };
        loop {
            match stream.message().await {
                Ok(Some(block)) => {
                    if let Err(e) = ingest_block(&handle, &prepared_ivk, &block).await {
                        tracing::warn!(error = %e, "ingest_block failed");
                    }
                }
                Ok(None) => {
                    // End-of-range diagnostic: compare our local tree root
                    // to the network's at the same height. Drift here is
                    // the exact failure mode that surfaces as lwd error
                    // -25 (missing inputs) at broadcast.
                    let (last_h, local_root) = {
                        let s = handle.state.read().await;
                        let root: Anchor = s.tree.root().into();
                        (s.last_seen_height, root.to_bytes())
                    };
                    match lwd.get_sapling_tree_state(last_h).await {
                        Ok(net_hex) => {
                            if let Ok(net_bytes) = hex::decode(net_hex.trim()) {
                                if let Ok(net_tree) = zcash_primitives::merkle_tree::read_commitment_tree::<Node, _, 32>(std::io::Cursor::new(&net_bytes)) {
                                    let net_root: Anchor = net_tree.root().into();
                                    let net_root_b = net_root.to_bytes();
                                    if net_root_b == local_root {
                                        tracing::info!(height = last_h, root = %hex::encode(local_root), "scanner: tree root MATCH against network");
                                    } else {
                                        tracing::error!(
                                            height = last_h,
                                            local = %hex::encode(local_root),
                                            network = %hex::encode(net_root_b),
                                            "scanner: tree root MISMATCH against network — spends will be rejected"
                                        );
                                    }
                                }
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "verify get_sapling_tree_state failed"),
                    }
                    break;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "stream error; reconnecting");
                    break;
                }
            }
        }
    }
}

async fn ingest_block(
    handle: &SaplingScannerHandle,
    prepared_ivk: &PreparedIncomingViewingKey,
    block: &CompactBlock,
) -> Result<()> {
    let height = block.height;
    let mut s = handle.state.write().await;
    for tx in &block.vtx {
        for compact_out in &tx.outputs {
            let cmu_bytes: [u8; 32] = compact_out
                .cmu
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("compact output cmu not 32 bytes"))?;
            let node = Node::from_bytes(cmu_bytes)
                .into_option()
                .ok_or_else(|| anyhow!("cmu not a valid Node bytes"))?;

            let ephemeral_key_bytes: [u8; 32] = compact_out
                .ephemeral_key
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("ephemeral_key not 32 bytes"))?;
            let ciphertext: [u8; 52] = compact_out
                .ciphertext
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("ciphertext not 52 bytes"))?;
            let extracted_cmu = sapling_crypto::note::ExtractedNoteCommitment::from_bytes(&cmu_bytes)
                .into_option()
                .ok_or_else(|| anyhow!("ExtractedNoteCommitment::from_bytes"))?;
            let compact = CompactOutputDescription {
                ephemeral_key: zcash_note_encryption::EphemeralKeyBytes(ephemeral_key_bytes),
                cmu: extracted_cmu,
                enc_ciphertext: ciphertext,
            };
            let decrypted = try_sapling_compact_note_decryption(prepared_ivk, &compact, Zip212Enforcement::On);

            // Bump every active witness with this cmu BEFORE deciding
            // whether to start a new witness for our own output.
            for n in s.notes.iter_mut() {
                if n.spent_at_height.is_none() {
                    let _ = n.witness.append(node);
                }
            }

            if let Some((note, to)) = decrypted {
                // Append to tree first so size() = leaf-index + 1 after
                // the append; from_tree then snapshots that state and
                // future appends advance the witness's frontier.
                s.tree.append(node).map_err(|e| anyhow!("tree append: {e:?}"))?;
                let position = (s.tree.size() - 1) as u64;
                let witness = IncrementalWitness::from_tree(s.tree.clone())
                    .ok_or_else(|| anyhow!("IncrementalWitness::from_tree returned None"))?;
                let recipient_diversifier = to.diversifier().0;
                s.notes.push(ScannedNote {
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
                    "scanner: detected vault note (compact decryption succeeded)"
                );
            } else {
                s.tree
                    .append(node)
                    .map_err(|e| anyhow!("tree append: {e:?}"))?;
            }
        }
        // Process spends — flag any of our notes whose nullifier is in this tx.
        for spend in &tx.spends {
            if spend.nf.len() == 32 {
                let mut spend_nf = [0u8; 32];
                spend_nf.copy_from_slice(&spend.nf);
                for n in s.notes.iter_mut() {
                    if n.spent_at_height.is_none() {
                        let our_nf = n.note.nf(&handle.nk, u64::from(n.position)).0;
                        if our_nf == spend_nf {
                            n.spent_at_height = Some(height);
                            tracing::info!(
                                height,
                                position = u64::from(n.position),
                                "scanner: vault note marked spent (nullifier match)"
                            );
                        }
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
