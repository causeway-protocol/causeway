//! Top-level Orchard spend orchestrator.
//!
//! Two public entry points (mirror of Sapling):
//!
//!   - `build_threshold_signed_orchard_spend` — single-shot, used by
//!     integration tests + the `BuildAndSignOrchardSpend` RPC. Pulls
//!     note + witness from the scanner, runs the full pipeline.
//!
//!   - `prepare_orchard_spend` — phase 1 of the two-phase flow.
//!     Builds PCZT, runs Halo 2 prove, computes ZIP-244 sighash,
//!     finalize_io, stashes everything in the session cache, returns
//!     `(session_id, sighash, anchor_height)` so the caller can commit
//!     on-chain via `initiate_orchard_send` before the FROST round.
//!     `run_signing_round_for_session` is phase 2.
//!
//! The pipeline matches the spike's test 23 byte-for-byte:
//!   build_for_pczt → create_proof → extract_effects → v5_signature_hash
//!   → finalize_io → FROST-RedPallas round → apply_signature →
//!   extract → apply_binding_signature → freeze.

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use ff::PrimeField;
use orchard::keys::FullViewingKey;
use orchard::tree::{MerkleHashOrchard, MerklePath as OrchardMerklePath};
use orchard::{Address as OrchardAddress, Anchor, Note};
use orchard::pczt::Bundle as PcztBundle;
use rand::rngs::OsRng;
use rand::RngCore;
use zcash_protocol::consensus::BranchId;

use crate::orchard::builder::{self, BuildSpendInputs, UnsignedOrchardBundle};
use crate::orchard::finalize::{apply_signature, extract_and_freeze, FinalisedOrchardTx};
use crate::orchard::note_scanner::OrchardScannerHandle;
use crate::orchard::prover::{OrchardProverHost, OrchardProverPool};
use crate::orchard::round::{run_orchard_round, OrchardRoundInputs};
use crate::orchard::session::{OrchardSession, OrchardSessionCache, OrchardSessionId};
use crate::orchard::sighash::compute_shielded_sighash;
use crate::orchard::state::MAX_ANCHOR_AGE_BLOCKS;

pub struct ShieldedOrchardSpendInputs<'a> {
    pub vault_fvk: FullViewingKey,
    pub vault_payment_address: OrchardAddress,
    pub note: Note,
    pub merkle_path: OrchardMerklePath,
    pub anchor: Anchor,
    pub recipient: OrchardAddress,
    pub amount_zat: u64,
    pub fee_zat: u64,
    pub pubkey_package: &'a causeway_reddsa::orchard::PublicKeyPackage,
    pub operator_endpoints: &'a [String; 7],
    pub anchor_height: u32,
    pub branch_id: BranchId,
    /// Scanner handle for re-checking anchor freshness at Run time.
    pub scanner: &'a OrchardScannerHandle,
    /// Bounded Halo 2 prove concurrency.
    pub prover_pool: Arc<OrchardProverPool>,
}

pub struct ShieldedOrchardSpendOutput {
    pub raw_tx: Vec<u8>,
    pub txid: [u8; 32],
    pub sighash: [u8; 32],
}

/// Single-shot Orchard spend. Used by the regtest e2e test +
/// BuildAndSignOrchardSpend RPC. Runs the full pipeline (no two-phase
/// session intermission).
pub async fn build_threshold_signed_orchard_spend(
    prover: Arc<OrchardProverHost>,
    inputs: ShieldedOrchardSpendInputs<'_>,
) -> Result<ShieldedOrchardSpendOutput> {
    check_anchor_freshness(inputs.scanner, inputs.anchor_height, "build (single-shot)").await?;
    let expiry_height = inputs.anchor_height + 40;

    // ---- Build unsigned PCZT bundle ----
    let unsigned = builder::build_unsigned_pczt(BuildSpendInputs {
        vault_fvk: inputs.vault_fvk.clone(),
        vault_payment_address: inputs.vault_payment_address,
        note: inputs.note.clone(),
        merkle_path: inputs.merkle_path.clone(),
        anchor: inputs.anchor,
        recipient: inputs.recipient,
        amount_zat: inputs.amount_zat,
        fee_zat: inputs.fee_zat,
        anchor_height: inputs.anchor_height,
        _marker: std::marker::PhantomData,
    })?;
    let mut pczt = unsigned.pczt;
    let spend_action_index = unsigned.spend_action_index;

    // ---- Halo 2 prove (blocking pool, ~12s release) ----
    let _permit = inputs
        .prover_pool
        .semaphore
        .clone()
        .acquire_owned()
        .await
        .context("acquire orchard prover permit (single-shot)")?;
    let prover_arc = prover.clone();
    let pczt = tokio::task::spawn_blocking(move || -> Result<PcztBundle> {
        let mut sys_rng = OsRng;
        pczt.create_proof(prover_arc.proving_key.as_ref(), &mut sys_rng)
            .map_err(|e| anyhow!("orchard create_proof: {e:?}"))?;
        Ok(pczt)
    })
    .await
    .context("spawn_blocking join")??;
    let mut pczt = pczt;
    drop(_permit);

    // ---- ZIP-244 v5 shielded sighash (BEFORE finalize_io) ----
    let sighash_bytes = compute_shielded_sighash(&pczt, inputs.branch_id, expiry_height)?;

    // ---- finalize_io sets bsk ----
    let mut rng = OsRng;
    pczt.finalize_io(sighash_bytes, &mut rng)
        .map_err(|e| anyhow!("orchard finalize_io: {e:?}"))?;

    // ---- Pull α from PCZT, drive FROST round ----
    let alpha_bytes = extract_alpha_bytes(&pczt, spend_action_index)?;
    // Single-shot path (used by Rust e2e + BuildAndSignOrchardSpend
    // RPC). No on-chain SigningRequest PDA exists here, so we use
    // sighash as the round-id label — operators don't validate it
    // against on-chain state in this flow.
    let mut round_id = [0u8; 32];
    round_id.copy_from_slice(&sighash_bytes);
    let round_outcome = run_orchard_round(OrchardRoundInputs {
        round_id,
        sighash_to_sign: sighash_bytes,
        operator_endpoints: inputs.operator_endpoints,
        participating_bitmask: 0b001_1111,
        pubkey_package: inputs.pubkey_package,
        alpha_bytes,
        signing_request_pda: [0u8; 32],
        attempt_index: 0,
    })
    .await
    .context("run_orchard_round")?;

    // ---- Apply signature → binding sig → freeze ----
    apply_signature(&mut pczt, spend_action_index, sighash_bytes, round_outcome.signature)?;
    let finalised = extract_and_freeze(pczt, sighash_bytes, inputs.branch_id, expiry_height)?;

    Ok(ShieldedOrchardSpendOutput {
        raw_tx: finalised.raw_tx,
        txid: finalised.txid,
        sighash: sighash_bytes,
    })
}

/// Phase 1 of the two-phase flow. Builds PCZT, runs Halo 2 prove,
/// computes ZIP-244 sighash, finalize_io, stashes in cache. Returns
/// `(session_id, sighash, anchor_height)`.
pub struct PrepareOrchardSpendInputs<'a> {
    pub vault_fvk: FullViewingKey,
    pub vault_payment_address: OrchardAddress,
    pub note: Note,
    pub merkle_path: OrchardMerklePath,
    pub anchor: Anchor,
    pub recipient: OrchardAddress,
    pub amount_zat: u64,
    pub fee_zat: u64,
    pub anchor_height: u32,
    pub branch_id: BranchId,
    pub vault_pda: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub scanner: &'a OrchardScannerHandle,
    pub prover_pool: Arc<OrchardProverPool>,
}

pub async fn prepare_orchard_spend(
    prover: Arc<OrchardProverHost>,
    cache: &OrchardSessionCache,
    inputs: PrepareOrchardSpendInputs<'_>,
) -> Result<(OrchardSessionId, [u8; 32], u32)> {
    check_anchor_freshness(inputs.scanner, inputs.anchor_height, "prepare").await?;
    let expiry_height = inputs.anchor_height + 40;

    let unsigned = builder::build_unsigned_pczt(BuildSpendInputs {
        vault_fvk: inputs.vault_fvk.clone(),
        vault_payment_address: inputs.vault_payment_address,
        note: inputs.note,
        merkle_path: inputs.merkle_path,
        anchor: inputs.anchor,
        recipient: inputs.recipient,
        amount_zat: inputs.amount_zat,
        fee_zat: inputs.fee_zat,
        anchor_height: inputs.anchor_height,
        _marker: std::marker::PhantomData,
    })?;
    let mut pczt = unsigned.pczt;
    let spend_action_index = unsigned.spend_action_index;

    let _permit = inputs
        .prover_pool
        .semaphore
        .clone()
        .acquire_owned()
        .await
        .context("acquire orchard prover permit (prepare)")?;
    let prover_arc = prover.clone();
    let pczt = tokio::task::spawn_blocking(move || -> Result<PcztBundle> {
        let mut sys_rng = OsRng;
        pczt.create_proof(prover_arc.proving_key.as_ref(), &mut sys_rng)
            .map_err(|e| anyhow!("orchard create_proof (prepare): {e:?}"))?;
        Ok(pczt)
    })
    .await
    .context("spawn_blocking join")??;
    let mut pczt = pczt;
    drop(_permit);

    let sighash_bytes = compute_shielded_sighash(&pczt, inputs.branch_id, expiry_height)?;
    let mut rng = OsRng;
    pczt.finalize_io(sighash_bytes, &mut rng)
        .map_err(|e| anyhow!("orchard finalize_io (prepare): {e:?}"))?;
    let alpha_bytes = extract_alpha_bytes(&pczt, spend_action_index)?;

    let session = OrchardSession {
        vault: inputs.vault_pda,
        derivation_path_hash: inputs.derivation_path_hash,
        pczt_bundle: pczt,
        spend_action_index,
        alpha_bytes,
        sighash_bytes,
        anchor_height: inputs.anchor_height,
        branch_id: inputs.branch_id,
        expiry_height,
        created_at: std::time::Instant::now(),
    };
    let mut sid_rng = OsRng;
    let session_id = cache.insert(&mut sid_rng, session).await;
    Ok((session_id, sighash_bytes, inputs.anchor_height))
}

pub struct OrchardSessionRunInputs<'a> {
    pub session_id: OrchardSessionId,
    pub participating_bitmask: u8,
    pub operator_endpoints: &'a [String; 7],
    pub pubkey_package: &'a causeway_reddsa::orchard::PublicKeyPackage,
    /// Scanner handle for re-checking anchor freshness after the
    /// prepare→run delay. Orchard accepts roots from the last 100
    /// blocks; if the scanner has moved beyond that window we must
    /// refuse rather than emit a transaction that consensus rejects.
    pub scanner: &'a OrchardScannerHandle,
    /// Canonical round_id (SHA-256 of `(pda, attempt, participating,
    /// sighash, path_hash)`). The on-chain `complete_signing` re-
    /// derives this and rejects attestations that don't match, so
    /// the coordinator MUST pass the same value the caller will
    /// compute on Solana.
    pub round_id: [u8; 32],
    /// 32-byte SigningRequest PDA. Forwarded to operators so they can
    /// de-duplicate concurrent rounds on the same target.
    pub signing_request_pda: [u8; 32],
    /// FROST retry attempt index. Operators bind this into both the
    /// round-1 dedupe key and the I4 attestation payload.
    pub attempt_index: u8,
}

pub struct OrchardSessionRunOutput {
    pub signature: [u8; 64],
    pub raw_tx: Vec<u8>,
    pub txid: [u8; 32],
    pub sighash: [u8; 32],
}

/// Phase 2 of the two-phase flow. Take the session, run FROST round,
/// apply_signature, freeze, return broadcastable tx.
pub async fn run_signing_round_for_session(
    cache: &OrchardSessionCache,
    inputs: OrchardSessionRunInputs<'_>,
) -> Result<OrchardSessionRunOutput> {
    let session = cache
        .take(inputs.session_id)
        .await
        .ok_or_else(|| anyhow!("orchard session id unknown or expired"))?;
    check_anchor_freshness(inputs.scanner, session.anchor_height, "run").await?;
    let mut pczt = session.pczt_bundle;
    let sighash_bytes = session.sighash_bytes;
    let spend_action_index = session.spend_action_index;

    let round_outcome = run_orchard_round(OrchardRoundInputs {
        round_id: inputs.round_id,
        sighash_to_sign: sighash_bytes,
        operator_endpoints: inputs.operator_endpoints,
        participating_bitmask: inputs.participating_bitmask,
        pubkey_package: inputs.pubkey_package,
        alpha_bytes: session.alpha_bytes,
        signing_request_pda: inputs.signing_request_pda,
        attempt_index: inputs.attempt_index,
    })
    .await
    .context("run_orchard_round (session)")?;

    apply_signature(&mut pczt, spend_action_index, sighash_bytes, round_outcome.signature)?;
    let FinalisedOrchardTx { raw_tx, txid } =
        extract_and_freeze(pczt, sighash_bytes, session.branch_id, session.expiry_height)?;

    Ok(OrchardSessionRunOutput {
        signature: round_outcome.signature,
        raw_tx,
        txid,
        sighash: sighash_bytes,
    })
}

/// Extract α (spend-auth randomizer) from the PCZT bundle's real
/// spend action. The Builder picked α and committed to it via `rk`;
/// FROST must rerandomize with the SAME α or `apply_signature` will
/// reject. Use the metadata-returned `spend_action_index` so we hit
/// the user's real spend (not a padding dummy).
fn extract_alpha_bytes(pczt: &PcztBundle, spend_action_index: usize) -> Result<[u8; 32]> {
    let action = pczt
        .actions()
        .get(spend_action_index)
        .ok_or_else(|| anyhow!("orchard PCZT has no action at index {spend_action_index}"))?;
    let alpha = action
        .spend()
        .alpha()
        .as_ref()
        .copied()
        .ok_or_else(|| anyhow!("orchard PCZT spend missing alpha at index {spend_action_index}"))?;
    Ok(alpha.to_repr())
}

/// Refuse the spend if `anchor_height` lags scanner tip by more than
/// [`MAX_ANCHOR_AGE_BLOCKS`]. Called at three points: build (single-shot),
/// prepare (two-phase phase 1), and run (two-phase phase 2 — re-check
/// because the operator round can take 30+s and the scanner may have
/// advanced).
///
/// `phase` is the label that lands in the error message so callers can
/// distinguish "anchor was stale on arrival" from "anchor went stale
/// while we were preparing/signing".
async fn check_anchor_freshness(
    scanner: &OrchardScannerHandle,
    anchor_height: u32,
    phase: &'static str,
) -> Result<()> {
    let tip = scanner.tip_height().await;
    let anchor = anchor_height as u64;
    if tip < anchor {
        // Anchor newer than tip means the scanner is behind the height
        // the anchor was sampled at — that's a "different reader saw a
        // newer block" situation. Don't refuse; let consensus check
        // catch it if it's genuinely wrong.
        return Ok(());
    }
    let lag = tip - anchor;
    if lag > MAX_ANCHOR_AGE_BLOCKS {
        return Err(anyhow!(
            "orchard anchor stale at {phase}: anchor_height={anchor_height} tip={tip} lag={lag} blocks > {MAX_ANCHOR_AGE_BLOCKS} max"
        ));
    }
    Ok(())
}

// Suppress dead-code warning for the witness-tree type used in the
// public input signatures of run_signing_round_for_session paths.
#[allow(dead_code)]
fn _phantom_witness(_: MerkleHashOrchard) {}

// Ditto for the RngCore import which is implicit in the API contract
// of `cache.insert(&mut rng, ...)`. Without it the trait bound on
// OsRng would be unsatisfiable.
#[allow(dead_code)]
fn _phantom_rng<R: RngCore>(_: &mut R) {}
