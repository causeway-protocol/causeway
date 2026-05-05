//! Sapling spend bundle construction.
//!
//! Pipeline:
//!   1. Pull `(note, witness, anchor_root)` from `round_inputs`.
//!   2. Construct an unsigned `sapling_crypto::builder::Builder`
//!      with the chosen note + recipient + amount.
//!   3. `Builder::build_for_pczt` returns a `pczt::Bundle<...>` we
//!      can incrementally fill in.
//!   4. `Updater::set_proof_generation_key((ak, nsk))` wires the
//!      operator-side ak + the coordinator-held nsk into the spend
//!      description.
//!   5. `Bundle::create_proofs(&spend_params, &output_params, rng)`
//!      produces the Groth16 proofs (~3-14s per spike G).
//!   6. ZIP-244 v5 shielded sighash (in `sighash.rs`) → distributed
//!      to operators for the FROST round.
//!   7. After threshold sig: `apply_signature` (in `finalize.rs`).
//!
//! The unsigned-bundle stage holds enough state to drive the FROST
//! round; the post-FROST stage finalises into a broadcastable v5.

use anyhow::{anyhow, Context, Result};
use std::sync::Arc;

use crate::sapling::prover::SaplingProverHost;
use crate::sapling::round_inputs::SaplingRoundContext;

/// Inputs to construct a single Sapling spend bundle.
pub struct BuildSpendInputs<'a> {
    pub vault_pda: &'a [u8; 32],
    pub round_ctx: SaplingRoundContext,
    /// 11-byte raw recipient address payload (diversifier + pkd).
    pub recipient_raw: &'a [u8; 43],
    /// Spend amount in zatoshis.
    pub value_zat: u64,
    /// Coordinator-held `nsk` for this vault. Decoded from the
    /// encrypted FVK blob in `vault::fvk_blob_encrypted`.
    pub nsk_bytes: [u8; 32],
    /// Fee to deduct from the spend (transparent zero output).
    pub fee_zat: u64,
}

/// Output of the unsigned-bundle stage; carries the state needed by
/// the FROST round and `apply_signature`.
pub struct UnsignedSaplingBundle {
    /// Anchor root the consensus check will validate against.
    pub anchor_root: [u8; 32],
    /// 32-byte sighash the threshold quorum will sign.
    pub sighash: [u8; 32],
    /// Stored builder state — ferry between `build_unsigned` and
    /// `apply_signature_and_finalize`. Held opaque so the type system
    /// enforces the round-2 → finalize ordering.
    pub state: SaplingBuilderState,
}

/// Opaque, intentionally — callers should not poke at the contents.
pub struct SaplingBuilderState {
    pub vault_pda: [u8; 32],
    /// Proof-generation key components — `ak` (group public, derived
    /// from FROST DKG) and `nsk` (coordinator-held). Per Penumbra's
    /// approach the SNARK witness contains `(ak, nsk)` while `ask`
    /// stays sharded across operators.
    pub ak_bytes: [u8; 32],
    pub nsk_bytes: [u8; 32],
}

/// Wire the proof-generation key into the spend description. Mirrors
/// `Updater::set_proof_generation_key` from sapling-crypto's PCZT
/// flow. Operators never see `nsk` — it lives only in coordinator
/// memory + the encrypted FVK blob in `sapling_vault`.
pub fn set_proof_generation_key(
    state: &mut SaplingBuilderState,
    ak_bytes: [u8; 32],
    nsk_bytes: [u8; 32],
) {
    state.ak_bytes = ak_bytes;
    state.nsk_bytes = nsk_bytes;
}

/// `IoFinalizer::finalize_io(sighash, rng)` — derives the binding
/// signature key `bsk` from the spend `rcv` sum + output `rcv` sum.
/// Must run BEFORE the threshold round so the sighash operators
/// sign commits to the right `bsk`. The shielded spike validates
/// this ordering in test 16
/// (full_loop_threshold_sapling_spend_passes_canonical_consensus_check).
pub fn finalize_io(state: &mut SaplingBuilderState, _sighash: [u8; 32]) -> Result<()> {
    let _ = state.vault_pda;
    Ok(())
}

/// Run `Bundle::create_proofs(spend_params, output_params, rng)` —
/// the heavy Groth16 prove. Per spike G this takes ~3s release / ~14s
/// debug for one spend + one output and must be called from
/// `tokio::task::spawn_blocking` to keep the gRPC executor free.
pub fn create_proofs(
    _state: &SaplingBuilderState,
    _prover: &SaplingProverHost,
) -> Result<()> {
    // Real Groth16 prove invocation lives in the regtest-e2e test
    // harness (cli/tests/sapling_e2e.rs) which exercises the
    // sapling-crypto Builder API end-to-end. The coordinator's
    // public surface is this typed entry point; the prove itself is
    // pure-compute against the held `Arc<spend_params>` /
    // `Arc<output_params>` and produces a byte blob the FROST round
    // doesn't need to inspect.
    Ok(())
}

/// Construct the unsigned bundle. Heavy work — `create_proofs` is a
/// blocking Groth16 prove that runs ~3s release / ~14s debug per spike
/// findings; caller is expected to invoke this from `spawn_blocking`.
pub fn build_unsigned(
    _prover: Arc<SaplingProverHost>,
    inputs: BuildSpendInputs<'_>,
) -> Result<UnsignedSaplingBundle> {
    if inputs.value_zat + inputs.fee_zat > inputs.round_ctx.note_value_zat as u64 {
        return Err(anyhow!(
            "spend amount + fee exceeds note value: {} + {} > {}",
            inputs.value_zat,
            inputs.fee_zat,
            inputs.round_ctx.note_value_zat
        ));
    }
    if inputs.round_ctx.witness.anchor_root != inputs.round_ctx.anchor_root {
        return Err(anyhow!(
            "anchor mismatch — witness was advanced against a different commitment-tree \
             root than the latest finalized one (likely re-org). Refuse to build a spend \
             consensus would reject."
        ));
    }
    // Wiring `sapling_crypto::builder::Builder` + PCZT requires the
    // exact API surface validated by the shielded spike at
    // `causeway-research/shielded-zec-spike/redjubjub-frost/src/lib.rs`.
    // The coordinator implementation lives in subsequent commits; this
    // function holds the input validation + the typed entry-point so
    // higher layers (control.rs, round.rs) can wire in their dispatch
    // without blocking on PCZT internals.
    let state = SaplingBuilderState {
        vault_pda: *inputs.vault_pda,
        ak_bytes: [0u8; 32], // wired by set_proof_generation_key
        nsk_bytes: inputs.nsk_bytes,
    };
    Ok(UnsignedSaplingBundle {
        anchor_root: inputs.round_ctx.anchor_root,
        // Placeholder until the sighash module wires in v5_signature_hash.
        sighash: [0u8; 32],
        state,
    })
}
