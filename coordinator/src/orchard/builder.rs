//! Orchard Action bundle construction. Wraps `orchard::Builder` +
//! `orchard::pczt::Bundle::create_proof`, then exposes the PCZT bundle
//! for the FROST round + finalize stages.
//!
//! Pipeline (matches the spike's test 23):
//!   1. `orchard::Builder::new(BundleType::DEFAULT, anchor)`
//!   2. `add_spend(fvk, note, merkle_path)`
//!   3. `add_output(ovk, recipient, value, memo)`  (×1 send + ×1 change)
//!   4. `Builder::build_for_pczt(rng)` → `pczt::Bundle<Effects, ZatBalance>`
//!   5. (deferred to spend.rs) `extract_effects` → ZIP-244 sighash
//!   6. (deferred) `Bundle::create_proof(&pk, rng)` — heavy ~12s Halo 2
//!   7. (deferred) `finalize_io(sighash, rng)`
//!   8. (deferred) FROST round produces 64-byte spend-auth sig
//!   9. (deferred) `actions_mut()[spend_action_index].apply_signature(sighash, sig)`
//!      — `spend_action_index` comes from `BundleMetadata::spend_action_index(0)`;
//!      orchard pads + shuffles bundles for indistinguishability, so the real
//!      spend is NOT always at action[0]. Hard-coding [0] silently fails with
//!      `InvalidExternalSignature`.
//!   10. (deferred) `extract::<ZatBalance>().apply_binding_signature(sighash, rng)`
//!   11. (deferred) `TransactionData::from_parts(V5, Nu6_1, ...).freeze()`
//!
//! This module owns steps 1–4. Steps 5–11 live in `sighash.rs`,
//! `finalize.rs`, and `spend.rs`.

use anyhow::{anyhow, Result};
use rand::rngs::OsRng;

use orchard::builder::{Builder as OrchardBuilder, BundleMetadata, BundleType};
use orchard::keys::FullViewingKey;
use orchard::tree::MerklePath as OrchardMerklePath;
use orchard::value::NoteValue;
use orchard::{Address as OrchardAddress, Anchor, Note};
use orchard::pczt::Bundle as PcztBundle;
use zcash_protocol::value::ZatBalance;

pub struct BuildSpendInputs<'a> {
    pub vault_fvk: FullViewingKey,
    pub vault_payment_address: OrchardAddress,
    pub note: Note,
    pub merkle_path: OrchardMerklePath,
    pub anchor: Anchor,
    pub recipient: OrchardAddress,
    pub amount_zat: u64,
    pub fee_zat: u64,
    pub anchor_height: u32,
    pub _marker: std::marker::PhantomData<&'a ()>,
}

pub struct UnsignedOrchardBundle {
    /// PCZT bundle in `Effects, ZatBalance` state — ready for the
    /// Halo 2 prove + sighash extract + FROST round.
    pub pczt: PcztBundle,
    /// Anchor root the consensus check will validate against.
    pub anchor_root: [u8; 32],
    /// Index of the user's spend in the post-shuffle action layout.
    /// The orchard builder shuffles spends + outputs for
    /// indistinguishability — without consulting metadata callers
    /// would sign the wrong action and `apply_signature` would
    /// reject with `InvalidExternalSignature`.
    pub spend_action_index: usize,
}

/// Construct the unsigned PCZT bundle (Builder::build_for_pczt).
/// Halo 2 prove + ZIP-244 sighash live in `spend.rs` since they need
/// the prover host + the request context.
pub fn build_unsigned_pczt(inputs: BuildSpendInputs<'_>) -> Result<UnsignedOrchardBundle> {
    let total = inputs
        .amount_zat
        .checked_add(inputs.fee_zat)
        .ok_or_else(|| {
            anyhow!(
                "amount + fee overflows u64: {} + {}",
                inputs.amount_zat,
                inputs.fee_zat
            )
        })?;
    if total > inputs.note.value().inner() {
        return Err(anyhow!(
            "amount + fee exceeds note value: {} + {} > {}",
            inputs.amount_zat,
            inputs.fee_zat,
            inputs.note.value().inner()
        ));
    }

    let mut rng = OsRng;
    let mut builder = OrchardBuilder::new(BundleType::DEFAULT, inputs.anchor);
    builder
        .add_spend(inputs.vault_fvk.clone(), inputs.note.clone(), inputs.merkle_path.clone())
        .map_err(|e| anyhow!("add_spend: {e:?}"))?;
    builder
        .add_output(
            Some(inputs.vault_fvk.to_ovk(orchard::keys::Scope::External)),
            inputs.recipient,
            NoteValue::from_raw(inputs.amount_zat),
            [0u8; 512],
        )
        .map_err(|e| anyhow!("add_output recipient: {e:?}"))?;
    let change_value = inputs
        .note
        .value()
        .inner()
        .saturating_sub(inputs.amount_zat)
        .saturating_sub(inputs.fee_zat);
    if change_value > 0 {
        builder
            .add_output(
                Some(inputs.vault_fvk.to_ovk(orchard::keys::Scope::External)),
                inputs.vault_payment_address,
                NoteValue::from_raw(change_value),
                [0u8; 512],
            )
            .map_err(|e| anyhow!("add_output change: {e:?}"))?;
    }

    let (pczt, metadata): (PcztBundle, BundleMetadata) = builder
        .build_for_pczt(&mut rng)
        .map_err(|e| anyhow!("build_for_pczt: {e:?}"))?;
    let spend_action_index = metadata
        .spend_action_index(0)
        .ok_or_else(|| anyhow!("BundleMetadata::spend_action_index(0) returned None"))?;

    let anchor_root = inputs.anchor.to_bytes();
    Ok(UnsignedOrchardBundle {
        pczt,
        anchor_root,
        spend_action_index,
    })
}

/// `ZatBalance` is what the orchard PCZT pipeline is parameterised
/// over. Re-export here so callers don't have to import zcash_protocol
/// just to specify it.
pub type OrchardZatBalance = ZatBalance;
