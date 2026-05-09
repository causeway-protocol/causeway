//! Full Sapling spend pipeline. Mirrors the
//! `causeway-research/shielded-zec-spike/` test 19 path —
//! Builder → PCZT → Updater(set_proof_generation_key) →
//! create_proofs → ZIP-244 sighash → finalize_io → FROST round
//! (delegated to `crate::sapling::round::run_sapling_round`) →
//! apply_signature → extract → apply_binding_signature → freeze →
//! serialize. Output is a broadcastable v5 transaction.

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use rand::rngs::OsRng;
use sapling_crypto::builder::{Builder, BundleType};
use sapling_crypto::keys::{FullViewingKey as SapFvk, ProofGenerationKey};
use sapling_crypto::note::Note;
use sapling_crypto::note_encryption::Zip212Enforcement;
use sapling_crypto::MerklePath as SaplingMerklePath;
use sapling_crypto::value::NoteValue;
use sapling_crypto::{Anchor, PaymentAddress};
use zcash_primitives::transaction::{
    sighash::SignableInput, sighash_v5::v5_signature_hash, txid::TxIdDigester, Authorization,
    TransactionData, TxVersion,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::ZatBalance,
};

use crate::sapling::prover::SaplingProverHost;
use crate::sapling::round::{run_sapling_round, SaplingRoundInputs};
use crate::sapling::session::SaplingSession;

pub struct ShieldedSpendInputs<'a> {
    pub vault_fvk: SapFvk,
    pub vault_payment_address: PaymentAddress,
    pub note: Note,
    pub merkle_path: SaplingMerklePath,
    pub anchor: Anchor,
    pub recipient: PaymentAddress,
    pub amount_zat: u64,
    pub fee_zat: u64,
    pub nsk_bytes: [u8; 32],
    pub pubkey_package: &'a causeway_reddsa::sapling::PublicKeyPackage,
    pub operator_endpoints: &'a [String; 7],
    pub anchor_height: u32,
    pub branch_id: BranchId,
}

pub struct ShieldedSpendOutput {
    pub raw_tx: Vec<u8>,
    pub sighash: [u8; 32],
}

struct ForSighash;

impl Authorization for ForSighash {
    type TransparentAuth = zcash_transparent::bundle::EffectsOnly;
    type SaplingAuth = sapling_crypto::bundle::EffectsOnly;
    type OrchardAuth = orchard::bundle::Authorized;
}

pub async fn build_threshold_signed_sapling_spend(
    prover: Arc<SaplingProverHost>,
    inputs: ShieldedSpendInputs<'_>,
) -> Result<ShieldedSpendOutput> {
    if inputs.amount_zat + inputs.fee_zat > inputs.note.value().inner() {
        return Err(anyhow!(
            "amount + fee exceeds note value: {} + {} > {}",
            inputs.amount_zat,
            inputs.fee_zat,
            inputs.note.value().inner()
        ));
    }

    let mut rng = OsRng;
    let mut builder = Builder::new(Zip212Enforcement::On, BundleType::DEFAULT, inputs.anchor);
    builder
        .add_spend(
            inputs.vault_fvk.clone(),
            inputs.note.clone(),
            inputs.merkle_path.clone(),
        )
        .map_err(|e| anyhow!("add_spend: {e:?}"))?;
    builder
        .add_output(
            Some(inputs.vault_fvk.ovk),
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
                Some(inputs.vault_fvk.ovk),
                inputs.vault_payment_address,
                NoteValue::from_raw(change_value),
                [0u8; 512],
            )
            .map_err(|e| anyhow!("add_output change: {e:?}"))?;
    }

    let (mut pczt_bundle, _metadata) = builder
        .build_for_pczt(&mut rng)
        .map_err(|e| anyhow!("build_for_pczt: {e:?}"))?;

    let pgk = ProofGenerationKey {
        ak: inputs.vault_fvk.vk.ak,
        nsk: jubjub_scalar_from_bytes(&inputs.nsk_bytes)
            .ok_or_else(|| anyhow!("invalid nsk bytes"))?,
    };
    pczt_bundle
        .update_with(|mut updater| {
            updater.update_spend_with(0, |mut su| su.set_proof_generation_key(pgk.clone()))
        })
        .map_err(|e| anyhow!("set_proof_generation_key: {e:?}"))?;

    let prover_arc = prover.clone();
    let pczt_bundle = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut prove_rng = OsRng;
        let mut bundle = pczt_bundle;
        bundle
            .create_proofs(
                prover_arc.spend_params.as_ref(),
                prover_arc.output_params.as_ref(),
                &mut prove_rng,
            )
            .map_err(|e| anyhow!("create_proofs: {e:?}"))?;
        Ok(bundle)
    })
    .await
    .context("spawn_blocking join")??;
    let mut pczt_bundle = pczt_bundle;

    let effects = pczt_bundle
        .extract_effects::<ZatBalance>()
        .map_err(|e| anyhow!("extract_effects: {e:?}"))?
        .ok_or_else(|| anyhow!("empty effects"))?;
    let tx_data: TransactionData<ForSighash> = TransactionData::from_parts(
        TxVersion::V5,
        inputs.branch_id,
        0,
        BlockHeight::from_u32(inputs.anchor_height + 40),
        None,
        None,
        Some(effects),
        None,
    );
    let txid_parts = tx_data.digest(TxIdDigester);
    let shielded_sighash = v5_signature_hash(&tx_data, &SignableInput::Shielded, &txid_parts);
    let sighash_bytes: [u8; 32] = shielded_sighash
        .as_bytes()
        .try_into()
        .map_err(|_| anyhow!("sighash not 32 bytes"))?;

    pczt_bundle
        .finalize_io(sighash_bytes, &mut rng)
        .map_err(|e| anyhow!("finalize_io: {e:?}"))?;

    // Pull α (spend-auth randomizer) from the PCZT spend before the
    // FROST round. The Builder picked α and committed to it via `rk`;
    // FROST must rerandomize the group public key with the SAME α or
    // the resulting signature won't verify against the bundle's `rk`
    // and `Spend::apply_signature` will reject with InvalidExternalSignature.
    let alpha_scalar = pczt_bundle
        .spends()
        .get(0)
        .ok_or_else(|| anyhow!("no spend in PCZT bundle"))?
        .alpha()
        .ok_or_else(|| anyhow!("PCZT spend missing alpha"))?;
    let alpha_bytes: [u8; 32] = {
        use ff::PrimeField;
        alpha_scalar.to_repr()
    };

    let mut round_id = [0u8; 32];
    round_id.copy_from_slice(&sighash_bytes);
    let round_outcome = run_sapling_round(SaplingRoundInputs {
        round_id,
        sighash_to_sign: sighash_bytes,
        operator_endpoints: inputs.operator_endpoints,
        participating_bitmask: 0b001_1111,
        pubkey_package: inputs.pubkey_package,
        alpha_bytes,
    })
    .await
    .context("run_sapling_round")?;

    let frost_sig = redjubjub::Signature::<redjubjub::SpendAuth>::from(round_outcome.signature);
    pczt_bundle.spends_mut()[0]
        .apply_signature(sighash_bytes, frost_sig)
        .map_err(|e| anyhow!("apply_signature: {e:?}"))?;

    let extracted = pczt_bundle
        .extract::<ZatBalance>()
        .map_err(|e| anyhow!("extract: {e:?}"))?
        .ok_or_else(|| anyhow!("extract returned None"))?;
    let bundle_authorized = extracted
        .apply_binding_signature(sighash_bytes, &mut rng)
        .ok_or_else(|| anyhow!("apply_binding_signature returned None"))?;

    let final_tx_data: TransactionData<zcash_primitives::transaction::Authorized> =
        TransactionData::from_parts(
            TxVersion::V5,
            inputs.branch_id,
            0,
            BlockHeight::from_u32(inputs.anchor_height + 40),
            None,
            None,
            Some(bundle_authorized),
            None,
        );
    let final_tx = final_tx_data.freeze().map_err(|e| anyhow!("freeze: {e:?}"))?;

    let mut tx_bytes = Vec::new();
    final_tx
        .write(&mut tx_bytes)
        .map_err(|e| anyhow!("serialize transaction: {e}"))?;

    Ok(ShieldedSpendOutput {
        raw_tx: tx_bytes,
        sighash: sighash_bytes,
    })
}

fn jubjub_scalar_from_bytes(bytes: &[u8; 32]) -> Option<jubjub::Scalar> {
    use ff::PrimeField;
    let opt = jubjub::Scalar::from_repr(*bytes);
    if opt.is_some().into() {
        Some(opt.unwrap())
    } else {
        None
    }
}

/// Inputs to `prepare_sapling_spend`. Same as `ShieldedSpendInputs`
/// minus the operator pool (no FROST round runs in Prepare) and the
/// session metadata fields (vault / derivation_path_hash) the
/// run-phase needs for cache lookup.
pub struct PrepareSpendInputs {
    pub vault_fvk: SapFvk,
    pub vault_payment_address: PaymentAddress,
    pub note: Note,
    pub merkle_path: SaplingMerklePath,
    pub anchor: Anchor,
    pub recipient: PaymentAddress,
    pub amount_zat: u64,
    pub fee_zat: u64,
    pub nsk_bytes: [u8; 32],
    pub anchor_height: u32,
    pub branch_id: BranchId,
    pub vault_pda: [u8; 32],
    pub derivation_path_hash: [u8; 32],
}

/// Run the deterministic + Groth16 phases of a Sapling spend and
/// return a `SaplingSession` ready for the FROST round.
///
/// Does NOT run FROST. The session can be cached and consumed later
/// by `run_signing_round_for_session` (the run phase).
pub async fn prepare_sapling_spend(
    prover: Arc<SaplingProverHost>,
    inputs: PrepareSpendInputs,
) -> Result<SaplingSession> {
    if inputs.amount_zat + inputs.fee_zat > inputs.note.value().inner() {
        return Err(anyhow!(
            "amount + fee exceeds note value: {} + {} > {}",
            inputs.amount_zat,
            inputs.fee_zat,
            inputs.note.value().inner()
        ));
    }

    let mut rng = OsRng;
    let mut builder = Builder::new(Zip212Enforcement::On, BundleType::DEFAULT, inputs.anchor);
    builder
        .add_spend(
            inputs.vault_fvk.clone(),
            inputs.note.clone(),
            inputs.merkle_path.clone(),
        )
        .map_err(|e| anyhow!("add_spend: {e:?}"))?;
    builder
        .add_output(
            Some(inputs.vault_fvk.ovk),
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
                Some(inputs.vault_fvk.ovk),
                inputs.vault_payment_address,
                NoteValue::from_raw(change_value),
                [0u8; 512],
            )
            .map_err(|e| anyhow!("add_output change: {e:?}"))?;
    }

    let (mut pczt_bundle, _metadata) = builder
        .build_for_pczt(&mut rng)
        .map_err(|e| anyhow!("build_for_pczt: {e:?}"))?;

    let pgk = ProofGenerationKey {
        ak: inputs.vault_fvk.vk.ak,
        nsk: jubjub_scalar_from_bytes(&inputs.nsk_bytes)
            .ok_or_else(|| anyhow!("invalid nsk bytes"))?,
    };
    pczt_bundle
        .update_with(|mut updater| {
            updater.update_spend_with(0, |mut su| su.set_proof_generation_key(pgk.clone()))
        })
        .map_err(|e| anyhow!("set_proof_generation_key: {e:?}"))?;

    let prover_arc = prover.clone();
    let pczt_bundle = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut prove_rng = OsRng;
        let mut bundle = pczt_bundle;
        bundle
            .create_proofs(
                prover_arc.spend_params.as_ref(),
                prover_arc.output_params.as_ref(),
                &mut prove_rng,
            )
            .map_err(|e| anyhow!("create_proofs: {e:?}"))?;
        Ok(bundle)
    })
    .await
    .context("spawn_blocking join")??;
    let mut pczt_bundle = pczt_bundle;

    let target_height = BlockHeight::from_u32(inputs.anchor_height + 40);
    let effects = pczt_bundle
        .extract_effects::<ZatBalance>()
        .map_err(|e| anyhow!("extract_effects: {e:?}"))?
        .ok_or_else(|| anyhow!("empty effects"))?;
    let tx_data: TransactionData<ForSighash> = TransactionData::from_parts(
        TxVersion::V5,
        inputs.branch_id,
        0,
        target_height,
        None,
        None,
        Some(effects),
        None,
    );
    let txid_parts = tx_data.digest(TxIdDigester);
    let shielded_sighash = v5_signature_hash(&tx_data, &SignableInput::Shielded, &txid_parts);
    let sighash_bytes: [u8; 32] = shielded_sighash
        .as_bytes()
        .try_into()
        .map_err(|_| anyhow!("sighash not 32 bytes"))?;

    pczt_bundle
        .finalize_io(sighash_bytes, &mut rng)
        .map_err(|e| anyhow!("finalize_io: {e:?}"))?;

    let alpha_scalar = pczt_bundle
        .spends()
        .get(0)
        .ok_or_else(|| anyhow!("no spend in PCZT bundle"))?
        .alpha()
        .ok_or_else(|| anyhow!("PCZT spend missing alpha"))?;
    let alpha_bytes: [u8; 32] = {
        use ff::PrimeField;
        alpha_scalar.to_repr()
    };
    tracing::info!(
        sighash = %hex::encode(sighash_bytes),
        anchor_height = inputs.anchor_height,
        "prepare_sapling_spend: session captured"
    );

    Ok(SaplingSession {
        vault: inputs.vault_pda,
        derivation_path_hash: inputs.derivation_path_hash,
        pczt_bundle,
        alpha_bytes,
        sighash_bytes,
        anchor_height: inputs.anchor_height,
        branch_id: inputs.branch_id,
        target_height,
        created_at: std::time::Instant::now(),
    })
}

/// Run phase: take a prepared session, drive the 5-of-7 FROST round
/// across the operator pool, apply spend-auth + binding signatures,
/// freeze the v5 transaction. Returns the broadcast-ready bytes and
/// the 64-byte aggregated FROST signature (which the caller forwards
/// to on-chain `complete_signing`).
pub struct SessionRunInputs<'a> {
    pub session: SaplingSession,
    pub round_id: [u8; 32],
    pub pubkey_package: &'a causeway_reddsa::sapling::PublicKeyPackage,
    pub operator_endpoints: &'a [String; 7],
    pub participating_bitmask: u8,
}

pub struct SessionRunOutput {
    /// Broadcast-ready v5 transaction bytes.
    pub raw_tx: Vec<u8>,
    /// 32-byte ZIP-244 shielded sighash (copied through from the session).
    pub sighash: [u8; 32],
    /// 64-byte aggregated FROST-RedJubjub spend-auth signature.
    pub final_signature: [u8; 64],
    /// 32-byte rerandomized verifying key the signature was computed against.
    pub rk: [u8; 32],
}

pub async fn run_signing_round_for_session(
    inputs: SessionRunInputs<'_>,
) -> Result<SessionRunOutput> {
    let mut rng = OsRng;
    let SaplingSession {
        mut pczt_bundle,
        alpha_bytes,
        sighash_bytes,
        branch_id,
        target_height,
        ..
    } = inputs.session;

    let round_outcome = run_sapling_round(SaplingRoundInputs {
        round_id: inputs.round_id,
        sighash_to_sign: sighash_bytes,
        operator_endpoints: inputs.operator_endpoints,
        participating_bitmask: inputs.participating_bitmask,
        pubkey_package: inputs.pubkey_package,
        alpha_bytes,
    })
    .await
    .context("run_sapling_round")?;

    let frost_sig = redjubjub::Signature::<redjubjub::SpendAuth>::from(round_outcome.signature);
    pczt_bundle.spends_mut()[0]
        .apply_signature(sighash_bytes, frost_sig)
        .map_err(|e| anyhow!("apply_signature: {e:?}"))?;

    let extracted = pczt_bundle
        .extract::<ZatBalance>()
        .map_err(|e| anyhow!("extract: {e:?}"))?
        .ok_or_else(|| anyhow!("extract returned None"))?;
    let bundle_authorized = extracted
        .apply_binding_signature(sighash_bytes, &mut rng)
        .ok_or_else(|| anyhow!("apply_binding_signature returned None"))?;

    let final_tx_data: TransactionData<zcash_primitives::transaction::Authorized> =
        TransactionData::from_parts(
            TxVersion::V5,
            branch_id,
            0,
            target_height,
            None,
            None,
            Some(bundle_authorized),
            None,
        );
    let final_tx = final_tx_data.freeze().map_err(|e| anyhow!("freeze: {e:?}"))?;
    let mut tx_bytes = Vec::new();
    final_tx
        .write(&mut tx_bytes)
        .map_err(|e| anyhow!("serialize transaction: {e}"))?;

    Ok(SessionRunOutput {
        raw_tx: tx_bytes,
        sighash: sighash_bytes,
        final_signature: round_outcome.signature,
        rk: round_outcome.rk,
    })
}
