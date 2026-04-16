//! Build the Solana transaction that lands `complete_signing` on-chain.
//!
//! Layout (M1 5-of-7 freeze):
//!
//! ```text
//! [optional] ComputeBudgetInstruction::set_compute_unit_limit(N)
//! [n-5]      Ed25519Program verify (operator selected[0])
//! [n-4]      Ed25519Program verify (operator selected[1])
//! [n-3]      Ed25519Program verify (operator selected[2])
//! [n-2]      Ed25519Program verify (operator selected[3])
//! [n-1]      Ed25519Program verify (operator selected[4])
//! [n]        causeway::complete_signing
//! ```
//!
//! `selected[j]` is the j-th `true` position in the participating
//! bitmask, ascending. The on-chain I1 check walks positions n-5..n-1
//! and binds each Ed25519 instruction's signer pubkey to
//! `vault.operator_set[selected[j]]`.
//!
//! This module is the structural builder — it produces an opaque
//! `BuiltTransaction` describing the layout. The actual `solana-sdk`
//! `Transaction` construction happens in `main.rs` (which has the
//! signer keypairs in scope); we keep the structural assertions
//! testable here without pulling solana-sdk into the lib.

use crate::ed25519_ix::build_ed25519_instruction_data;

/// Compute-budget policy. CWY-036 measured the host-side pipeline at
/// ~30µs/iter; the SBF cost is bounded by the same five Ed25519 sysvar
/// reads + one SHA-256. Spec §13: <200K CU = no policy needed,
/// 200K-1.4M = include `set_compute_unit_limit`, >1.4M = STOP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputeBudgetPolicy {
    Default,
    SetLimit(u32),
}

/// Solana defaults / ceilings. Mirror of the on-chain runtime constants.
pub const DEFAULT_CU_BUDGET: u32 = 200_000;
pub const MAX_CU_BUDGET: u32 = 1_400_000;

/// Decide the compute-budget policy from the worst-case CU measurement.
/// Returns `Err` when the worst case exceeds the runtime ceiling — the
/// caller must STOP per spec §13 and revisit the verification structure.
pub fn pick_compute_budget(worst_case_cu: u32) -> Result<ComputeBudgetPolicy, BudgetError> {
    if worst_case_cu > MAX_CU_BUDGET {
        return Err(BudgetError::ExceedsRuntimeCeiling { worst_case_cu });
    }
    if worst_case_cu <= DEFAULT_CU_BUDGET {
        Ok(ComputeBudgetPolicy::Default)
    } else {
        // Set the limit a bit above the worst case so transient cost
        // jitter doesn't push transactions into runtime aborts.
        let target = ((worst_case_cu as u64) * 12 / 10) as u32;
        Ok(ComputeBudgetPolicy::SetLimit(target.min(MAX_CU_BUDGET)))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BudgetError {
    #[error("worst-case CU {worst_case_cu} exceeds runtime ceiling {MAX_CU_BUDGET}")]
    ExceedsRuntimeCeiling { worst_case_cu: u32 },
}

/// One inline Ed25519 verification instruction's data field. The wrapper
/// `Instruction` is constructed in `main.rs`.
#[derive(Debug, Clone)]
pub struct Ed25519IxData(pub Vec<u8>);

/// Description of the transaction the coordinator submits to Solana.
/// Fields here are the *structural* layout — actual signing/serialisation
/// happens in main.rs against `solana-sdk`.
#[derive(Debug, Clone)]
pub struct BuiltTransaction {
    pub compute_budget: ComputeBudgetPolicy,
    pub ed25519_verifications: Vec<Ed25519IxData>,
    pub complete_signing_args: CompleteSigningArgs,
}

/// Mirror of `causeway::instructions::complete_signing` arguments —
/// duplicated here so we don't pull the program crate in.
#[derive(Debug, Clone)]
pub struct CompleteSigningArgs {
    pub participating_operators: [bool; 7],
    pub attempt_index: u8,
    pub round_id: [u8; 32],
    pub signature_format: u8,
    pub signature_blob: [u8; 80],
    pub signature_len: u8,
    pub operator_attestations: [Option<[u8; 64]>; 7],
}

/// Inputs to the publication builder.
pub struct PublishInputs<'a> {
    pub participating: &'a [bool; 7],
    pub operator_set: &'a [[u8; 32]; 7], // operator identity ed25519 pubkeys
    pub attestations: &'a [Option<[u8; 64]>; 7],
    pub payload_hash: &'a [u8; 32],
    pub attempt_index: u8,
    pub round_id: [u8; 32],
    pub signature_format: u8,
    pub signature_blob: [u8; 80],
    pub signature_len: u8,
    pub compute_budget: ComputeBudgetPolicy,
}

#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error("attestation missing for operator {0} but bitmask requires it")]
    MissingAttestation(u8),
    #[error("participating bitmask has wrong cardinality (got {got}, need {need})")]
    WrongCardinality { got: u8, need: u8 },
}

/// Build the structural description. Caller (main.rs) wraps each
/// `Ed25519IxData` in a Solana `Instruction` and stuffs them in the
/// transaction in the order returned.
pub fn build_publish_transaction(
    inputs: &PublishInputs<'_>,
) -> Result<BuiltTransaction, PublishError> {
    // Validate cardinality.
    let count: u8 = inputs.participating.iter().filter(|b| **b).count() as u8;
    if count != 5 {
        return Err(PublishError::WrongCardinality { got: count, need: 5 });
    }

    // Build Ed25519 verification instructions in ascending operator-index
    // order. Each carries the operator's identity pubkey, the operator's
    // attestation signature, and the canonical payload_hash as the message.
    let mut ed25519_ixs = Vec::with_capacity(5);
    for (i, &is_in) in inputs.participating.iter().enumerate() {
        if !is_in {
            continue;
        }
        let attestation = inputs.attestations[i].ok_or(PublishError::MissingAttestation(i as u8))?;
        let pubkey = &inputs.operator_set[i];
        let data = build_ed25519_instruction_data(pubkey, &attestation, inputs.payload_hash);
        ed25519_ixs.push(Ed25519IxData(data));
    }
    debug_assert_eq!(ed25519_ixs.len(), 5);

    let complete_args = CompleteSigningArgs {
        participating_operators: *inputs.participating,
        attempt_index: inputs.attempt_index,
        round_id: inputs.round_id,
        signature_format: inputs.signature_format,
        signature_blob: inputs.signature_blob,
        signature_len: inputs.signature_len,
        operator_attestations: *inputs.attestations,
    };

    Ok(BuiltTransaction {
        compute_budget: inputs.compute_budget,
        ed25519_verifications: ed25519_ixs,
        complete_signing_args: complete_args,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_inputs<'a>(
        bitmask: &'a [bool; 7],
        operator_set: &'a [[u8; 32]; 7],
        attestations: &'a [Option<[u8; 64]>; 7],
        payload_hash: &'a [u8; 32],
    ) -> PublishInputs<'a> {
        PublishInputs {
            participating: bitmask,
            operator_set,
            attestations,
            payload_hash,
            attempt_index: 0,
            round_id: [0xCC; 32],
            signature_format: 0,
            signature_blob: [0xDD; 80],
            signature_len: 64,
            compute_budget: ComputeBudgetPolicy::Default,
        }
    }

    #[test]
    fn builds_five_ed25519_instructions_in_ascending_operator_order() {
        let bitmask = [true, false, true, false, true, true, true];
        let mut operator_set = [[0u8; 32]; 7];
        for i in 0..7 {
            operator_set[i] = [i as u8; 32];
        }
        let mut attestations: [Option<[u8; 64]>; 7] = [None; 7];
        for i in 0..7 {
            if bitmask[i] {
                attestations[i] = Some([0xAA + i as u8; 64]);
            }
        }
        let payload = [0x55u8; 32];

        let tx = build_publish_transaction(&sample_inputs(
            &bitmask,
            &operator_set,
            &attestations,
            &payload,
        ))
        .expect("build");
        assert_eq!(tx.ed25519_verifications.len(), 5);

        // Each ix data carries the operator's pubkey at the canonical
        // offset (16). Verify ascending order matches the bitmask.
        let expected_indices: Vec<usize> =
            (0..7).filter(|&i| bitmask[i]).collect();
        for (j, expected_i) in expected_indices.iter().enumerate() {
            let ix = &tx.ed25519_verifications[j].0;
            // Pubkey at offset 16 (HEADER_LEN + OFFSETS_LEN).
            assert_eq!(&ix[16..16 + 32], &operator_set[*expected_i]);
        }
    }

    #[test]
    fn rejects_missing_attestation_for_set_bitmask_position() {
        let bitmask = [true, false, true, false, true, true, true];
        let mut operator_set = [[0u8; 32]; 7];
        for i in 0..7 {
            operator_set[i] = [i as u8; 32];
        }
        let mut attestations: [Option<[u8; 64]>; 7] = [None; 7];
        // Set only 4 of 5 bits with attestations.
        for i in [0, 2, 4, 5] {
            attestations[i] = Some([0xAA + i as u8; 64]);
        }
        let payload = [0x55u8; 32];

        let err = build_publish_transaction(&sample_inputs(
            &bitmask,
            &operator_set,
            &attestations,
            &payload,
        ))
        .expect_err("missing");
        match err {
            PublishError::MissingAttestation(i) => assert_eq!(i, 6),
            other => panic!("expected MissingAttestation, got {other:?}"),
        }
    }

    #[test]
    fn rejects_wrong_cardinality_under_m1_freeze() {
        let bitmask = [true, true, true, false, false, false, false]; // 3 set
        let operator_set = [[0u8; 32]; 7];
        let attestations: [Option<[u8; 64]>; 7] = [None; 7];
        let payload = [0u8; 32];
        let err = build_publish_transaction(&sample_inputs(
            &bitmask,
            &operator_set,
            &attestations,
            &payload,
        ))
        .expect_err("wrong-cardinality");
        match err {
            PublishError::WrongCardinality { got, need } => {
                assert_eq!(got, 3);
                assert_eq!(need, 5);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn pick_compute_budget_default_under_200k() {
        assert_eq!(
            pick_compute_budget(150_000).unwrap(),
            ComputeBudgetPolicy::Default
        );
        assert_eq!(
            pick_compute_budget(DEFAULT_CU_BUDGET).unwrap(),
            ComputeBudgetPolicy::Default,
            "exactly at the default boundary stays default"
        );
    }

    #[test]
    fn pick_compute_budget_sets_limit_with_20pct_headroom() {
        let policy = pick_compute_budget(300_000).unwrap();
        match policy {
            ComputeBudgetPolicy::SetLimit(n) => {
                assert_eq!(n, 360_000, "20% headroom over 300K");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn pick_compute_budget_clamps_to_runtime_ceiling() {
        let policy = pick_compute_budget(1_300_000).unwrap();
        match policy {
            ComputeBudgetPolicy::SetLimit(n) => {
                assert_eq!(n, MAX_CU_BUDGET, "headroom would exceed ceiling — clamp");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn pick_compute_budget_above_ceiling_errors() {
        let err = pick_compute_budget(MAX_CU_BUDGET + 1).unwrap_err();
        match err {
            BudgetError::ExceedsRuntimeCeiling { worst_case_cu } => {
                assert_eq!(worst_case_cu, MAX_CU_BUDGET + 1);
            }
        }
    }

    #[test]
    fn compute_budget_policy_passes_through() {
        let bitmask = [true, true, true, true, true, false, false];
        let mut operator_set = [[0u8; 32]; 7];
        for i in 0..7 {
            operator_set[i] = [i as u8; 32];
        }
        let mut attestations: [Option<[u8; 64]>; 7] = [None; 7];
        for i in 0..5 {
            attestations[i] = Some([0xAA + i as u8; 64]);
        }
        let payload = [0u8; 32];
        let mut inputs = sample_inputs(&bitmask, &operator_set, &attestations, &payload);
        inputs.compute_budget = ComputeBudgetPolicy::SetLimit(400_000);
        let tx = build_publish_transaction(&inputs).expect("build");
        match tx.compute_budget {
            ComputeBudgetPolicy::SetLimit(n) => assert_eq!(n, 400_000),
            other => panic!("unexpected: {other:?}"),
        }
    }
}
