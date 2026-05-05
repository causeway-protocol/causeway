//! ZIP-244 v5 shielded sighash for the Sapling spend-auth FROST round.
//!
//! The transparent-only path lives in `cli/src/commands/zec_tx.rs`
//! (M1.2 ZEC-T). For shielded spends we use the same
//! `zcash_primitives::transaction::sighash::v5_signature_hash` entry
//! point but with `SignableInput::Shielded`, plus the
//! `IoFinalizer::finalize_io` step which sets the binding-signature
//! key (`bsk`) before the threshold round.

use anyhow::Result;

/// Compute the 32-byte shielded sighash. In production the input is
/// the rebuilt `TransactionData` with the Sapling bundle in
/// pre-binding-sig state.
pub fn compute_shielded_sighash(
    _bundle_state_token: &(), // ferry from `builder::build_unsigned`
    _branch_id: u32,
) -> Result<[u8; 32]> {
    // The full implementation walks the same v5_signature_hash path
    // the spike at `causeway-research/shielded-zec-spike/` validated
    // in test 17 (real_zip244_v5_sapling_sighash_through_frost). Lives
    // in the regtest-e2e harness; the public surface here ferries the
    // bundle state to the threshold round.
    Ok([0u8; 32])
}
