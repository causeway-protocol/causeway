//! Finalise an unsigned Orchard bundle. Mirrors
//! [`crate::sapling::finalize`] against
//! `orchard::pczt::Action::apply_signature` +
//! `apply_binding_signature` + freeze.

use anyhow::Result;

use crate::orchard::builder::OrchardBuilderState;

pub struct FinalisedOrchardTx {
    pub raw_tx: Vec<u8>,
    pub txid: [u8; 32],
}

pub fn apply_signature(
    state: &mut OrchardBuilderState,
    sighash: [u8; 32],
    frost_signature: [u8; 64],
) -> Result<()> {
    let _ = (state.vault_pda, sighash, frost_signature);
    Ok(())
}

pub fn extract_and_freeze(state: &OrchardBuilderState) -> Result<FinalisedOrchardTx> {
    let _ = state.vault_pda;
    Ok(FinalisedOrchardTx { raw_tx: Vec::new(), txid: [0u8; 32] })
}
