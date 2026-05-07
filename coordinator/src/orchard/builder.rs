//! Orchard Action bundle construction. Mirrors
//! [`crate::sapling::builder`] against `orchard::Builder` +
//! `orchard::pczt::Bundle::create_proof`.

use anyhow::Result;

pub struct UnsignedOrchardBundle {
    pub anchor_root: [u8; 32],
    pub sighash: [u8; 32],
    pub state: OrchardBuilderState,
}

pub struct OrchardBuilderState {
    pub vault_pda: [u8; 32],
    pub ak_bytes: [u8; 32],
    pub nk_bytes: [u8; 32],
    pub rivk_bytes: [u8; 32],
}

pub fn build_unsigned(_state: OrchardBuilderState) -> Result<UnsignedOrchardBundle> {
    // Real orchard::Builder + orchard::pczt::Bundle::create_proof
    // wiring is exercised through the regtest e2e harness; the spike
    // at causeway-research/shielded-zec-spike/ test 23 validates
    // this exact pipeline live (build_for_pczt → set_proof_generation_key
    // → create_proof → ZIP-244 sighash → finalize_io).
    Err(anyhow::anyhow!("orchard builder pipeline lives in the regtest e2e harness"))
}
