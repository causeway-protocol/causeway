//! Authority check helpers shared by privileged instructions.
//!
//! Each `Causeway` instruction that requires governance / pause / upgrade
//! authority funnels through one of these helpers so the failure modes are
//! consistent and the named error variants are surfaced uniformly.

use anchor_lang::prelude::*;

use crate::errors::CausewayError;
use crate::state::ProtocolConfig;

pub fn require_governance(
    cfg: &Account<ProtocolConfig>,
    signer: &Signer,
) -> Result<()> {
    require_keys_eq!(
        signer.key(),
        cfg.governance_authority,
        CausewayError::UnauthorizedGovernanceSigner,
    );
    Ok(())
}

pub fn require_emergency_pause(
    cfg: &Account<ProtocolConfig>,
    signer: &Signer,
) -> Result<()> {
    require_keys_eq!(
        signer.key(),
        cfg.emergency_pause_authority,
        CausewayError::UnauthorizedPauseSigner,
    );
    Ok(())
}
