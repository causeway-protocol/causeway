//! Tenant demo program for Causeway.
//!
//! Demonstrates the canonical integration pattern: derive a per-tenant
//! authority PDA under THIS program's key, sign-as-PDA via
//! `invoke_signed`, and CPI into Causeway's `request_signing`. Per-request
//! state lives in a small `TenantRequest` account so the demo UI can poll
//! progress without re-querying Causeway accounts directly.
//!
//! Out of scope: wallet logic, UTXO selection, fee estimation. The
//! status page handles all of that off-chain.

use anchor_lang::prelude::*;

declare_id!("8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR");

#[program]
pub mod tenant_demo {
    use super::*;
}
