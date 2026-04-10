//! Account size constants. Centralizing these makes rent-exemption math
//! auditable and prevents accidental drift between `init` constraints and
//! the on-chain layout.
//!
//! All numbers include the 8-byte Anchor discriminator prefix.

use anchor_lang::{Discriminator, Space};

use super::{ProtocolConfig, SigningRequest, Vault};

pub const DISCRIMINATOR: usize = 8;

pub const PROTOCOL_CONFIG_LEN: usize = DISCRIMINATOR + ProtocolConfig::INIT_SPACE;
pub const VAULT_LEN: usize = DISCRIMINATOR + Vault::INIT_SPACE;
pub const SIGNING_REQUEST_LEN: usize = DISCRIMINATOR + SigningRequest::INIT_SPACE;

/// Compile-time guard: if Anchor changes the discriminator length, fail loudly.
const _: () = assert!(ProtocolConfig::DISCRIMINATOR.len() == DISCRIMINATOR);
const _: () = assert!(Vault::DISCRIMINATOR.len() == DISCRIMINATOR);
const _: () = assert!(SigningRequest::DISCRIMINATOR.len() == DISCRIMINATOR);

/// Sanity bound on `SigningRequest`. The value below is the upper bound the
/// spec implies: 1 (bump) + 32 (vault) + 32 (tenant) + 32 (request_id) +
/// 32 (path hash) + 133 (path blob) + 1 (path len) + 32 (sighash) +
/// 1 (sighash kind) + 8 (deadline slot) + 8 (created slot) +
/// 9 (Option<u64> completed slot) + 1 (drain bool) +
/// 33 (Option<[u8;32]> destination hash) + 1 (status) +
/// 5 (participating bools) +
/// (1 + 1 + 80 + 1 + 1 + 32 + 5 * 65) (Option<CompletedSignature>) +
/// 32 (rent_payer) ≈ 800. Keeping a generous ceiling here so future
/// audits have an explicit upper-bound reference.
pub const SIGNING_REQUEST_LEN_CEILING: usize = 1024;
const _: () = assert!(SIGNING_REQUEST_LEN <= SIGNING_REQUEST_LEN_CEILING);
