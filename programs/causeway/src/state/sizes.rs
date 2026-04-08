//! Account size constants. Centralizing these makes rent-exemption math
//! auditable and prevents accidental drift between `init` constraints and
//! the on-chain layout.
//!
//! All numbers include the 8-byte Anchor discriminator prefix.

use anchor_lang::{Discriminator, Space};

use super::{ProtocolConfig, Vault};

pub const DISCRIMINATOR: usize = 8;

pub const PROTOCOL_CONFIG_LEN: usize = DISCRIMINATOR + ProtocolConfig::INIT_SPACE;
pub const VAULT_LEN: usize = DISCRIMINATOR + Vault::INIT_SPACE;

/// Compile-time guard: if Anchor changes the discriminator length, fail loudly.
const _: () = assert!(ProtocolConfig::DISCRIMINATOR.len() == DISCRIMINATOR);
const _: () = assert!(Vault::DISCRIMINATOR.len() == DISCRIMINATOR);
