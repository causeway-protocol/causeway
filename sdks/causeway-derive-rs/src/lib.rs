//! `causeway-derive` — off-chain stateless address derivation for
//! Causeway tenants.
//!
//! Public surface:
//!
//! ```
//! use causeway_derive::{derive_address, AssetId, Network};
//!
//! let vault_pubkey = [0x02, /* … 32 more bytes of compressed secp256k1 key … */];
//! ```
//!
//! For BTC the output is a bech32m P2TR address (`bc1p…` / `tb1p…`).
//! For ETH (M1.1) the output is a 0x-hex 20-byte address. For ZEC-T
//! (M1.2) a t-address. Path B/C tenants need a registry lookup; out of
//! scope for the M1.0 SDK skeleton — added once Path B/C lands.
//!
//! The byte layout MUST match the on-chain `causeway` program and the
//! coordinator/operator implementations exactly. The shared JSON
//! fixtures under `programs/causeway/tests/fixtures/` are the cross-
//! implementation source of truth.

pub mod btc;
pub mod path;
pub mod tweak;

pub use btc::Network;
