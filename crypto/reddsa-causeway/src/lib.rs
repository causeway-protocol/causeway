//! FROST-RedJubjub and FROST-RedPallas for Causeway shielded ZEC vaults.
//!
//! Two pool modules ([`sapling`] and [`orchard`]) parametrized over a
//! shared [`Ciphersuite`] trait. The Sapling and Orchard pipelines are
//! structurally identical — same FROST round shape, same DKG flow,
//! same signature aggregation — only the underlying group differs
//! (Jubjub vs Pasta) and the bundle-application surface
//! (`sapling::Spend::apply_signature` vs
//! `orchard::Action::apply_signature`).
//!
//! Mirrors the architecture of `causeway-frost-btc` for BTC.

#![forbid(unsafe_code)]

pub mod ciphersuite;
pub mod dkg;
pub mod orchard;
pub mod orchard_share;
pub mod sapling;
pub mod share;
pub mod tweak;
pub mod wire;
pub mod wire_codec;

