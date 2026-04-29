//! FROST-secp256k1-Taproot for Causeway BTC vaults.
//!
//! This crate is the off-chain side of the BTC signing path. It owns:
//!
//! * The **DKG ceremony harness** — a 5-party threshold-key generation
//!   that runs in-process for tests and over gRPC for the real demo.
//! * The **signing round** — three operators run FROST round-1 (commit) and
//!   round-2 (sign) to produce a single 64-byte BIP-340 Schnorr signature.
//! * The **two-tweak composition** — the Causeway tenant tweak (spec §6.2)
//!   composed with the BIP-341 TapTweak (spec §6.7), applied via the
//!   library's native `KeyPackage::tweak` API so each operator's share is
//!   transformed locally without ever materialising the full secret.
//! * The **address derivation** — pure secp256k1 + bech32m encoding,
//!   byte-identical with `causeway-derive` and `@causeway-sh/derive`.
//!
//! All of this is independent of the Causeway Solana program — that's the
//! deliberate split: the program is the source of truth for *which* sighash
//! gets signed, this crate is the source of truth for *how* the signature
//! is produced.

pub mod address;
pub mod broadcast;
pub mod causeway_tweak;
pub mod dkg;
pub mod sighash;
pub mod sign;
pub mod transcript;
pub mod tweak;

pub use frost_secp256k1_tr as frost;
