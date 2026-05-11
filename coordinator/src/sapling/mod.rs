//! Coordinator-side Sapling shielded support.
//!
//! Holds per-vault FullViewingKey (encrypted at rest), runs the
//! lightwalletd compact-block scanner that decrypts incoming notes,
//! maintains the per-note IncrementalWitness, builds the unsigned
//! Sapling spend bundle (PCZT + Groth16), drives the FROST round
//! against operators, and finalises the bundle into a broadcastable
//! v5 transaction.

pub mod anchor;
pub mod builder;
pub mod diversifier;
pub mod finalize;
pub mod lwd_subscribe;
pub mod note_scanner;
pub mod prover;
pub mod round;
pub mod session;
pub mod state;
pub mod round_inputs;
pub mod sighash;
pub mod spend;
pub mod vault;
pub mod witness_store;
