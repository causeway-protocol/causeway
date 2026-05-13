//! Coordinator-side Orchard shielded support.
//!
//! Pipeline (mirror of [`crate::sapling`] against FROST-RedPallas +
//! Halo 2):
//!
//!   prover (Halo 2 ProvingKey at boot) →
//!   scanner (LWD subscribe → MerkleHashOrchard witness tracking) →
//!   diversifier (per-user payment address) →
//!   builder (orchard::Builder + Bundle::create_proof) →
//!   sighash (ZIP-244 v5 shielded) →
//!   round (FROST-RedPallas 5-of-7 over operator gRPC) →
//!   finalize (apply_signature + apply_binding_signature + freeze) →
//!   spend (top-level orchestrator) →
//!   broadcast (lwd send_transaction)
//!
//! Persistence shapes mirror Sapling: anchor / witness_store / vault /
//! note_store survive coordinator restarts.

pub mod anchor;
pub mod builder;
pub mod diversifier;
pub mod finalize;
pub mod note_scanner;
pub mod note_store;
pub mod persist;
pub mod prover;
pub mod round;
pub mod round_inputs;
pub mod scan_runner;
pub mod session;
pub mod sighash;
pub mod spend;
pub mod state;
pub mod vault;
pub mod witness_store;
