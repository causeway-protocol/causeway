//! Operator-side Sapling FROST asset handler.
//!
//! Holds the operator's `KeyPackage` for one Sapling vault, runs the
//! per-spend round1::commit / round2::sign flow under direction of
//! the coordinator, and persists nonces between rounds in the same
//! transcript-DB shape the BTC FROST handler uses.

pub mod grpc;
pub mod handler;
pub mod round;
