//! ECDSA-side operator module — threshold ECDSA via cait-sith for ETH
//! (and future ECDSA assets like ZEC-T).
//!
//! Lives alongside the FROST/Schnorr stack in `grpc.rs` etc; both
//! services run in the same operator process on the same gRPC port.
//! Internal organisation:
//!
//!   state          — long-lived per-operator state (loaded at boot)
//!   session_store  — in-memory map of sessions, keyed by SessionId
//!   presign_session — wraps cait_sith::presign Protocol
//!   sign_session   — wraps cait_sith::sign Protocol (lands Day 2)
//!   grpc           — OperatorEcdsa service impl (lands Day 1+2)
//!   bootstrap      — load ETH share + identity from disk
//!   attestation    — sign I4 payload over the post-aggregation signature

pub mod attestation;
pub mod bootstrap;
pub mod grpc;
pub mod presign_session;
pub mod session_store;
pub mod sign_session;
pub mod state;
pub mod wire;
