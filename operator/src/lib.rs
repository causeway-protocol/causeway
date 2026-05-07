//! Causeway operator daemon — library surface.
//!
//! The binary in `main.rs` re-exports these modules for the running
//! daemon; tests pull them in via `causeway_operator::…`.

pub mod attestation;
pub mod bootstrap;
pub mod db;
pub mod ecdsa;
pub mod grpc;
pub mod orchard;
pub mod round;
pub mod sapling;
pub mod secret;
pub mod share_db;
pub mod state;
pub mod timeout;
pub mod transcript;
pub mod validation;
