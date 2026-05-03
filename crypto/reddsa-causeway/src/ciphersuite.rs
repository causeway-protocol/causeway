//! Shared abstraction over the two RedDSA ciphersuites we use:
//! `frost::redjubjub` (Sapling spend-auth) and `frost::redpallas`
//! (Orchard spend-auth).
//!
//! The pool modules ([`crate::sapling`], [`crate::orchard`]) implement
//! this trait so the shared FROST round driver in `round.rs` can run
//! against either pool with the same code.

use frost_rerandomized::frost_core::Ciphersuite;

/// Marker trait for the two pools' ciphersuites. Pulls in the minimum
/// `frost-core::Ciphersuite` bound and lets pool modules attach a
/// human-readable label for logging / error messages.
pub trait ReddsaPool {
    type C: Ciphersuite;

    /// "sapling" or "orchard". Used in transcript-DB rows and tracing
    /// spans; never serialized on the wire.
    const LABEL: &'static str;
}
