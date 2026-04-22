//! Trusted-dealer triple generation for cait-sith presign — stub.
//!
//! Real impl lands in next commit. For this commit we only need the
//! type signature so the orchestrator compiles.

use anyhow::Result;
use tonic::transport::Channel;

/// Pre-encoded triple shares + pubs ready to ship to operators.
pub struct DealtTriples {
    /// Per-operator share (wire-encoded), in the same order as the
    /// `clients` slice the orchestrator passed in.
    pub triple0_shares: Vec<Vec<u8>>,
    pub triple0_pub_wire: Vec<u8>,
    pub triple1_shares: Vec<Vec<u8>>,
    pub triple1_pub_wire: Vec<u8>,
}

pub fn deal_triples_for_subset<C>(
    _clients: &[(u32, C)],
    _threshold: usize,
) -> Result<DealtTriples> {
    // Real impl lands in next commit.
    anyhow::bail!("deal_triples_for_subset not implemented yet")
}

// Avoid an unused-import warning until the real impl arrives.
const _: fn() -> Channel = || -> Channel {
    panic!("placeholder");
};
