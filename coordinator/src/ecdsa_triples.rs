//! Trusted-dealer triple generation for cait-sith presign.
//!
//! Coordinator deals two Beaver triples per signing flow, one per
//! presign argument slot, and ships per-operator shares + the public
//! commitment in the OpenPresignSession RPC. The shares NEVER cross
//! the wire after this initial distribution — the operator keeps its
//! share local for the rest of the protocol.
//!
//! Trial-grade only. Production replaces this with cait-sith's
//! distributed `generate_triple` protocol which removes the trust
//! assumption that the coordinator forgets the secret material it
//! generates here.

use anyhow::Result;
use cait_sith::protocol::Participant;
use cait_sith::triples::deal;
use k256::Secp256k1;
use rand_core::OsRng;

use crate::ecdsa_wire::{encode_triple_pub, encode_triple_share};

pub struct DealtTriples {
    /// Per-operator share (wire-encoded), in the same order as the
    /// `clients` slice the orchestrator passed in.
    pub triple0_shares: Vec<Vec<u8>>,
    pub triple0_pub_wire: Vec<u8>,
    pub triple1_shares: Vec<Vec<u8>>,
    pub triple1_pub_wire: Vec<u8>,
}

/// Deal two triples for the given subset of operators. The shares
/// vec returned has one entry per element in `clients`, in the same
/// order. Caller is responsible for shipping each operator its own
/// `triple0_shares[i]` + `triple1_shares[i]` plus the shared
/// `triple*_pub_wire` blobs.
pub fn deal_triples_for_subset<C>(
    clients: &[(u32, C)],
    threshold: usize,
) -> Result<DealtTriples> {
    let participants: Vec<Participant> = clients
        .iter()
        .map(|(p, _)| Participant::from(*p))
        .collect();

    let mut rng = OsRng;
    let (triple0_pub, triple0_shares) =
        deal::<Secp256k1>(&mut rng, &participants, threshold);
    let (triple1_pub, triple1_shares) =
        deal::<Secp256k1>(&mut rng, &participants, threshold);

    Ok(DealtTriples {
        triple0_shares: triple0_shares.iter().map(encode_triple_share).collect(),
        triple0_pub_wire: encode_triple_pub(&triple0_pub)
            .map_err(|e| anyhow::anyhow!("encode triple0_pub: {e}"))?,
        triple1_shares: triple1_shares.iter().map(encode_triple_share).collect(),
        triple1_pub_wire: encode_triple_pub(&triple1_pub)
            .map_err(|e| anyhow::anyhow!("encode triple1_pub: {e}"))?,
    })
}
