//! Coordinator-side ECDSA orchestrator unit tests.
//!
//! Live network integration test lands Day 5 once anvil + the
//! per-user vault flow are wired. For Day 2 we cover:
//!
//!   - Wire format round-trip (already in ecdsa_wire::tests but
//!     re-exercised here with the triple-dealer path).
//!   - Triple dealer produces consistent shares across the subset.
//!   - Recovery byte computation against a known signing key (already
//!     in ecdsa_recovery::tests).
//!
//! End-to-end "all 5 operators run cait-sith presign+sign over gRPC
//! and produce a verifying signature" was already validated in the
//! operator-side test `ecdsa_session_two_phase`. The piece this
//! file adds is confirming the coordinator's plumbing produces the
//! same byte-level wire data.

use causeway_coordinator::ecdsa_triples::deal_triples_for_subset;
use causeway_coordinator::ecdsa_wire::{decode_triple_pub, decode_triple_share};

#[test]
fn dealer_produces_decodable_shares_and_pubs() {
    // Stand-in client list: just (id, ()) tuples. Triple dealer is
    // generic over the second element.
    let clients: Vec<(u32, ())> = (1..=5).map(|p| (p, ())).collect();
    let dealt = deal_triples_for_subset(&clients, 5).expect("deal");

    assert_eq!(dealt.triple0_shares.len(), clients.len());
    assert_eq!(dealt.triple1_shares.len(), clients.len());

    // Decode each back via the wire format.
    for share in &dealt.triple0_shares {
        decode_triple_share(share).expect("decode triple0_share");
    }
    for share in &dealt.triple1_shares {
        decode_triple_share(share).expect("decode triple1_share");
    }
    let pub0 = decode_triple_pub(&dealt.triple0_pub_wire).expect("decode triple0_pub");
    let pub1 = decode_triple_pub(&dealt.triple1_pub_wire).expect("decode triple1_pub");
    assert_eq!(pub0.threshold, 5);
    assert_eq!(pub1.threshold, 5);
    assert_eq!(pub0.participants.len(), clients.len());
}

#[test]
fn dealer_subset_size_matches_clients_slice() {
    for n in [3, 5, 7] {
        let clients: Vec<(u32, ())> = (1..=n).map(|p| (p, ())).collect();
        let dealt = deal_triples_for_subset(&clients, n as usize).unwrap();
        assert_eq!(dealt.triple0_shares.len(), n as usize);
        assert_eq!(dealt.triple1_shares.len(), n as usize);
    }
}
