//! T-013-D — end-to-end with mocked operators. Drive the full
//! coordinator pipeline from `RequestCreated` through subset selection
//! through round-1/round-2 collection. Stops just before
//! `complete_signing` publication (commit #136 wires the publisher).
//!
//! This is the "wire the pieces together" test. It runs against the
//! pure modules; no live RPC, no live gRPC. The next layer up
//! (Day 11's harness) drives this against `solana-test-validator`.

use causeway_coordinator::dispatch::{build_begin_request, DispatchPayload};
use causeway_coordinator::heartbeat::HeartbeatSnapshot;
use causeway_coordinator::observer::RequestCreated;
use causeway_coordinator::round_shuttle::RoundCollection;
use causeway_coordinator::select_subset::{select_subset, M1_K_SIG};

#[tokio::test]
async fn t_013_d_end_to_end_dispatch_flow() {
    // 1. RequestCreated event arrives from log subscription.
    let event = RequestCreated {
        signing_request_pda: [0xAA; 32],
        vault: [0x11; 32],
        tenant: [0x22; 32],
        derivation_path_hash: [0x33; 32],
        sighash_to_sign: [0x44; 32],
        deadline_slot: 5_000,
        is_rotation_drain: false,
    };

    // 2. Heartbeat snapshot: all 7 operators online.
    let mut snap = HeartbeatSnapshot::new();
    for i in 0..7 {
        snap.record_success(i);
    }
    let online = snap.online();

    // 3. Subset selection.
    let bitmask_byte =
        select_subset(&event.signing_request_pda, &online, M1_K_SIG).expect("subset");
    let mut bitmask_bools = [false; 7];
    for i in 0..7 {
        bitmask_bools[i] = (bitmask_byte & (1 << i)) != 0;
    }
    assert_eq!(bitmask_byte.count_ones(), 5);

    // 4. Build the BeginSigningRound request that goes out over gRPC.
    let path_canonical = vec![0x01, 0x05, b'a', b'l', b'i', b'c', b'e'];
    let payload = DispatchPayload {
        signing_request_pda: &event.signing_request_pda,
        attempt_index: 0,
        participating: &bitmask_bools,
        sighash_to_sign: &event.sighash_to_sign,
        derivation_path_canonical: &path_canonical,
        derivation_path_hash: &event.derivation_path_hash,
        asset: "Btc",
        sighash_kind: 0,
    };
    let begin_req = build_begin_request(&payload);
    assert_eq!(begin_req.attempt_index, 0);
    assert_eq!(
        begin_req.participating_operators_bitmask as u8,
        bitmask_byte
    );

    // 5. Mock operators reply with their round-1 commitments. Coordinator
    // collects them via RoundCollection.
    let mut collection = RoundCollection::new();
    for op_idx in 0..7u8 {
        if (bitmask_byte & (1 << op_idx)) != 0 {
            let blob = vec![op_idx; 32]; // mock commitment
            let _ = collection.record_commitment(op_idx, blob, M1_K_SIG);
        }
    }
    assert!(collection.round1_complete(M1_K_SIG));
    assert_eq!(collection.commitments.len(), 5);

    // 6. Coordinator fans round-1 commitments back out and waits on
    // round-2 shares. Mock operators return their shares.
    for op_idx in 0..7u8 {
        if (bitmask_byte & (1 << op_idx)) != 0 {
            let blob = vec![0xAA + op_idx; 32]; // mock signature share
            let _ = collection.record_share(op_idx, blob, M1_K_SIG);
        }
    }
    assert!(collection.round2_complete(M1_K_SIG));
    assert_eq!(collection.shares.len(), 5);

    // At this point the coordinator hands off to the publisher (commit
    // #136). End of T-013-D scope.
}
