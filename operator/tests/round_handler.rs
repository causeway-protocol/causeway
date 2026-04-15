//! Integration tests for the operator's round-handler stack.
//!
//! Exercises `OperatorService::begin_signing_round` end-to-end: the
//! request flows through the dispatch evaluator and into the in-memory
//! transcript store. Verifies the spec-mandated at-most-one-non-terminal
//! rule and the dual-coordinator conflict semantics.

use causeway_operator::grpc::proto::{
    BeginSigningRoundOutcome, BeginSigningRoundRequest, RoundId,
};
use causeway_operator::grpc::OperatorService;
use causeway_operator::grpc::proto::operator_signing_server::OperatorSigning;
use tonic::Request;

fn make_request(round_id_byte: u8, pda_byte: u8, attempt: u32) -> BeginSigningRoundRequest {
    BeginSigningRoundRequest {
        round_id: Some(RoundId {
            bytes: vec![round_id_byte; 32],
        }),
        attempt_index: attempt,
        signing_request_pda: vec![pda_byte; 32],
        participating_operators_bitmask: 0b1010111,
        sighash_to_sign: vec![0xAAu8; 32],
        derivation_path_canonical: vec![0x01, 0x05, b'a', b'l', b'i', b'c', b'e'],
        asset: "Btc".into(),
        sighash_kind: 0,
    }
}

#[tokio::test]
async fn at_most_one_non_terminal_round_per_pda() {
    let svc = OperatorService::new();

    // First dispatch: accepted.
    let r1 = svc
        .begin_signing_round(Request::new(make_request(0xAA, 0x11, 0)))
        .await
        .expect("call ok");
    assert_eq!(
        r1.into_inner().outcome,
        BeginSigningRoundOutcome::Accepted as i32
    );

    // Second dispatch with a *different* round_id for the same PDA must
    // be rejected as RoundConflict — there's already an active round.
    let r2 = svc
        .begin_signing_round(Request::new(make_request(0xBB, 0x11, 0)))
        .await
        .expect("call ok");
    let resp = r2.into_inner();
    assert_eq!(
        resp.outcome,
        BeginSigningRoundOutcome::RoundConflict as i32,
        "second dispatch for same PDA must be rejected"
    );
    let existing = resp.existing_round_id.expect("existing_round_id surfaced");
    assert_eq!(existing.bytes, vec![0xAAu8; 32]);
}

#[tokio::test]
async fn idempotent_resubmit_of_same_round_id_is_accepted() {
    let svc = OperatorService::new();
    let r1 = svc
        .begin_signing_round(Request::new(make_request(0xAA, 0x11, 0)))
        .await
        .expect("first")
        .into_inner();
    assert_eq!(r1.outcome, BeginSigningRoundOutcome::Accepted as i32);

    // Same round_id again — coordinator retried after a transient
    // network failure. The handler treats it as idempotent.
    let r2 = svc
        .begin_signing_round(Request::new(make_request(0xAA, 0x11, 0)))
        .await
        .expect("second")
        .into_inner();
    assert_eq!(r2.outcome, BeginSigningRoundOutcome::Accepted as i32);
}

#[tokio::test]
async fn distinct_pdas_can_have_concurrent_rounds() {
    // The at-most-one rule is *per PDA*. Two different signing requests
    // can be in flight simultaneously.
    let svc = OperatorService::new();
    let r1 = svc
        .begin_signing_round(Request::new(make_request(0xAA, 0x11, 0)))
        .await
        .expect("first")
        .into_inner();
    let r2 = svc
        .begin_signing_round(Request::new(make_request(0xCC, 0x22, 0)))
        .await
        .expect("second")
        .into_inner();
    assert_eq!(r1.outcome, BeginSigningRoundOutcome::Accepted as i32);
    assert_eq!(r2.outcome, BeginSigningRoundOutcome::Accepted as i32);
}

#[tokio::test]
async fn malformed_round_id_is_rejected() {
    let svc = OperatorService::new();
    let mut req = make_request(0xAA, 0x11, 0);
    req.round_id = Some(RoundId { bytes: vec![1, 2, 3] }); // not 32 bytes
    let err = svc
        .begin_signing_round(Request::new(req))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn post_commit_lock_rejects_smaller_round_id() {
    // Scenario: coordinator A's dispatch is accepted at round_id 0xAA.
    // Operator transitions InProgress (nonces generated). Coordinator B
    // then dispatches with round_id 0x01 (lex-smaller). The operator
    // MUST reject with `RoundConflict` and surface the active 0xAA —
    // even though 0x01 would have won the pre-commit tiebreak.

    let svc = OperatorService::new();
    let r1 = svc
        .begin_signing_round(Request::new(make_request(0xAA, 0x11, 0)))
        .await
        .expect("first")
        .into_inner();
    assert_eq!(r1.outcome, BeginSigningRoundOutcome::Accepted as i32);

    // Manually transition the round to `InProgress` to simulate
    // round-1 nonce generation having happened.
    {
        let mut store = svc.store.lock().await;
        let active_round_id = store
            .lookup_by_round_id(&[0xAAu8; 32])
            .expect("found")
            .round_id;
        assert!(store.mark_in_progress(&active_round_id));
    }

    let r2 = svc
        .begin_signing_round(Request::new(make_request(0x01, 0x11, 0)))
        .await
        .expect("second")
        .into_inner();
    assert_eq!(
        r2.outcome,
        BeginSigningRoundOutcome::RoundConflict as i32,
        "post-commit lock must reject smaller round_id"
    );
    let existing = r2.existing_round_id.expect("existing surfaced");
    assert_eq!(existing.bytes, vec![0xAAu8; 32]);
    assert!(
        !r2.pre_commit_state,
        "operator reports post-commit so coordinator stops trying lex tiebreak"
    );
}

/// pre_commit_state flag — RoundConflict response distinguishes
/// pre-commit (lex tiebreak still applicable) from post-commit (locked).
#[tokio::test]
async fn round_conflict_response_distinguishes_pre_and_post_commit() {
    let svc = OperatorService::new();
    svc.begin_signing_round(Request::new(make_request(0xAA, 0x11, 0)))
        .await
        .unwrap();

    // Pre-commit: existing round is in `Initialized`, hasn't generated nonces.
    let pre = svc
        .begin_signing_round(Request::new(make_request(0xBB, 0x11, 0)))
        .await
        .expect("pre")
        .into_inner();
    assert_eq!(pre.outcome, BeginSigningRoundOutcome::RoundConflict as i32);
    assert!(
        pre.pre_commit_state,
        "active round in Initialized → pre_commit_state must be true"
    );

    // Promote the active round to InProgress (post-commit).
    {
        let mut s = svc.store.lock().await;
        assert!(s.mark_in_progress(&[0xAAu8; 32]));
    }

    let post = svc
        .begin_signing_round(Request::new(make_request(0xCC, 0x11, 0)))
        .await
        .expect("post")
        .into_inner();
    assert_eq!(post.outcome, BeginSigningRoundOutcome::RoundConflict as i32);
    assert!(
        !post.pre_commit_state,
        "active round in InProgress → pre_commit_state must be false"
    );
}

/// T-009-A — single-coordinator happy path. `BeginSigningRound` arrives,
/// is accepted; the row sits in `Initialized` until round-1 commitments
/// flow through (full handler completion lands Day 9).
#[tokio::test]
async fn t_009_a_single_coordinator_happy_path() {
    let svc = OperatorService::new();
    let r = svc
        .begin_signing_round(Request::new(make_request(0x01, 0x10, 0)))
        .await
        .expect("call")
        .into_inner();
    assert_eq!(r.outcome, BeginSigningRoundOutcome::Accepted as i32);
    assert!(r.pre_commit_state, "fresh dispatch is in pre-commit state");
}

/// T-009-B — concurrent dispatch: two BeginSigningRound calls arrive
/// 50ms apart with different round_ids and `attempt_index == 0`.
/// First-write wins; second is rejected with RoundConflict.
#[tokio::test]
async fn t_009_b_concurrent_dispatch_first_write_wins() {
    use std::time::Duration;
    let svc = OperatorService::new();
    let svc_for_b = OperatorService {
        store: svc.store.clone(),
    };

    let a_handle = tokio::spawn(async move {
        svc.begin_signing_round(Request::new(make_request(0x11, 0xAA, 0)))
            .await
            .map(|r| r.into_inner())
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let b_resp = svc_for_b
        .begin_signing_round(Request::new(make_request(0x99, 0xAA, 0)))
        .await
        .expect("b call")
        .into_inner();
    let a_resp = a_handle.await.unwrap().unwrap();

    // A landed first; A is Accepted, B is RoundConflict.
    assert_eq!(a_resp.outcome, BeginSigningRoundOutcome::Accepted as i32);
    assert_eq!(b_resp.outcome, BeginSigningRoundOutcome::RoundConflict as i32);
}

/// T-009-C — post-commit lock: round-1 nonces have been generated;
/// a smaller round_id arrives. Must reject with RoundConflict (not lex-
/// switch). Same as `post_commit_lock_rejects_smaller_round_id` above
/// — kept as an explicit T-009-C label for traceability.
#[tokio::test]
async fn t_009_c_post_commit_lock_holds() {
    let svc = OperatorService::new();
    svc.begin_signing_round(Request::new(make_request(0xAA, 0x11, 0)))
        .await
        .unwrap();
    {
        let mut s = svc.store.lock().await;
        s.mark_in_progress(&[0xAAu8; 32]);
    }
    let resp = svc
        .begin_signing_round(Request::new(make_request(0x01, 0x11, 0)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.outcome, BeginSigningRoundOutcome::RoundConflict as i32);
    assert!(!resp.pre_commit_state);
}

/// T-009-D — round timeout: round started, no round-2 shares within
/// the timeout window. Operator transitions to `Terminal::TimedOut`,
/// frees the lock so the next attempt_index can be dispatched.
#[tokio::test]
async fn t_009_d_round_timeout_releases_lock() {
    use causeway_operator::round::Terminal;
    use causeway_operator::timeout::RoundTimeout;
    use std::time::Duration;

    let svc = OperatorService::new();
    svc.begin_signing_round(Request::new(make_request(0xDD, 0x44, 0)))
        .await
        .unwrap();

    {
        let mut s = svc.store.lock().await;
        assert!(s.mark_in_progress(&[0xDDu8; 32]));
    }
    // Arm a fast timer for the test.
    let _timer = RoundTimeout::arm_with_duration(
        svc.store.clone(),
        [0xDDu8; 32],
        Duration::from_millis(50),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;

    {
        let s = svc.store.lock().await;
        let row = s.lookup_by_round_id(&[0xDDu8; 32]).unwrap();
        assert!(matches!(
            row.state,
            causeway_operator::round::RoundState::Terminal(Terminal::TimedOut)
        ));
        // Lock is released — `lookup_active` returns None.
        assert!(s.lookup_active(&[0x44u8; 32]).is_none());
    }

    // After release, attempt_index = 1 must be accepted.
    let resp = svc
        .begin_signing_round(Request::new(make_request(0xDE, 0x44, 1)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.outcome, BeginSigningRoundOutcome::Accepted as i32);
}

/// T-009-E — explicit retry-after-timeout test. Same shape as T-009-D
/// final assertion, kept separate for traceability.
#[tokio::test]
async fn t_009_e_retry_after_timed_out() {
    use causeway_operator::round::Terminal;
    let svc = OperatorService::new();
    svc.begin_signing_round(Request::new(make_request(0xE5, 0x55, 0)))
        .await
        .unwrap();
    {
        let mut s = svc.store.lock().await;
        s.mark_in_progress(&[0xE5u8; 32]);
        s.transition_terminal(&[0xE5u8; 32], Terminal::TimedOut, None, None);
    }
    let resp = svc
        .begin_signing_round(Request::new(make_request(0xE6, 0x55, 1)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.outcome, BeginSigningRoundOutcome::Accepted as i32);
}

/// T-009-F — replay path: a coordinator queries a round_id that's
/// already `Terminal::Completed`. Operator looks up the cached payload
/// and returns it without doing any fresh cryptographic work.
///
/// Driven via the transcript store directly here; the gRPC surface
/// integration lands once SubmitRound2Shares is wired (Day 9).
#[tokio::test]
async fn t_009_f_completed_round_serves_cached_payload() {
    use causeway_operator::round::Terminal;

    let svc = OperatorService::new();
    svc.begin_signing_round(Request::new(make_request(0xF1, 0x77, 0)))
        .await
        .unwrap();
    let attestation = [0xCCu8; 64];
    let final_sig = vec![0xDDu8; 64];
    {
        let mut s = svc.store.lock().await;
        s.mark_in_progress(&[0xF1u8; 32]);
        assert!(s.transition_terminal(
            &[0xF1u8; 32],
            Terminal::Completed,
            Some(final_sig.clone()),
            Some(attestation),
        ));
    }
    let s = svc.store.lock().await;
    let cached = s
        .cached_completed_payload(&[0xF1u8; 32])
        .expect("cached payload");
    assert_eq!(cached.final_signature, final_sig);
    assert_eq!(cached.operator_attestation, attestation);
}

/// T-009-G — on-chain mismatch: the dispatched sighash does not match
/// what's actually on-chain. Surfaced through the validation predicate
/// (commit #115). The full path-through to the gRPC layer lands when
/// the RPC client is wired; here we assert the predicate fires.
#[tokio::test]
async fn t_009_g_on_chain_sighash_mismatch_rejected() {
    use causeway_operator::validation::{
        validate_against_chain, BeginSigningParams, OnChainCheckError, OnChainRequestSnapshot,
    };

    let snap = OnChainRequestSnapshot {
        status_pending: true,
        vault: [0u8; 32],
        tenant: [0u8; 32],
        derivation_path_hash: [0x33u8; 32],
        sighash_to_sign: [0x44u8; 32],
        sighash_kind: 0,
        deadline_slot: 5_000,
        is_rotation_drain: false,
    };
    let pda = [0u8; 32];
    let rid = [0u8; 32];
    let path_hash = [0x33u8; 32];
    // Operator was told to sign 0xFF... but on-chain says 0x44...
    let bad_sighash = [0xFFu8; 32];
    let params = BeginSigningParams {
        round_id: &rid,
        attempt_index: 0,
        signing_request_pda: &pda,
        sighash_to_sign: &bad_sighash,
        derivation_path_hash: &path_hash,
        sighash_kind: 0,
        current_slot: 100,
    };
    assert_eq!(
        validate_against_chain(&params, &snap).unwrap_err(),
        OnChainCheckError::SighashMismatch
    );
}

#[tokio::test]
async fn malformed_pda_is_rejected() {
    let svc = OperatorService::new();
    let mut req = make_request(0xAA, 0x11, 0);
    req.signing_request_pda = vec![0u8; 16];
    let err = svc
        .begin_signing_round(Request::new(req))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
}
