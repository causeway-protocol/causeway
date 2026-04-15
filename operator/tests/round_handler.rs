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
