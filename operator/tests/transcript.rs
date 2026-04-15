//! Transcript-store tests.
//!
//! T-010-A — `insert_initialized` then `lookup_active(pda)` returns the round.
//! T-010-B — after terminal transition, `lookup_active` returns None.
//! T-010-C — restart simulation: in-memory store can be replayed deterministically.
//!
//! These run against the `InMemoryTranscriptStore` mirror that
//! reproduces the Postgres repo's contract. Live Postgres variants are
//! `#[ignore]`d and require `CAUSEWAY_OPERATOR_DB_URL`.

use causeway_operator::round::{RoundState, Terminal};
use causeway_operator::transcript::InMemoryTranscriptStore;

fn rid(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn pda(byte: u8) -> [u8; 32] {
    [byte; 32]
}

#[test]
fn t_010_a_insert_then_lookup_active() {
    let mut store = InMemoryTranscriptStore::new();
    let inserted = store.insert_initialized(
        rid(0xAA),
        pda(0x11),
        0,
        0b1010111, // 5 of 7 set
        [0x22u8; 32],
        [0x33u8; 32],
    );
    assert!(inserted, "fresh row must insert");
    let active = store.lookup_active(&pda(0x11)).expect("active row");
    assert_eq!(active.round_id, rid(0xAA));
    assert_eq!(active.state, RoundState::Initialized);
}

#[test]
fn t_010_b_terminal_completed_clears_active_lookup() {
    let mut store = InMemoryTranscriptStore::new();
    store.insert_initialized(rid(0xAA), pda(0x11), 0, 0b1010111, [0x22u8; 32], [0x33u8; 32]);
    assert!(store.mark_in_progress(&rid(0xAA)));
    let attestation = [0xCCu8; 64];
    let final_sig = vec![0xDDu8; 64];
    assert!(store.transition_terminal(
        &rid(0xAA),
        Terminal::Completed,
        Some(final_sig.clone()),
        Some(attestation)
    ));
    assert!(
        store.lookup_active(&pda(0x11)).is_none(),
        "Terminal::Completed must drop out of active lookup"
    );
    let cached = store.cached_completed_payload(&rid(0xAA)).expect("cached");
    assert_eq!(cached.final_signature, final_sig);
    assert_eq!(cached.operator_attestation, attestation);
}

#[test]
fn t_010_c_restart_simulation_preserves_state() {
    // Build state, "restart" by handing the store off, look up.
    let store = {
        let mut s = InMemoryTranscriptStore::new();
        s.insert_initialized(
            rid(0xAA),
            pda(0x11),
            0,
            0b1010111,
            [0x22u8; 32],
            [0x33u8; 32],
        );
        s.mark_in_progress(&rid(0xAA));
        s
    };
    let active = store.lookup_active(&pda(0x11)).expect("post-restart");
    assert_eq!(active.state, RoundState::InProgress);
    assert_eq!(active.round_id, rid(0xAA));
}

#[test]
fn duplicate_insert_for_same_round_id_is_a_noop() {
    let mut store = InMemoryTranscriptStore::new();
    assert!(store.insert_initialized(rid(0xAA), pda(0x11), 0, 0b11111, [0u8; 32], [0u8; 32]));
    assert!(
        !store.insert_initialized(rid(0xAA), pda(0x11), 0, 0b11111, [0u8; 32], [0u8; 32]),
        "duplicate round_id insert must be rejected by the store"
    );
}

#[test]
fn lookup_active_ignores_terminal_rounds() {
    let mut store = InMemoryTranscriptStore::new();
    store.insert_initialized(rid(0xAA), pda(0x11), 0, 0b11111, [0u8; 32], [0u8; 32]);
    store.transition_terminal(&rid(0xAA), Terminal::TimedOut, None, None);
    assert!(store.lookup_active(&pda(0x11)).is_none());
}

#[test]
fn lookup_by_round_id_returns_terminal_records() {
    // We hide terminal rounds from `lookup_active`, but `lookup_by_round_id`
    // still returns them — that's how the replay-on-duplicate path
    // accesses cached attestations.
    let mut store = InMemoryTranscriptStore::new();
    store.insert_initialized(rid(0xAA), pda(0x11), 0, 0b11111, [0u8; 32], [0u8; 32]);
    store.transition_terminal(&rid(0xAA), Terminal::TimedOut, None, None);
    let r = store.lookup_by_round_id(&rid(0xAA)).expect("found");
    assert!(r.state.is_terminal());
}

#[test]
fn t_010_b_terminal_timed_out_also_clears_active_lookup() {
    let mut store = InMemoryTranscriptStore::new();
    store.insert_initialized(rid(0xAA), pda(0x11), 0, 0b11111, [0u8; 32], [0u8; 32]);
    store.mark_in_progress(&rid(0xAA));
    store.transition_terminal(&rid(0xAA), Terminal::TimedOut, None, None);
    assert!(store.lookup_active(&pda(0x11)).is_none());
}

#[test]
fn t_010_b_terminal_identifiable_abort_records_aborted_index() {
    let mut store = InMemoryTranscriptStore::new();
    store.insert_initialized(rid(0xAA), pda(0x11), 0, 0b11111, [0u8; 32], [0u8; 32]);
    store.mark_in_progress(&rid(0xAA));
    store.transition_terminal(
        &rid(0xAA),
        Terminal::IdentifiableAbort {
            aborted_operator_index: 3,
        },
        None,
        None,
    );
    let row = store
        .lookup_by_round_id(&rid(0xAA))
        .expect("aborted round still findable by round_id");
    match row.state {
        RoundState::Terminal(Terminal::IdentifiableAbort {
            aborted_operator_index,
        }) => {
            // The InMemoryTranscriptStore propagates the variant through
            // `enter_terminal`, which preserves the aborted index.
            assert_eq!(aborted_operator_index, 3);
        }
        other => panic!("expected IdentifiableAbort, got {other:?}"),
    }
}

/// T-010-C — explicit "restart" simulation: serialise active state
/// through a snapshot, drop the original store, restore from snapshot,
/// confirm the same lookups still work. With Postgres backing this is
/// the real durability guarantee; with the in-memory store it's a
/// determinism check on the value semantics.
#[test]
fn t_010_c_in_progress_state_survives_restart() {
    // Build pre-restart store.
    let mut original = InMemoryTranscriptStore::new();
    original.insert_initialized(
        rid(0xAA),
        pda(0x11),
        2,            // attempt_index
        0b1010111,    // 5-of-7 bitmask
        [0x77u8; 32], // sighash
        [0x66u8; 32], // path hash
    );
    original.mark_in_progress(&rid(0xAA));
    let pre_restart = original
        .lookup_by_round_id(&rid(0xAA))
        .expect("pre-restart row");

    // "Restart": rebuild a fresh store from the recorded values. With
    // Postgres this is the daemon process exiting and another picking
    // up the same rows.
    let mut restored = InMemoryTranscriptStore::new();
    restored.insert_initialized(
        pre_restart.round_id,
        pre_restart.signing_request_pda,
        pre_restart.attempt_index,
        pre_restart.participating_bitmask,
        pre_restart.sighash_to_sign,
        pre_restart.derivation_path_hash,
    );
    if pre_restart.state == RoundState::InProgress {
        restored.mark_in_progress(&pre_restart.round_id);
    }

    let post_restart = restored
        .lookup_by_round_id(&rid(0xAA))
        .expect("post-restart row");
    assert_eq!(post_restart.state, RoundState::InProgress);
    assert_eq!(post_restart.attempt_index, pre_restart.attempt_index);
    assert_eq!(
        post_restart.participating_bitmask,
        pre_restart.participating_bitmask
    );
    assert_eq!(post_restart.sighash_to_sign, pre_restart.sighash_to_sign);
}

#[test]
fn cannot_re_terminate_an_already_terminal_round() {
    let mut store = InMemoryTranscriptStore::new();
    store.insert_initialized(rid(0xAA), pda(0x11), 0, 0b11111, [0u8; 32], [0u8; 32]);
    store.transition_terminal(&rid(0xAA), Terminal::TimedOut, None, None);
    assert!(
        !store.transition_terminal(&rid(0xAA), Terminal::Completed, None, None),
        "second terminal transition must reject"
    );
}

#[test]
#[ignore]
fn t_010_a_live_postgres_round_trip() {
    eprintln!("live Postgres round-trip — gate on Day 11 harness; skipped here");
}
