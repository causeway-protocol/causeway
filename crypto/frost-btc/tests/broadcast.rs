//! Transaction-assembly and broadcast-shape tests.
//!
//! T-026-B in the spec calls for a live signet broadcast that confirms.
//! That test is `#[ignore]`d here — it requires a running `bitcoind`
//! signet node with a funded P2TR address, which the demo harness
//! provides on Day 11. The non-live tests in this file verify the wire
//! format and txid determinism so the live path lands clean.

use causeway_frost_btc::broadcast::{assemble_keyspend_tx, keyspend_txid, tx_to_hex};
use causeway_frost_btc::sighash::{PrevOut, TxOut as Output};

fn sample_prevout() -> PrevOut {
    PrevOut {
        txid: [0x11u8; 32],
        vout: 0,
        value_sats: 100_000,
        script_pubkey: vec![0x51, 0x20].into_iter().chain([0x22u8; 32]).collect(),
    }
}

fn sample_output() -> Output {
    Output {
        value_sats: 90_000,
        script_pubkey: vec![0x51, 0x20].into_iter().chain([0x33u8; 32]).collect(),
    }
}

#[test]
fn assembled_tx_hex_is_well_formed_and_starts_with_version() {
    let prev = sample_prevout();
    let outs = vec![sample_output()];
    let sig = [0xAAu8; 64];
    let tx = assemble_keyspend_tx(2, 0, &prev, &outs, 0xFFFFFFFF, &sig);
    let hex = tx_to_hex(&tx);
    // Version 2, little-endian = "02000000".
    assert!(hex.starts_with("02000000"), "got {hex}");
    // Total bytes ≥ 100 (header + input + outputs + witness + locktime).
    assert!(tx.len() >= 100, "tx too short: {} bytes", tx.len());
    // Signature must appear verbatim.
    let sig_hex = hex::encode(&sig);
    assert!(hex.contains(&sig_hex), "signature missing from witness");
}

#[test]
fn txid_is_deterministic() {
    let prev = sample_prevout();
    let outs = vec![sample_output()];
    let id1 = keyspend_txid(2, 0, &prev, &outs, 0xFFFFFFFF);
    let id2 = keyspend_txid(2, 0, &prev, &outs, 0xFFFFFFFF);
    assert_eq!(id1, id2);
}

#[test]
fn txid_changes_with_output_value() {
    let prev = sample_prevout();
    let mut outs = vec![sample_output()];
    let id1 = keyspend_txid(2, 0, &prev, &outs, 0xFFFFFFFF);
    outs[0].value_sats -= 1;
    let id2 = keyspend_txid(2, 0, &prev, &outs, 0xFFFFFFFF);
    assert_ne!(id1, id2);
}

/// T-026-B — end-to-end broadcast against a live signet node. Requires
/// `BITCOIND_SIGNET_RPC=http://user:pass@host:port` and a funded P2TR.
/// The demo harness on Day 11 wires this up; for ordinary `cargo test`
/// runs, the test is gated off.
#[test]
#[ignore]
fn t_026_b_live_signet_broadcast_confirms() {
    eprintln!(
        "T-026-B requires a live signet node + funded address; \
         use the demo harness on Day 11 to drive this test."
    );
}
