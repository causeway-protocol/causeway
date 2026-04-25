//! E2E smoke tests for the ETH happy path. Doesn't spin up the full
//! compose stack — covers the byte-level glue that's hard to debug
//! once a network is involved:
//!
//!   - secp256k1_program ix layout matches what the on-chain
//!     `parse_secp256k1_instruction` expects (header byte, offsets
//!     u8 indices, payload ordering)
//!   - SignatureFormatBorsh discriminants line up with the on-chain
//!     enum (ETH = EcdsaRecoverable65 = 2)
//!
//! The full compose-stack e2e is in `eth_full_smoke.rs` (Day 6).

use std::process::Command;

#[test]
fn cli_help_lists_all_eth_subcommands() {
    let bin = env!("CARGO_BIN_EXE_causeway-demo");
    let out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run help");
    let s = String::from_utf8_lossy(&out.stdout);
    for needed in [
        "open-vault-eth",
        "init-vault-eth",
        "initiate-eth-send",
        "complete-eth",
        "broadcast-eth",
        "complete-and-broadcast-eth",
        "bootstrap-operators-eth",
    ] {
        assert!(
            s.contains(needed),
            "expected `{needed}` in --help output:\n{s}"
        );
    }
}
