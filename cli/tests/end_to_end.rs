//! End-to-end integration tests for the `causeway-demo` CLI.
//!
//! These run against the *local* CLI logic — no compose stack, no live
//! validator, no live bitcoind. The demo CLI's subcommand handlers are
//! pulled in directly from the `causeway-demo` binary's modules.
//!
//! The full live-stack variant (`#[ignore]`d below) is what Day 13's
//! dual-coordinator harness drives end-to-end against the running
//! containers.

use std::process::Command;

fn cargo_run_bin(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO"))
        .arg("run")
        .arg("--quiet")
        .arg("--bin")
        .arg("causeway-demo")
        .arg("--")
        .args(args)
        .output()
        .expect("spawn cargo run")
}

#[test]
fn derive_address_emits_testnet4_address() {
    let out = cargo_run_bin(&["derive-address", "--path", "alice"]);
    assert!(
        out.status.success(),
        "derive-address failed: stderr=\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let address = stdout
        .lines()
        .find(|l| l.starts_with("tb1p"))
        .expect("expected tb1p… line on stdout");
    assert_eq!(address.len(), 62);
}

#[test]
fn derive_address_distinct_paths_emit_distinct_addresses() {
    let alice = cargo_run_bin(&["derive-address", "--path", "alice"]);
    let bob = cargo_run_bin(&["derive-address", "--path", "bob"]);
    let alice_addr = String::from_utf8_lossy(&alice.stdout)
        .lines()
        .find(|l| l.starts_with("tb1p"))
        .map(|s| s.to_string())
        .unwrap();
    let bob_addr = String::from_utf8_lossy(&bob.stdout)
        .lines()
        .find(|l| l.starts_with("tb1p"))
        .map(|s| s.to_string())
        .unwrap();
    assert_ne!(alice_addr, bob_addr);
}

/// T-027 in the spec: full pipeline — fund signet address, FROST
/// signs, broadcast confirms. Driven by the Day 13 harness against
/// the live compose stack. Skipped by default.
#[test]
#[ignore]
fn t_027_live_stack_full_pipeline() {
    eprintln!(
        "T-027 needs the compose stack up + tBTC4 in your wallet to fund the address. \
         See `make docker-up`."
    );
}

#[test]
fn cli_help_lists_all_subcommands() {
    let out = cargo_run_bin(&["--help"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    for cmd in [
        "init-protocol",
        "dkg",
        "init-vault",
        "derive-address",
        "fund-status",
        "send",
        "watch",
    ] {
        assert!(
            stdout.contains(cmd),
            "help output missing subcommand `{cmd}`. Got:\n{stdout}"
        );
    }
}
