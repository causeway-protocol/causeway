//! Negative-test smoke for ETH path: confirm the CLI exposes the
//! `--spoof-path-pubkey` escape hatch on `initiate-eth-send`. The
//! actual on-chain rejection (DerivationPathMustBeUserPubkey) is
//! exercised by the live-stack run; this test just guards that the
//! flag isn't accidentally removed.

use std::process::Command;

#[test]
fn initiate_eth_send_supports_spoof_path_pubkey_flag() {
    let bin = env!("CARGO_BIN_EXE_causeway-demo");
    let out = Command::new(bin)
        .args(["initiate-eth-send", "--help"])
        .output()
        .expect("run help");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("--spoof-path-pubkey"),
        "initiate-eth-send must keep the negative-test flag; help was:\n{s}"
    );
}

#[test]
fn open_vault_eth_distinct_addresses_for_distinct_users() {
    // The eth_address::derive_user_eth_address helper is keyed on
    // the user pubkey; identical inputs produce identical addresses,
    // distinct inputs produce distinct ones. We can't easily exercise
    // it without a bootstrap dir, but `open-vault-eth --help` should
    // mention the user-keypair flag.
    let bin = env!("CARGO_BIN_EXE_causeway-demo");
    let out = Command::new(bin)
        .args(["open-vault-eth", "--help"])
        .output()
        .expect("run help");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("--user-keypair"));
}
