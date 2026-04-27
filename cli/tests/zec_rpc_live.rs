//! Network-dependent live probes against `testnet.zec.rocks:9067`.
//! The "live" tests are `#[ignore]` so `cargo test` doesn't hit the
//! network on every run; trigger them explicitly with
//! `cargo test --test zec_rpc_live -- --ignored --nocapture`.

use std::process::Command;

#[test]
fn cli_help_lists_zec_subcommands() {
    let bin = env!("CARGO_BIN_EXE_causeway-demo");
    let out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run help");
    let s = String::from_utf8_lossy(&out.stdout);
    for needed in [
        "open-vault-zec",
        "init-vault-zec",
        "bootstrap-operators-zec",
        "initiate-zec-send",
    ] {
        assert!(
            s.contains(needed),
            "expected `{needed}` in --help output:\n{s}"
        );
    }
}
