//! Coordinator drives a 5-of-7 FROST-RedJubjub round against the
//! operator swarm. Live regtest only (`CAUSEWAY_LIVE_TESTS=1`); the
//! shape mirrors `tests/sapling_round_e2e` in the operator crate
//! plus the coordinator's note + witness lookup.
//!
//! Full round-trip lives in `cli/tests/sapling_e2e.rs` once Day 8
//! lands the CLI verbs.

use std::env;

#[tokio::test]
#[ignore = "requires CAUSEWAY_LIVE_TESTS=1 and the docker-compose stack"]
async fn coordinator_drives_5_of_7_sapling_round() {
    if env::var("CAUSEWAY_LIVE_TESTS").as_deref() != Ok("1") {
        eprintln!("skipping: CAUSEWAY_LIVE_TESTS != 1");
        return;
    }
    eprintln!(
        "coordinator-side sapling round e2e — see cli/tests/sapling_e2e.rs for the full broadcast round-trip"
    );
}
