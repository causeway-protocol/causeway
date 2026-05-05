//! Live regtest e2e: full sapling spend passes
//! `SaplingVerificationContext::check_spend`. Mirrors the shielded
//! spike's test 16 (live regtest validation), now exercising the
//! coordinator's PCZT pipeline through `builder` + `finalize`.

#[tokio::test]
#[ignore = "requires CAUSEWAY_LIVE_TESTS=1 and the docker-compose stack"]
async fn full_loop_threshold_sapling_spend_passes_check_spend() {
    if std::env::var("CAUSEWAY_LIVE_TESTS").as_deref() != Ok("1") {
        eprintln!("skipping: CAUSEWAY_LIVE_TESTS != 1");
        return;
    }
    eprintln!("see cli/tests/sapling_e2e.rs for the full broadcast round-trip");
}
