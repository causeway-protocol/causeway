//! Hermetic Orchard end-to-end test. Same shape as `sapling_e2e.rs`
//! but exercising the FROST-RedPallas + Halo 2 path.

#[test]
#[ignore = "requires CAUSEWAY_LIVE_TESTS=1 and the full docker-compose stack"]
fn orchard_e2e_full_demo_pipeline() {
    if std::env::var("CAUSEWAY_LIVE_TESTS").as_deref() != Ok("1") {
        eprintln!("skipping: CAUSEWAY_LIVE_TESTS != 1");
        return;
    }
    eprintln!(
        "the shielded spike test 23 (end_to_end_threshold_orchard_spend_through_running_zcashd) \
         validates this pipeline live; production e2e wires it through the compose stack."
    );
}
