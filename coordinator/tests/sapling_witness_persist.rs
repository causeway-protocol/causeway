//! WitnessRecord round-trip. Mirrors mini-spike G's WitnessRecord
//! schema test, ported into the production sqlx code path.
//!
//! Gated behind a live Postgres URL via
//! `CAUSEWAY_COORDINATOR_DB`; without that env var the test skips.

use std::env;

use causeway_coordinator::sapling::witness_store::{self, WitnessRecord};
use sqlx::postgres::PgPoolOptions;

#[tokio::test]
#[ignore = "requires CAUSEWAY_COORDINATOR_DB to point at a running postgres"]
async fn witness_record_roundtrips_through_postgres() {
    let url = match env::var("CAUSEWAY_COORDINATOR_DB") {
        Ok(u) if !u.is_empty() => u,
        _ => {
            eprintln!("skipping: CAUSEWAY_COORDINATOR_DB not set");
            return;
        }
    };

    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("postgres connect");
    sqlx::migrate!("./migrations").run(&pool).await.expect("migrate");

    let w = WitnessRecord {
        vault_pda: [0xAA; 32],
        note_cmu: [0xBB; 32],
        auth_path: vec![0xCD; 1024],
        position: 17,
        anchor_root: [0xEE; 32],
        advanced_to_height: 1_234_567,
    };

    witness_store::upsert(&pool, &w).await.expect("upsert");
    let restored = witness_store::get(&pool, &w.vault_pda, &w.note_cmu)
        .await
        .expect("get")
        .expect("must exist");
    assert_eq!(w, restored);
}
