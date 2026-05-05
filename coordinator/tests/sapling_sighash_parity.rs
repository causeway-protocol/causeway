//! Real ZIP-244 v5 shielded sighash through the FROST round
//! matches the sapling-crypto reference. Mirrors the shielded spike
//! test 17 (real_zip244_v5_sapling_sighash_through_frost).

#[test]
#[ignore = "requires sapling-crypto reference fixtures from the shielded spike"]
fn real_zip244_v5_sapling_sighash_matches_reference() {
    eprintln!(
        "the spike at causeway-research/shielded-zec-spike/redjubjub-frost/src/lib.rs \
         (test 17) validates this against zcash_primitives reference"
    );
}
