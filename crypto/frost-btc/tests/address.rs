//! Stateless-address determinism (T-025-C / T-026-A): given the same
//! `(vault_pubkey, tenant_program_id, derivation_path)` inputs, the
//! derived address must be byte-identical across runs and across machines.
//!
//! This is the property that makes Causeway address derivation viable
//! without on-chain state — every wallet, indexer, and operator can
//! derive the same `bc1p...` from the same parameters.

use causeway_frost_btc::address::{derive_btc_address, Network};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn random_vault_pubkey(rng: &mut StdRng) -> [u8; 33] {
    use k256::elliptic_curve::group::GroupEncoding;
    use k256::elliptic_curve::scalar::FromUintUnchecked;
    use k256::{ProjectivePoint, Scalar, U256};

    // Sample a non-zero random scalar and produce its compressed pubkey.
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes);
    bytes[31] |= 1; // ensure non-zero
    let scalar = Scalar::from_uint_unchecked(U256::from_be_slice(&bytes));
    let point = ProjectivePoint::GENERATOR * scalar;
    let encoded = point.to_affine().to_bytes();
    let mut out = [0u8; 33];
    out.copy_from_slice(encoded.as_slice());
    out
}

fn random_tenant(rng: &mut StdRng) -> [u8; 32] {
    let mut t = [0u8; 32];
    rng.fill(&mut t);
    t
}

fn random_path(rng: &mut StdRng) -> Vec<u8> {
    // Encode a single-segment path of 1..16 random bytes in canonical form.
    let len = 1 + (rng.gen::<u8>() % 16) as usize;
    let mut seg = vec![0u8; len];
    rng.fill(seg.as_mut_slice());
    let mut canonical = Vec::with_capacity(2 + len);
    canonical.push(1); // segment count
    canonical.push(len as u8);
    canonical.extend_from_slice(&seg);
    canonical
}

#[test]
fn t_025_c_address_derivation_deterministic_over_50_inputs() {
    let mut rng = StdRng::seed_from_u64(0xCAFE_BABE_F00D_F00D);
    for i in 0..50 {
        let vault = random_vault_pubkey(&mut rng);
        let tenant = random_tenant(&mut rng);
        let path = random_path(&mut rng);

        let a =
            derive_btc_address(&vault, 0, &tenant, &path, Network::Signet).expect("address a");
        let b =
            derive_btc_address(&vault, 0, &tenant, &path, Network::Signet).expect("address b");
        assert_eq!(a, b, "iteration {i}: address must be deterministic");
        assert!(a.starts_with("tb1p"), "iteration {i}: bad prefix {a}");
    }
}

#[test]
fn distinct_random_inputs_yield_distinct_addresses() {
    let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF_DEAD_BEEF);
    let mut seen = std::collections::HashSet::new();
    let mut collisions = 0;
    for _ in 0..50 {
        let vault = random_vault_pubkey(&mut rng);
        let tenant = random_tenant(&mut rng);
        let path = random_path(&mut rng);
        let addr =
            derive_btc_address(&vault, 0, &tenant, &path, Network::Signet).expect("derive");
        if !seen.insert(addr) {
            collisions += 1;
        }
    }
    assert_eq!(
        collisions, 0,
        "50 random inputs should never collide (probability ~ 2^-256)"
    );
}
