//! Per-user Sapling diversifier derivation.
//!
//! Sapling supports up to 2^88 payment addresses per FullViewingKey by
//! varying the 11-byte diversifier; the IVK can decrypt notes addressed
//! to any of them. Causeway exploits this to give every (tenant, user)
//! pair its own deposit address derived deterministically from
//! `(tenant_program_id, user_pubkey)`.
//!
//! Candidate is `SHA256("causeway:sapling-diversifier:v1"
//! ‖ tenant_program_id(32) ‖ user_pubkey(32) ‖ counter(1))[..11]`,
//! incrementing `counter` until `vk.to_payment_address(...)` returns Some.
//! ~7/8 of candidates pass the subgroup validity check.

use sapling_crypto::{keys::ViewingKey, Diversifier, PaymentAddress};
use sha2::{Digest, Sha256};

const DOMAIN_TAG: &[u8] = b"causeway:sapling-diversifier:v1";

pub fn derive_user_payment_address(
    vk: &ViewingKey,
    tenant_program_id: &[u8; 32],
    user_pubkey: &[u8; 32],
) -> (Diversifier, PaymentAddress) {
    let mut counter: u8 = 0;
    loop {
        let div = compute_diversifier_candidate(tenant_program_id, user_pubkey, counter);
        if let Some(pa) = vk.to_payment_address(div) {
            return (div, pa);
        }
        counter = counter
            .checked_add(1)
            .expect("diversifier rejection sampling exhausted u8 counter");
    }
}

fn compute_diversifier_candidate(
    tenant_program_id: &[u8; 32],
    user_pubkey: &[u8; 32],
    counter: u8,
) -> Diversifier {
    let mut h = Sha256::new();
    h.update(DOMAIN_TAG);
    h.update(tenant_program_id);
    h.update(user_pubkey);
    h.update([counter]);
    let digest = h.finalize();
    let mut bytes = [0u8; 11];
    bytes.copy_from_slice(&digest[..11]);
    Diversifier(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_candidate_is_deterministic() {
        let tenant = [1u8; 32];
        let user = [2u8; 32];
        let cand = compute_diversifier_candidate(&tenant, &user, 0);
        assert_eq!(hex::encode(cand.0), "6b7f639fdfd108f8151402");
    }
}
