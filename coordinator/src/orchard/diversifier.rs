//! Per-user Orchard diversifier derivation.
//!
//! Orchard supports up to 2^88 payment addresses per FullViewingKey by
//! varying the 11-byte diversifier; the IVK can decrypt notes addressed
//! to any of them. Causeway gives every (tenant, user) pair its own
//! deposit address derived deterministically from
//! `(tenant_program_id, user_pubkey)`.
//!
//! Candidate is `SHA256("causeway:orchard-diversifier:v1"
//! ‖ tenant_program_id(32) ‖ user_pubkey(32) ‖ counter(1))[..11]`.
//! In Orchard EVERY 11-byte string is a valid `Diversifier`, so the
//! first candidate always succeeds.

use orchard::keys::{Diversifier, FullViewingKey, Scope};
use orchard::Address as OrchardAddress;
use sha2::{Digest, Sha256};

const DOMAIN_TAG: &[u8] = b"causeway:orchard-diversifier:v1";

/// Derive the per-user External-scope address. Internal-scope
/// diversifiers are reserved for change-note paths.
pub fn derive_user_payment_address(
    fvk: &FullViewingKey,
    tenant_program_id: &[u8; 32],
    user_pubkey: &[u8; 32],
) -> (Diversifier, OrchardAddress) {
    let div = compute_diversifier_candidate(tenant_program_id, user_pubkey, 0);
    let addr = fvk.address(div, Scope::External);
    (div, addr)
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
    Diversifier::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_users_get_distinct_diversifiers() {
        let tenant = [9u8; 32];
        let a = compute_diversifier_candidate(&tenant, &[1u8; 32], 0);
        let b = compute_diversifier_candidate(&tenant, &[2u8; 32], 0);
        assert_ne!(a.as_array(), b.as_array());
    }

    #[test]
    fn distinct_tenants_get_distinct_diversifiers() {
        let user = [7u8; 32];
        let a = compute_diversifier_candidate(&[1u8; 32], &user, 0);
        let b = compute_diversifier_candidate(&[2u8; 32], &user, 0);
        assert_ne!(a.as_array(), b.as_array());
    }
}
