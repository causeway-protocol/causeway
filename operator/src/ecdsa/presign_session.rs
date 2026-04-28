//! Presign session driver — wraps the cait-sith presign Protocol.
//!
//! Construction applies the per-(tenant, path) Causeway tweak to this
//! operator's KeygenOutput before feeding it into cait-sith's presign.
//! The tweak math:
//!
//!     t_causeway = SHA256(
//!         "causeway:tweak:v1" || asset_byte || tenant_program_id
//!         || derivation_path_canonical
//!     ) mod n
//!
//!     tweaked_private_share = original_private_share + t_causeway
//!     tweaked_public_key    = original_public_key + t_causeway · G
//!
//! Identical to FROST's manual additive tweak — and works for cait-sith
//! because cait-sith takes `keygen_out.public_key` and `private_share`
//! as flat fields rather than wrapping them behind opaque types.
//!
//! Trial 3 on `feat/eth` confirmed this produces signatures that
//! verify under the tweaked verifying key via stock k256 ECDSA.

use cait_sith::protocol::{InitializationError, Participant, Protocol};
use cait_sith::triples::{TriplePub, TripleShare};
use cait_sith::{presign, KeygenOutput, PresignArguments, PresignOutput};
use k256::elliptic_curve::scalar::FromUintUnchecked;
use k256::{ProjectivePoint, Scalar, Secp256k1, U256};
use sha2::{Digest, Sha256};

/// AssetId discriminant for ETH (matches `causeway::state::AssetId`).
pub const ASSET_BYTE_ETH: u8 = 1;

/// Compute the canonical Causeway tenant tweak scalar for an ETH path.
///
/// Mirrors `causeway-frost-btc::tweak::compute_causeway_tweak` but
/// pinned to ETH's asset byte and exposed under the ECDSA module so
/// the BTC code path doesn't have to be touched.
pub fn compute_eth_causeway_tweak(
    tenant_program_id: &[u8; 32],
    derivation_path_canonical: &[u8],
) -> Scalar {
    compute_ecdsa_causeway_tweak(ASSET_BYTE_ETH, tenant_program_id, derivation_path_canonical)
}

/// Generalised tweak that takes the asset byte explicitly. ETH = 1,
/// ZecT = 2; same hash domain otherwise. Distinct asset bytes →
/// distinct tweaks → distinct tweaked verifying keys, even from the
/// same threshold pubkey + tenant + path.
pub fn compute_ecdsa_causeway_tweak(
    asset_byte: u8,
    tenant_program_id: &[u8; 32],
    derivation_path_canonical: &[u8],
) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(b"causeway:tweak:v1");
    hasher.update([asset_byte]);
    hasher.update(tenant_program_id);
    hasher.update(derivation_path_canonical);
    let bytes = hasher.finalize();
    Scalar::from_uint_unchecked(U256::from_be_slice(&bytes))
}

/// Apply an additive scalar tweak to a cait-sith KeygenOutput.
pub fn apply_tweak(kp: &KeygenOutput<Secp256k1>, tweak: Scalar) -> KeygenOutput<Secp256k1> {
    KeygenOutput {
        private_share: kp.private_share + tweak,
        public_key: ((ProjectivePoint::from(kp.public_key))
            + (ProjectivePoint::GENERATOR * tweak))
            .to_affine(),
    }
}

/// Build a fresh presign Protocol for this operator with the tenant
/// tweak applied. The caller wraps the returned Protocol in a
/// `SessionEntry::PresignDriver` and pumps it via gRPC.
///
/// `asset_byte` parameterizes the Causeway tweak (1=Eth, 2=ZecT) so
/// the tweaked verifying key matches the address derivation the CLI
/// performed for the corresponding asset.
#[allow(clippy::too_many_arguments)]
pub fn build_presign_driver(
    keygen_out: &KeygenOutput<Secp256k1>,
    asset_byte: u8,
    me: Participant,
    participants: &[Participant],
    threshold: usize,
    tenant_program_id: &[u8; 32],
    derivation_path_canonical: &[u8],
    triple0: (TripleShare<Secp256k1>, TriplePub<Secp256k1>),
    triple1: (TripleShare<Secp256k1>, TriplePub<Secp256k1>),
) -> Result<
    (
        Box<dyn Protocol<Output = PresignOutput<Secp256k1>> + Send>,
        // Tweaked verifying key — caller stashes for OpenSignSession.
        k256::AffinePoint,
    ),
    InitializationError,
> {
    let tweak = compute_ecdsa_causeway_tweak(
        asset_byte,
        tenant_program_id,
        derivation_path_canonical,
    );
    let tweaked = apply_tweak(keygen_out, tweak);
    let tweaked_pk = tweaked.public_key;

    let presign_args = PresignArguments::<Secp256k1> {
        triple0,
        triple1,
        keygen_out: tweaked,
        threshold,
    };
    let proto = presign::<Secp256k1>(participants, me, presign_args)?;
    Ok((Box::new(proto), tweaked_pk))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tweak_is_deterministic() {
        let t1 = compute_eth_causeway_tweak(&[0x42; 32], b"\x01\x05alice");
        let t2 = compute_eth_causeway_tweak(&[0x42; 32], b"\x01\x05alice");
        assert_eq!(t1, t2);
    }

    #[test]
    fn tweak_changes_with_tenant() {
        let t1 = compute_eth_causeway_tweak(&[0x42; 32], b"\x01\x05alice");
        let t2 = compute_eth_causeway_tweak(&[0x99; 32], b"\x01\x05alice");
        assert_ne!(t1, t2);
    }

    #[test]
    fn tweak_changes_with_path() {
        let t1 = compute_eth_causeway_tweak(&[0x42; 32], b"\x01\x05alice");
        let t2 = compute_eth_causeway_tweak(&[0x42; 32], b"\x01\x03bob");
        assert_ne!(t1, t2);
    }
}
