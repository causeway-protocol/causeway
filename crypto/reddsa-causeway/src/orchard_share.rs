//! On-disk share format for Orchard FROST-RedPallas vaults.
//!
//! Mirrors [`crate::share::SaplingShareFile`] against the RedPallas
//! ciphersuite. KeyPackage + PublicKeyPackage serialize via their
//! inner FROST components (`SigningShare`, `VerifyingShare`,
//! `VerifyingKey`) and reconstruct via `*::new` on load.

use std::collections::HashMap;

use frost_rerandomized::frost_core::frost::keys::{SigningShare, VerifyingShare};
use frost_rerandomized::frost_core::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::orchard;
use crate::share::ShareSerializationError;

/// On-disk envelope for an Orchard FROST share.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrchardShareFile {
    pub participant_id: u16,
    pub signing_share_hex: String,
    pub verifying_share_hex: String,
    pub group_pubkey_hex: String,
    /// Per-operator verifying shares for the whole group, keyed by
    /// `participant_id` → 32-byte hex.
    pub group_verifying_shares: HashMap<u16, String>,
}

impl OrchardShareFile {
    pub fn from_packages(
        participant_id: u16,
        kp: &orchard::KeyPackage,
        pp: &orchard::PublicKeyPackage,
    ) -> Result<Self, ShareSerializationError> {
        if !(1..=255).contains(&participant_id) {
            return Err(ShareSerializationError::BadIdentifier(participant_id));
        }
        let signing_share = kp.secret_share().serialize();
        let verifying_share = kp.public().serialize();
        let group_pubkey = pp.group_public().serialize();

        let mut group_verifying_shares = HashMap::new();
        for (id, vs) in pp.signer_pubkeys().iter() {
            let id_u16 = identifier_to_u16(id)?;
            group_verifying_shares.insert(id_u16, hex::encode(vs.serialize()));
        }

        Ok(Self {
            participant_id,
            signing_share_hex: hex::encode(signing_share),
            verifying_share_hex: hex::encode(verifying_share),
            group_pubkey_hex: hex::encode(group_pubkey),
            group_verifying_shares,
        })
    }

    pub fn into_packages(
        self,
    ) -> Result<
        (orchard::Identifier, orchard::KeyPackage, orchard::PublicKeyPackage),
        ShareSerializationError,
    > {
        let id = identifier_from_u16(self.participant_id)?;
        let signing = decode_signing_share(&self.signing_share_hex)?;
        let verifying = decode_verifying_share(&self.verifying_share_hex)?;
        let group_pubkey = decode_verifying_key(&self.group_pubkey_hex)?;

        let mut signer_pubkeys = HashMap::new();
        for (k, v) in self.group_verifying_shares.iter() {
            signer_pubkeys.insert(identifier_from_u16(*k)?, decode_verifying_share(v)?);
        }

        let kp = orchard::KeyPackage::new(id, signing, verifying, group_pubkey);
        let pp = frost_rerandomized::frost_core::frost::keys::PublicKeyPackage::new(
            signer_pubkeys,
            group_pubkey,
        );
        Ok((id, kp, pp))
    }
}

fn decode_signing_share(
    hex_str: &str,
) -> Result<SigningShare<reddsa::frost::redpallas::PallasBlake2b512>, ShareSerializationError> {
    let bytes = hex::decode(hex_str)?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ShareSerializationError::Length { expected: 32, got: bytes.len() })?;
    SigningShare::deserialize(arr)
        .map_err(|e| ShareSerializationError::Frost(format!("SigningShare::deserialize: {e}")))
}

fn decode_verifying_share(
    hex_str: &str,
) -> Result<VerifyingShare<reddsa::frost::redpallas::PallasBlake2b512>, ShareSerializationError> {
    let bytes = hex::decode(hex_str)?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ShareSerializationError::Length { expected: 32, got: bytes.len() })?;
    VerifyingShare::deserialize(arr)
        .map_err(|e| ShareSerializationError::Frost(format!("VerifyingShare::deserialize: {e}")))
}

fn decode_verifying_key(
    hex_str: &str,
) -> Result<VerifyingKey<reddsa::frost::redpallas::PallasBlake2b512>, ShareSerializationError> {
    let bytes = hex::decode(hex_str)?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ShareSerializationError::Length { expected: 32, got: bytes.len() })?;
    VerifyingKey::deserialize(arr)
        .map_err(|e| ShareSerializationError::Frost(format!("VerifyingKey::deserialize: {e}")))
}

pub fn identifier_from_u16(n: u16) -> Result<orchard::Identifier, ShareSerializationError> {
    if !(1..=255).contains(&n) {
        return Err(ShareSerializationError::BadIdentifier(n));
    }
    orchard::Identifier::try_from(n)
        .map_err(|e| ShareSerializationError::Frost(format!("Identifier::try_from({n}): {e}")))
}

/// Reverse-engineer the u16 used to construct an Identifier via
/// `try_from(u16)`. FROST-RedPallas encodes identifiers as a 32-byte
/// little-endian Pallas scalar; small ints land in the low limb.
pub fn identifier_to_u16(id: &orchard::Identifier) -> Result<u16, ShareSerializationError> {
    let bytes = id.serialize();
    let slice: &[u8] = bytes.as_ref();
    if slice.len() < 4 {
        return Err(ShareSerializationError::Frost("identifier serialization too short".into()));
    }
    let mut head = [0u8; 4];
    head.copy_from_slice(&slice[..4]);
    let v = u32::from_le_bytes(head);
    if v == 0 || v > u16::MAX as u32 {
        return Err(ShareSerializationError::Frost(format!(
            "identifier {v} out of u16 range",
        )));
    }
    if slice[4..].iter().any(|b| *b != 0) {
        return Err(ShareSerializationError::Frost(
            "identifier has non-zero high bytes; not built via try_from(u16)".into(),
        ));
    }
    Ok(v as u16)
}
