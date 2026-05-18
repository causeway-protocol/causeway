//! Coordinator-side Orchard FROST-RedPallas round driver.
//!
//! Drives 5-of-7 FROST-RedPallas through the operator pool's
//! `ReddsaSigning` gRPC service (the same one Sapling uses, dispatched
//! on `Pool::Orchard`). Returns the aggregated 64-byte signature.

use std::collections::{BTreeMap, HashMap};

use anyhow::{anyhow, Context, Result};
use causeway_reddsa::orchard;
use causeway_reddsa::wire::reddsa_signing_client::ReddsaSigningClient;
use causeway_reddsa::wire::{
    BeginReddsaRoundRequest, Pool, ReddsaCommitment, ReddsaRoundId, SubmitReddsaRound2Request,
};
use causeway_reddsa::wire_codec::{decode_orchard_commitment, decode_orchard_signature_share};
use frost_rerandomized::RandomizedParams;
use tonic::transport::Channel;

pub struct OrchardRoundInputs<'a> {
    pub round_id: [u8; 32],
    pub sighash_to_sign: [u8; 32],
    pub operator_endpoints: &'a [String; 7],
    pub participating_bitmask: u8,
    pub pubkey_package: &'a orchard::PublicKeyPackage,
    /// 32-byte little-endian Pallas scalar α — the spend-auth
    /// randomizer baked into the PCZT bundle's Action.alpha(). The
    /// FROST round MUST use this exact value or the resulting
    /// signature won't verify against the action's `rk` and
    /// `apply_signature` will reject with InvalidExternalSignature.
    pub alpha_bytes: [u8; 32],
    /// 32-byte SigningRequest PDA. Operators de-duplicate concurrent
    /// rounds for the same target by `(pda, attempt_index)`.
    pub signing_request_pda: [u8; 32],
    /// FROST retry attempt index. Matches the on-chain SigningRequest
    /// `current_attempt` and the on-chain `complete_signing`
    /// payload's attempt field.
    pub attempt_index: u8,
}

pub struct OrchardRoundOutcome {
    pub signature: [u8; 64],
    pub rk: [u8; 32],
}

pub async fn run_orchard_round(inputs: OrchardRoundInputs<'_>) -> Result<OrchardRoundOutcome> {
    use frost_rerandomized::frost_core::{Field, Group};
    type C = reddsa::frost::redpallas::PallasBlake2b512;
    let alpha_scalar =
        <<C as frost_rerandomized::frost_core::Ciphersuite>::Group as Group>::Field::deserialize(
            &inputs.alpha_bytes,
        )
        .map_err(|e| anyhow!("deserialize alpha as pallas scalar: {e}"))?;
    let randomized_params = RandomizedParams::from_randomizer(inputs.pubkey_package, alpha_scalar);
    let randomizer_bytes: [u8; 32] = inputs.alpha_bytes;

    let participating_slots: Vec<usize> = (0..7)
        .filter(|i| inputs.participating_bitmask & (1 << i) != 0)
        .collect();
    if participating_slots.len() != 5 {
        return Err(anyhow!(
            "M1 freeze requires exactly 5 participating operators, got {}",
            participating_slots.len()
        ));
    }

    // Round 1 — collect commitments
    let mut commitment_wire: Vec<(orchard::Identifier, Vec<u8>, u32)> = Vec::new();
    for &slot in &participating_slots {
        let raw_endpoint = inputs.operator_endpoints[slot].clone();
        let endpoint = if raw_endpoint.starts_with("http") {
            raw_endpoint.clone()
        } else {
            format!("http://{raw_endpoint}")
        };
        let channel = Channel::from_shared(endpoint.clone())
            .with_context(|| format!("invalid uri for operator {slot}: {endpoint}"))?
            .connect()
            .await
            .with_context(|| format!("connect operator {slot} ({endpoint})"))?;
        let mut client = ReddsaSigningClient::new(channel);
        let resp = client
            .begin_reddsa_round(BeginReddsaRoundRequest {
                round_id: Some(ReddsaRoundId {
                    bytes: inputs.round_id.to_vec(),
                }),
                pool: Pool::Orchard as i32,
                attempt_index: inputs.attempt_index as u32,
                signing_request_pda: inputs.signing_request_pda.to_vec(),
                participating_operators_bitmask: inputs.participating_bitmask as u32,
                sighash_to_sign: inputs.sighash_to_sign.to_vec(),
                randomizer_bytes: randomizer_bytes.to_vec(),
            })
            .await
            .with_context(|| format!("begin_reddsa_round operator {slot}"))?
            .into_inner();
        let id = orchard::Identifier::try_from(resp.participant_id as u16)
            .map_err(|e| anyhow!("operator {slot} bad id {}: {e}", resp.participant_id))?;
        commitment_wire.push((id, resp.commitment_bytes, resp.participant_id));
    }

    let commitments_for_round2: Vec<ReddsaCommitment> = commitment_wire
        .iter()
        .map(|(_id, bytes, pid)| ReddsaCommitment {
            participant_id: *pid,
            commitment_bytes: bytes.clone(),
        })
        .collect();

    // Round 2 — collect signature shares
    let mut signature_shares: HashMap<orchard::Identifier, orchard::SignatureShare> =
        HashMap::new();
    for &slot in &participating_slots {
        let raw_endpoint = inputs.operator_endpoints[slot].clone();
        let endpoint = if raw_endpoint.starts_with("http") {
            raw_endpoint.clone()
        } else {
            format!("http://{raw_endpoint}")
        };
        let channel = Channel::from_shared(endpoint.clone())
            .with_context(|| format!("invalid uri for operator {slot}: {endpoint}"))?
            .connect()
            .await
            .with_context(|| format!("connect operator {slot} ({endpoint})"))?;
        let mut client = ReddsaSigningClient::new(channel);
        let resp = client
            .submit_reddsa_round2(SubmitReddsaRound2Request {
                round_id: Some(ReddsaRoundId {
                    bytes: inputs.round_id.to_vec(),
                }),
                pool: Pool::Orchard as i32,
                commitments: commitments_for_round2.clone(),
            })
            .await
            .with_context(|| format!("submit_reddsa_round2 operator {slot}"))?
            .into_inner();
        let id = orchard::Identifier::try_from(resp.participant_id as u16)
            .map_err(|e| anyhow!("operator {slot} bad id: {e}"))?;
        let share = decode_orchard_signature_share(&resp.signature_share_bytes)
            .map_err(|e| anyhow!("decode share from operator {slot}: {e}"))?;
        signature_shares.insert(id, share);
    }

    let mut commitments_map: BTreeMap<orchard::Identifier, orchard::SigningCommitments> =
        BTreeMap::new();
    for (id, bytes, _) in commitment_wire.iter() {
        commitments_map.insert(
            *id,
            decode_orchard_commitment(bytes).map_err(|e| anyhow!("{e}"))?,
        );
    }
    let signing_package = causeway_reddsa::wire_codec::build_orchard_signing_package(
        commitments_map,
        &inputs.sighash_to_sign,
    );

    let group_signature = orchard::aggregate(
        &signing_package,
        &signature_shares,
        inputs.pubkey_package,
        &randomized_params,
    )
    .map_err(|e| anyhow!("aggregate orchard signature shares: {e}"))?;

    let signature: [u8; 64] = group_signature
        .serialize()
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("aggregated sig not 64 bytes"))?;
    let rk: [u8; 32] = randomized_params
        .randomized_group_public_key()
        .serialize()
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("rk not 32 bytes"))?;

    Ok(OrchardRoundOutcome { signature, rk })
}
