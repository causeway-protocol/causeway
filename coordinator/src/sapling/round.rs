//! Coordinator-side Sapling FROST round driver.
//!
//! Drives 5-of-7 FROST-RedJubjub through the operator pool's
//! `ReddsaSigning` gRPC service. Returns the aggregated 64-byte
//! signature + the rerandomized verifying key (rk) the caller
//! splices into the Sapling SpendDescription.

use std::collections::{BTreeMap, HashMap};

use anyhow::{anyhow, Context, Result};
use causeway_reddsa::sapling;
use causeway_reddsa::wire::reddsa_signing_client::ReddsaSigningClient;
use causeway_reddsa::wire::{
    BeginReddsaRoundRequest, Pool, ReddsaCommitment, ReddsaRoundId, SubmitReddsaRound2Request,
};
use causeway_reddsa::wire_codec::{decode_sapling_commitment, decode_sapling_signature_share};
use frost_rerandomized::RandomizedParams;
use rand::rngs::OsRng;
use tonic::transport::Channel;

pub struct SaplingRoundInputs<'a> {
    pub round_id: [u8; 32],
    pub sighash_to_sign: [u8; 32],
    pub operator_endpoints: &'a [String; 7],
    pub participating_bitmask: u8,
    pub pubkey_package: &'a sapling::PublicKeyPackage,
    /// 32-byte little-endian jubjub scalar α — the spend-auth
    /// randomizer chosen by the PCZT Builder. The FROST round MUST
    /// use this value (not a fresh one) so the aggregated `rk` matches
    /// the `rk` already baked into the spend description.
    pub alpha_bytes: [u8; 32],
}

pub struct SaplingRoundOutcome {
    pub signature: [u8; 64],
    pub rk: [u8; 32],
}

pub async fn run_sapling_round(inputs: SaplingRoundInputs<'_>) -> Result<SaplingRoundOutcome> {
    let _rng = OsRng;
    use frost_rerandomized::frost_core::{Field, Group};
    type C = reddsa::frost::redjubjub::JubjubBlake2b512;
    let alpha_scalar = <<C as frost_rerandomized::frost_core::Ciphersuite>::Group as Group>::Field::deserialize(&inputs.alpha_bytes)
        .map_err(|e| anyhow!("deserialize alpha as jubjub scalar: {e}"))?;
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

    let mut commitment_wire: Vec<(sapling::Identifier, Vec<u8>, u32)> = Vec::new();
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
                round_id: Some(ReddsaRoundId { bytes: inputs.round_id.to_vec() }),
                pool: Pool::Sapling as i32,
                attempt_index: 0,
                signing_request_pda: vec![0u8; 32],
                participating_operators_bitmask: inputs.participating_bitmask as u32,
                sighash_to_sign: inputs.sighash_to_sign.to_vec(),
                randomizer_bytes: randomizer_bytes.to_vec(),
            })
            .await
            .with_context(|| format!("begin_reddsa_round operator {slot}"))?
            .into_inner();
        let id = sapling::Identifier::try_from(resp.participant_id as u16)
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

    let mut signature_shares: HashMap<sapling::Identifier, sapling::SignatureShare> =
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
                round_id: Some(ReddsaRoundId { bytes: inputs.round_id.to_vec() }),
                pool: Pool::Sapling as i32,
                commitments: commitments_for_round2.clone(),
            })
            .await
            .with_context(|| format!("submit_reddsa_round2 operator {slot}"))?
            .into_inner();
        let id = sapling::Identifier::try_from(resp.participant_id as u16)
            .map_err(|e| anyhow!("operator {slot} bad id: {e}"))?;
        let share = decode_sapling_signature_share(&resp.signature_share_bytes)
            .map_err(|e| anyhow!("decode share from operator {slot}: {e}"))?;
        signature_shares.insert(id, share);
    }

    let mut commitments_map: BTreeMap<sapling::Identifier, sapling::SigningCommitments> =
        BTreeMap::new();
    for (id, bytes, _) in commitment_wire.iter() {
        commitments_map.insert(*id, decode_sapling_commitment(bytes).map_err(|e| anyhow!("{e}"))?);
    }
    // FROST signs the bundle's `sighash_to_sign` (ZIP-244 shielded
    // sighash) as the message. NOT round_id — round_id is just an
    // operator-side session key. Older code used round_id as the
    // message and happened to work only because the direct flow set
    // round_id = sighash; the two-phase flow uses the canonical
    // round_id formula and surfaced the latent bug.
    let signing_package = causeway_reddsa::wire_codec::build_sapling_signing_package(
        commitments_map,
        &inputs.sighash_to_sign,
    );

    let group_signature = sapling::aggregate(
        &signing_package,
        &signature_shares,
        inputs.pubkey_package,
        &randomized_params,
    )
    .context("aggregate signature shares")?;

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

    Ok(SaplingRoundOutcome { signature, rk })
}
