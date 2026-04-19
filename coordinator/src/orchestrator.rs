//! End-to-end FROST signing-round orchestrator.
//!
//! Given a `(PDA, sighash, derivation path, attempt_index,
//! participating_bitmask)` tuple and a set of operator gRPC channels,
//! drives the three-phase round:
//!
//!   1. `BeginSigningRound` to every participating operator. Each
//!      returns its round-1 commitment.
//!   2. `SubmitRound1Commitments` to every participating operator with
//!      the assembled commitment set. Each operator computes its
//!      round-2 share locally.
//!   3. `SubmitRound2Shares` to every participating operator. Each
//!      returns its computed share. The orchestrator aggregates the
//!      shares into a single 64-byte BIP-340 Schnorr signature.
//!
//! Returns the final signature plus the per-operator I4 attestation
//! signatures the CLI uses when assembling the on-chain
//! `complete_signing` transaction.

use std::collections::BTreeMap;

use anyhow::{anyhow, Context, Result};
use causeway_frost_btc::causeway_tweak as cw_tweak;
use causeway_frost_btc::frost;
use causeway_frost_btc::sign;
use tonic::transport::Channel;

use crate::dispatch::{self, proto, DispatchPayload};
use crate::operator_client::{classify_response, DispatchOutcome};
use proto::operator_signing_client::OperatorSigningClient;
use proto::{
    Round1Commitment, Round2Share, RoundId, SubmitRound1CommitmentsRequest,
    SubmitRound2SharesRequest,
};

/// Output of a successful signing round.
pub struct SigningOutcome {
    pub round_id: [u8; 32],
    /// 64-byte BIP-340 Schnorr signature.
    pub final_signature: [u8; 64],
    /// (participant_index, 64-byte attestation) per operator who
    /// completed the round.
    pub attestations: Vec<(u16, [u8; 64])>,
}

/// Inputs to the orchestrator. The participating bitmask + endpoints
/// must agree: the orchestrator iterates `0..=6`, dispatches only to
/// indices set in the bitmask, and expects an endpoint at the
/// corresponding `endpoints[i]` slot.
pub struct OrchestratorInputs<'a> {
    pub signing_request_pda: &'a [u8; 32],
    pub sighash_to_sign: &'a [u8; 32],
    pub derivation_path_canonical: &'a [u8],
    pub derivation_path_hash: &'a [u8; 32],
    pub attempt_index: u8,
    pub participating: &'a [bool; 7],
    pub asset: &'a str,
    pub sighash_kind: u8,
    pub endpoints: &'a [String; 7],
    pub public_key_package: &'a frost::keys::PublicKeyPackage,
    /// Tenant program id — feeds the per-(tenant, path) Causeway tweak
    /// applied to the PublicKeyPackage before aggregation. Must match
    /// what the operators receive in `BeginSigningRoundRequest`.
    pub tenant_program_id: &'a [u8; 32],
}

pub async fn run_signing_round(inputs: OrchestratorInputs<'_>) -> Result<SigningOutcome> {
    let payload = DispatchPayload {
        signing_request_pda: inputs.signing_request_pda,
        attempt_index: inputs.attempt_index,
        participating: inputs.participating,
        sighash_to_sign: inputs.sighash_to_sign,
        derivation_path_canonical: inputs.derivation_path_canonical,
        derivation_path_hash: inputs.derivation_path_hash,
        asset: inputs.asset,
        sighash_kind: inputs.sighash_kind,
    };
    let mut begin_request = dispatch::build_begin_request(&payload);
    // Stamp the tenant program id into the proto so operators can
    // recompute the matching Causeway tweak.
    begin_request.tenant_program_id = inputs.tenant_program_id.to_vec();
    let round_id_vec = begin_request
        .round_id
        .as_ref()
        .ok_or_else(|| anyhow!("build_begin_request missing round_id"))?
        .bytes
        .clone();
    let mut round_id = [0u8; 32];
    if round_id_vec.len() != 32 {
        return Err(anyhow!(
            "round_id wrong length: {} (need 32)",
            round_id_vec.len()
        ));
    }
    round_id.copy_from_slice(&round_id_vec);

    // Collect the (operator_index, gRPC client) for participating ops.
    let mut clients: Vec<(u16, OperatorSigningClient<Channel>)> = Vec::new();
    for (i, included) in inputs.participating.iter().enumerate() {
        if !included {
            continue;
        }
        let endpoint = &inputs.endpoints[i];
        let url = if endpoint.starts_with("http") {
            endpoint.clone()
        } else {
            format!("http://{endpoint}")
        };
        let channel = Channel::from_shared(url.clone())
            .with_context(|| format!("parse endpoint {url}"))?
            .connect()
            .await
            .with_context(|| format!("connect to operator {i} at {url}"))?;
        // Convert our 0-based array index to the FROST 1-based participant.
        let participant_index = (i as u16) + 1;
        clients.push((participant_index, OperatorSigningClient::new(channel)));
    }
    let need = inputs.participating.iter().filter(|b| **b).count();
    if clients.len() != need {
        return Err(anyhow!(
            "expected {} operator clients, got {}",
            need,
            clients.len()
        ));
    }

    // Phase 1: BeginSigningRound — collect each operator's round-1 commitment.
    let mut commitments: BTreeMap<frost::Identifier, frost::round1::SigningCommitments> =
        BTreeMap::new();
    for (idx, client) in clients.iter_mut() {
        let resp = client
            .begin_signing_round(begin_request.clone())
            .await
            .with_context(|| format!("begin_signing_round on operator {idx}"))?
            .into_inner();
        match classify_response(&resp) {
            DispatchOutcome::Accepted => {}
            other => {
                return Err(anyhow!(
                    "operator {idx} rejected BeginSigningRound: {other:?}"
                ));
            }
        }
        let c = resp
            .my_round1_commitment
            .ok_or_else(|| anyhow!("operator {idx} returned no round-1 commitment"))?;
        let id = frost::Identifier::try_from(*idx)
            .map_err(|e| anyhow!("bad participant id {idx}: {e:?}"))?;
        let parsed = frost::round1::SigningCommitments::deserialize(&c.commitment_bytes)
            .with_context(|| format!("deserialize commitment from operator {idx}"))?;
        commitments.insert(id, parsed);
    }
    if commitments.len() != need {
        return Err(anyhow!(
            "commitments count {} != participants {}",
            commitments.len(),
            need
        ));
    }

    // Phase 2: SubmitRound1Commitments — push the assembled set to each
    // operator. Each operator computes its round-2 share locally and
    // stashes it; we don't get the share back here.
    let commitment_msgs: Vec<Round1Commitment> = commitments
        .iter()
        .map(|(id, c)| {
            let part_idx = id_to_index(id);
            Round1Commitment {
                participant_index: part_idx as u32,
                commitment_bytes: c.serialize().expect("serialize commitment"),
            }
        })
        .collect();
    for (idx, client) in clients.iter_mut() {
        let resp = client
            .submit_round1_commitments(SubmitRound1CommitmentsRequest {
                round_id: Some(RoundId {
                    bytes: round_id.to_vec(),
                }),
                commitments: commitment_msgs.clone(),
            })
            .await
            .with_context(|| format!("submit_round1_commitments on operator {idx}"))?
            .into_inner();
        if !resp.accepted {
            return Err(anyhow!(
                "operator {idx} rejected round-1 commitments (existing_round_id={:?})",
                resp.existing_round_id
            ));
        }
    }

    // Phase 3: SubmitRound2Shares — fetch each operator's round-2 share
    // and aggregate into the final signature.
    let mut shares: BTreeMap<frost::Identifier, frost::round2::SignatureShare> = BTreeMap::new();
    let mut attestations: Vec<(u16, [u8; 64])> = Vec::new();
    for (idx, client) in clients.iter_mut() {
        let resp = client
            .submit_round2_shares(SubmitRound2SharesRequest {
                round_id: Some(RoundId {
                    bytes: round_id.to_vec(),
                }),
                shares_addressed_to_me: Vec::new(),
            })
            .await
            .with_context(|| format!("submit_round2_shares on operator {idx}"))?
            .into_inner();
        if !resp.accepted {
            return Err(anyhow!(
                "operator {idx} rejected round-2 (identifiable_abort_index={})",
                resp.identifiable_abort_index
            ));
        }
        let share_msg: Round2Share = resp
            .my_share
            .ok_or_else(|| anyhow!("operator {idx} returned no round-2 share"))?;
        let id = frost::Identifier::try_from(*idx)
            .map_err(|e| anyhow!("bad participant id {idx}: {e:?}"))?;
        let parsed = frost::round2::SignatureShare::deserialize(&share_msg.share_bytes)
            .with_context(|| format!("deserialize share from operator {idx}"))?;
        shares.insert(id, parsed);

        if resp.operator_attestation.len() == 64 {
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&resp.operator_attestation);
            attestations.push((*idx, sig));
        }
    }
    if shares.len() != need {
        return Err(anyhow!(
            "shares count {} != participants {}",
            shares.len(),
            need
        ));
    }

    // Apply the Causeway tenant tweak to the PublicKeyPackage so the
    // aggregated signature verifies under the per-(tenant, path)
    // verifying key the operators just signed under. Then chain the
    // BIP-341 TapTweak (`merkle_root=None`).
    let asset_byte = match inputs.asset {
        "Btc" => 0,
        "Eth" => 1,
        "ZecT" => 2,
        _ => 0,
    };
    let t_c = cw_tweak::compute_causeway_tweak(
        asset_byte,
        inputs.tenant_program_id,
        inputs.derivation_path_canonical,
    );
    let causeway_tweaked_pkp =
        cw_tweak::apply_to_public_key_package(inputs.public_key_package, &t_c)
            .map_err(|e| anyhow!("apply causeway tweak to pkp: {e}"))?;
    let signing_package = sign::build_signing_package(commitments, inputs.sighash_to_sign);
    let aggregated = sign::aggregate_shares_with_taptweak(
        &signing_package,
        &shares,
        &causeway_tweaked_pkp,
        None,
    )
    .map_err(|e| anyhow!("aggregate: {e:?}"))?;
    let sig_bytes = aggregated
        .serialize()
        .map_err(|e| anyhow!("serialize aggregated signature: {e:?}"))?;
    if sig_bytes.len() != 64 {
        return Err(anyhow!(
            "aggregated signature wrong length: {} (want 64)",
            sig_bytes.len()
        ));
    }
    let mut final_signature = [0u8; 64];
    final_signature.copy_from_slice(&sig_bytes);

    Ok(SigningOutcome {
        round_id,
        final_signature,
        attestations,
    })
}

/// Recover the 1-based participant index from a FROST `Identifier`'s
/// canonical 32-byte serialisation. The library encodes the integer in
/// big-endian, so the index lives in the low two bytes.
fn id_to_index(id: &frost::Identifier) -> u16 {
    let bytes = id.serialize();
    let len = bytes.len();
    if len < 2 {
        return 0;
    }
    ((bytes[len - 2] as u16) << 8) | (bytes[len - 1] as u16)
}
