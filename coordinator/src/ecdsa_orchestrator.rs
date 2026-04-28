//! ECDSA two-phase signing orchestrator for ETH.
//!
//! Drives the two-phase session pattern across the operator daemons:
//!
//!   Phase A: deal triples → for each operator, OpenPresignSession
//!            → coordinator pump loop until all return finished=true
//!   Phase B: for each operator, OpenSignSession with msg_hash
//!            → coordinator pump loop until all return finished=true
//!   Phase C: for each operator, CloseSession → collect signatures +
//!            attestations + ETH addresses
//!
//! The pump loop mirrors cait-sith's `run_protocol` semantics that
//! the trial validated: round-robin participants, drain each to
//! Wait, deliver outbound to peers immediately. The "immediately"
//! part is per-pump-cycle here (not per-action) because we're going
//! over the network, but the convergence holds because each operator
//! drains fully before responding.

use std::collections::HashMap;

use anyhow::{anyhow, Context, Result};
use tonic::transport::Channel;

use crate::ecdsa_triples;

pub mod proto {
    tonic::include_proto!("causeway.operator_ecdsa.v1");
}

use proto::operator_ecdsa_client::OperatorEcdsaClient;
use proto::{
    ActionKind, CloseRequest, InboundMessage, OpenPresignRequest, OpenSignRequest,
    OutboundAction, PumpRequest, SessionId,
};

/// Output of a successful ECDSA signing flow.
pub struct EcdsaSigningOutcome {
    pub session_id: [u8; 32],
    /// Signature components — coordinator computes recovery byte
    /// separately via verification trial.
    pub signature_r: [u8; 32],
    pub signature_s: [u8; 32],
    /// Per-operator I4 attestations (signed with operator's secp256k1
    /// ETH identity), one per participant in the subset.
    pub attestations: Vec<EcdsaOperatorAttestation>,
}

#[derive(Clone, Debug)]
pub struct EcdsaOperatorAttestation {
    pub participant_index: u32,
    pub eth_address: [u8; 20],
    /// 65 bytes: r||s||v. The trailing v is the recovery byte the
    /// secp256k1 precompile reads from `signature_instruction[sig_end]`.
    pub attestation_signature: [u8; 65],
    pub identity_pubkey: [u8; 32],
}

pub struct EcdsaOrchestratorInputs<'a> {
    pub session_id: [u8; 32],
    /// Causeway AssetId byte: 1=Eth, 2=ZecT. Routes to the right
    /// per-operator share store + drives the Causeway tweak's asset
    /// input.
    pub asset: u8,
    pub vault: &'a [u8; 32],
    pub tenant_program_id: &'a [u8; 32],
    pub derivation_path_canonical: &'a [u8],
    pub epoch: u32,
    pub attempt_index: u8,
    /// Bitmask byte encoding which of the 7 operator slots are in
    /// the signing subset. Ascending operator-index order.
    pub participating_bitmask: u8,
    /// Asset-specific signing digest (keccak256 for ETH, ZIP-244 for ZEC).
    pub msg_hash: &'a [u8; 32],
    /// Per-operator gRPC endpoints, indexed 0..=6.
    pub endpoints: &'a [String; 7],
    /// Coordinator-computed expected tweaked verifying key
    /// (compressed). Operators receive this in OpenSignSession and
    /// reject the request if their own computation disagrees.
    pub tweaked_pubkey_compressed: &'a [u8; 33],
    /// SigningRequest PDA on Solana — needed by operators to compute
    /// the I4 payload_hash exactly as the on-chain handler will, so
    /// the secp256k1 precompile recovers each operator's address from
    /// `(sig, keccak(payload_hash))`.
    pub signing_request_pda: &'a [u8; 32],
    /// Tenant authority PDA (derived from tenant_program_id, asset
    /// byte, derivation_path_hash) — equals
    /// `signing_request.tenant` on-chain.
    pub tenant_authority_pda: &'a [u8; 32],
    /// SHA-256 of the canonical derivation-path encoding — equals
    /// `signing_request.derivation_path_hash` on-chain.
    pub derivation_path_hash: &'a [u8; 32],
    /// keccak256(rlp(eip1559_tx)) — equals
    /// `signing_request.sighash_to_sign` on-chain. Same value as
    /// `msg_hash` for ETH today; the field is duplicated to keep the
    /// I4 wiring explicit.
    pub sighash_to_sign: &'a [u8; 32],
}

pub async fn run_ecdsa_signing_round(inputs: EcdsaOrchestratorInputs<'_>) -> Result<EcdsaSigningOutcome> {
    let participants = bitmask_to_participants(inputs.participating_bitmask);
    if participants.is_empty() {
        return Err(anyhow!("participating bitmask selects zero operators"));
    }
    let threshold = participants.len();

    // Connect to participating operators.
    let mut clients: Vec<(u32, OperatorEcdsaClient<Channel>)> = Vec::with_capacity(threshold);
    for &op_idx in &participants {
        let endpoint = &inputs.endpoints[op_idx as usize];
        let url = if endpoint.starts_with("http") {
            endpoint.clone()
        } else {
            format!("http://{endpoint}")
        };
        let channel = Channel::from_shared(url.clone())
            .with_context(|| format!("parse endpoint {url}"))?
            .connect()
            .await
            .with_context(|| format!("connect operator {op_idx}"))?;
        // 0-based participant index — matches what
        // bootstrap-operators-eth writes into operator-{i}.json's
        // participant_index field, which is the cait-sith Participant
        // id from `Participant::from(i as u32)` during DKG. The
        // FROST-side BTC pipeline uses 1-based ids; ECDSA differs.
        let participant_index = op_idx as u32;
        clients.push((participant_index, OperatorEcdsaClient::new(channel)));
    }

    // Phase A: deal triples for THIS subset, then OpenPresignSession on each operator.
    let triples = ecdsa_triples::deal_triples_for_subset(&clients, threshold)?;

    let participants_pi: Vec<u32> = clients.iter().map(|(p, _)| *p).collect();
    for (i, (participant_index, client)) in clients.iter_mut().enumerate() {
        let req = OpenPresignRequest {
            session_id: Some(SessionId {
                bytes: inputs.session_id.to_vec(),
            }),
            vault: inputs.vault.to_vec(),
            tenant_program_id: inputs.tenant_program_id.to_vec(),
            derivation_path_canonical: inputs.derivation_path_canonical.to_vec(),
            epoch: inputs.epoch,
            participants: participants_pi.clone(),
            triple0_share: triples.triple0_shares[i].clone(),
            triple0_pub: triples.triple0_pub_wire.clone(),
            triple1_share: triples.triple1_shares[i].clone(),
            triple1_pub: triples.triple1_pub_wire.clone(),
            asset: inputs.asset as u32,
        };
        let resp = client
            .open_presign_session(req)
            .await
            .with_context(|| format!("open_presign on op {participant_index}"))?
            .into_inner();
        if !resp.accepted {
            return Err(anyhow!(
                "operator {participant_index} rejected presign open: {}",
                resp.error_message
            ));
        }
    }

    // Phase A pump.
    pump_until_finished(&mut clients, &inputs.session_id, /* is_sign */ false).await?;

    // Phase B: open sign session per operator.
    for (participant_index, client) in clients.iter_mut() {
        let req = OpenSignRequest {
            session_id: Some(SessionId {
                bytes: inputs.session_id.to_vec(),
            }),
            msg_hash: inputs.msg_hash.to_vec(),
            tweaked_public_key: inputs.tweaked_pubkey_compressed.to_vec(),
        };
        let resp = client
            .open_sign_session(req)
            .await
            .with_context(|| format!("open_sign on op {participant_index}"))?
            .into_inner();
        if !resp.accepted {
            return Err(anyhow!(
                "operator {participant_index} rejected sign open: {}",
                resp.error_message
            ));
        }
    }

    // Phase B pump.
    pump_until_finished(&mut clients, &inputs.session_id, /* is_sign */ true).await?;

    // Phase C: close sessions. Recovery byte is computed AFTER we
    // collect r,s from any operator (they all agree); we then call
    // close again with the right v so each operator can sign the
    // I4 attestation over the right signature_blob. For demo, single
    // close pass with v=0 — recovery_byte gets re-derived
    // coordinator-side after collection.
    let mut signatures: Vec<EcdsaOperatorAttestation> = Vec::with_capacity(threshold);
    let mut sig_r: Option<[u8; 32]> = None;
    let mut sig_s: Option<[u8; 32]> = None;
    for (participant_index, client) in clients.iter_mut() {
        // Canonical round_id matches what the on-chain handler will
        // recompute and what the CLI uses for its payload_hash —
        // anything else makes the operator sign over a different blob
        // than the precompile verifies against.
        let participating_bools = bitmask_to_bools(inputs.participating_bitmask);
        let canonical_round_id = crate::dispatch::compute_round_id(
            inputs.signing_request_pda,
            inputs.attempt_index,
            &participating_bools,
            inputs.sighash_to_sign,
            inputs.derivation_path_hash,
        );
        let req = CloseRequest {
            session_id: Some(SessionId {
                bytes: inputs.session_id.to_vec(),
            }),
            recovery_byte: 0, // operator computes v locally
            round_id: canonical_round_id.to_vec(),
            attempt_index: inputs.attempt_index as u32,
            participating_bitmask: inputs.participating_bitmask as u32,
            signing_request_pda: inputs.signing_request_pda.to_vec(),
            vault_pda: inputs.vault.to_vec(),
            tenant_authority_pda: inputs.tenant_authority_pda.to_vec(),
            derivation_path_hash: inputs.derivation_path_hash.to_vec(),
            sighash_to_sign: inputs.sighash_to_sign.to_vec(),
        };
        let resp = client
            .close_session(req)
            .await
            .with_context(|| format!("close_session on op {participant_index}"))?
            .into_inner();
        if !resp.accepted {
            return Err(anyhow!(
                "operator {participant_index} close failed: {}",
                resp.error_message
            ));
        }
        if resp.signature_r.len() != 32 || resp.signature_s.len() != 32 {
            return Err(anyhow!(
                "operator {participant_index} returned bad sig component lengths"
            ));
        }
        let r: [u8; 32] = resp.signature_r.as_slice().try_into().unwrap();
        let s: [u8; 32] = resp.signature_s.as_slice().try_into().unwrap();
        if let (Some(prev_r), Some(prev_s)) = (&sig_r, &sig_s) {
            if &r != prev_r || &s != prev_s {
                return Err(anyhow!(
                    "operator {participant_index} signature disagrees with peers"
                ));
            }
        } else {
            sig_r = Some(r);
            sig_s = Some(s);
        }
        let mut eth_addr = [0u8; 20];
        if resp.operator_eth_address.len() != 20 {
            return Err(anyhow!("operator returned bad eth_address length"));
        }
        eth_addr.copy_from_slice(&resp.operator_eth_address);
        let mut att = [0u8; 65];
        if resp.operator_attestation.len() != 65 {
            return Err(anyhow!(
                "operator returned bad attestation length: {} (need 65 = r||s||v)",
                resp.operator_attestation.len()
            ));
        }
        att.copy_from_slice(&resp.operator_attestation);
        let mut id_pk = [0u8; 32];
        if resp.operator_identity_pubkey.len() != 32 {
            return Err(anyhow!("operator returned bad identity pubkey length"));
        }
        id_pk.copy_from_slice(&resp.operator_identity_pubkey);
        signatures.push(EcdsaOperatorAttestation {
            participant_index: *participant_index,
            eth_address: eth_addr,
            attestation_signature: att,
            identity_pubkey: id_pk,
        });
    }

    Ok(EcdsaSigningOutcome {
        session_id: inputs.session_id,
        signature_r: sig_r.ok_or_else(|| anyhow!("no signature collected"))?,
        signature_s: sig_s.ok_or_else(|| anyhow!("no signature collected"))?,
        attestations: signatures,
    })
}

/// Coordinator pump loop. For each operator round-robin, send any
/// inbound messages accumulated since last pump, drain outbound,
/// route SendMany / SendPrivate to peers' inbound queues. Loop until
/// every operator's pump returns finished=true.
async fn pump_until_finished(
    clients: &mut [(u32, OperatorEcdsaClient<Channel>)],
    session_id: &[u8; 32],
    is_sign: bool,
) -> Result<()> {
    let mut inbox: HashMap<u32, Vec<InboundMessage>> = clients
        .iter()
        .map(|(p, _)| (*p, Vec::new()))
        .collect();
    let mut finished: HashMap<u32, bool> = clients.iter().map(|(p, _)| (*p, false)).collect();

    let peer_list: Vec<u32> = clients.iter().map(|(p, _)| *p).collect();
    let mut iters = 0usize;
    let max_iter = 100_000;
    while finished.values().any(|f| !*f) && iters < max_iter {
        iters += 1;
        for (participant_index, client) in clients.iter_mut() {
            if finished[participant_index] {
                continue;
            }
            let drained = inbox.get_mut(participant_index).unwrap();
            let inbound = std::mem::take(drained);
            let req = PumpRequest {
                session_id: Some(SessionId {
                    bytes: session_id.to_vec(),
                }),
                inbound,
            };
            let resp = if is_sign {
                client.pump_sign_session(req).await
            } else {
                client.pump_presign_session(req).await
            };
            let resp = resp
                .with_context(|| format!("pump on op {participant_index}"))?
                .into_inner();
            if !resp.error_message.is_empty() {
                return Err(anyhow!(
                    "operator {participant_index} pump error: {}",
                    resp.error_message
                ));
            }
            let from = *participant_index;
            for action in resp.outbound {
                route_outbound(action, from, &peer_list, &mut inbox);
            }
            if resp.finished {
                *finished.get_mut(participant_index).unwrap() = true;
            }
        }
    }
    if iters >= max_iter {
        return Err(anyhow!(
            "pump_until_finished exceeded {max_iter} iterations"
        ));
    }
    Ok(())
}

fn route_outbound(
    action: OutboundAction,
    from: u32,
    peer_list: &[u32],
    inbox: &mut HashMap<u32, Vec<InboundMessage>>,
) {
    let kind = ActionKind::try_from(action.kind).unwrap_or(ActionKind::Wait);
    match kind {
        ActionKind::Wait => {}
        ActionKind::SendMany => {
            for peer in peer_list {
                if *peer == from {
                    continue;
                }
                inbox.get_mut(peer).unwrap().push(InboundMessage {
                    from_participant: from,
                    data: action.data.clone(),
                });
            }
        }
        ActionKind::SendPrivate => {
            if let Some(box_) = inbox.get_mut(&action.to_participant) {
                box_.push(InboundMessage {
                    from_participant: from,
                    data: action.data,
                });
            }
        }
    }
}

fn bitmask_to_participants(byte: u8) -> Vec<u32> {
    let mut out = Vec::with_capacity(7);
    for i in 0..7u32 {
        if byte & (1u8 << i) != 0 {
            out.push(i);
        }
    }
    out
}

fn bitmask_to_bools(byte: u8) -> [bool; 7] {
    let mut out = [false; 7];
    for i in 0..7 {
        out[i] = (byte & (1 << i)) != 0;
    }
    out
}
