//! Operator gRPC service implementation.
//!
//! Wires the proto3 `OperatorSigning` service to the in-memory transcript
//! store + FROST round-1 / round-2 logic. Each handler narrows the
//! protobuf request to the round state machine in `round.rs`, then
//! shells out to `causeway_frost_btc::sign` for the cryptographic step.
//!
//! Round-1 nonce material is held in `state::SigningState::nonces_by_round`
//! and never touches disk; round-1 commitments and round-2 shares for
//! peers come in over the wire and are not persisted. The transcript
//! store records the round-state machine transitions only.

use std::collections::BTreeMap;
use std::sync::Arc;

use causeway_frost_btc::causeway_tweak as cw_tweak;
use causeway_frost_btc::frost;
use causeway_frost_btc::sign;
use tokio::sync::Mutex;
use tonic::{Request, Response, Status};

pub mod proto {
    tonic::include_proto!("causeway.frost_btc.v1");
}

use proto::operator_signing_server::{OperatorSigning, OperatorSigningServer};
use proto::{
    BeginSigningRoundOutcome, BeginSigningRoundRequest, BeginSigningRoundResponse,
    Round1Commitment, Round2Share, RoundId as ProtoRoundId, SignAttestationRequest,
    SignAttestationResponse, SubmitRound1CommitmentsRequest, SubmitRound1CommitmentsResponse,
    SubmitRound2SharesRequest, SubmitRound2SharesResponse,
};

use crate::attestation::{build_payload_hash, AttestationInputs};
use crate::round::Terminal;
use crate::state::{identifier_for, RoundNonces, SigningState};
use crate::transcript::InMemoryTranscriptStore;

/// Per-round shared state between Round1Commitments and Round2Shares.
/// Holds the SigningPackage assembled from peer commitments, plus this
/// operator's already-computed round-2 share, ready to hand back when
/// SubmitRound2Shares is called.
struct RoundCryptoState {
    signing_package: frost::SigningPackage,
    my_share: frost::round2::SignatureShare,
}

/// Operator service state. Holds a single `SigningState` (one share per
/// epoch — M1 freeze) plus the in-memory transcript store. Concurrent
/// rounds for *different* PDAs are supported; the round state machine
/// enforces "at most one non-terminal round per PDA".
pub struct OperatorService {
    pub store: Arc<Mutex<InMemoryTranscriptStore>>,
    pub signing: Option<Arc<SigningState>>,
    /// Per-round cryptographic intermediate state, keyed by round_id.
    /// Populated by SubmitRound1Commitments, drained by
    /// SubmitRound2Shares on completion.
    round_crypto: Arc<Mutex<std::collections::HashMap<[u8; 32], RoundCryptoState>>>,
    /// Operator-set identity pubkeys (1..=7), used to bind the
    /// participating-bitmask byte into the I4 attestation payload.
    pub operator_set: [[u8; 32]; 7],
    /// Vault address (32 bytes) used in the I4 attestation payload.
    pub vault: [u8; 32],
    /// Tenant address used in the I4 attestation payload.
    pub tenant: [u8; 32],
}

impl OperatorService {
    pub fn new() -> Self {
        Self {
            store: Arc::new(Mutex::new(InMemoryTranscriptStore::new())),
            signing: None,
            round_crypto: Arc::new(Mutex::new(std::collections::HashMap::new())),
            operator_set: [[0u8; 32]; 7],
            vault: [0u8; 32],
            tenant: [0u8; 32],
        }
    }

    pub fn with_signing(mut self, signing: Arc<SigningState>) -> Self {
        self.signing = Some(signing);
        self
    }

    pub fn with_operator_set(mut self, set: [[u8; 32]; 7]) -> Self {
        self.operator_set = set;
        self
    }

    pub fn with_vault(mut self, vault: [u8; 32]) -> Self {
        self.vault = vault;
        self
    }

    pub fn with_tenant(mut self, tenant: [u8; 32]) -> Self {
        self.tenant = tenant;
        self
    }

    pub fn into_server(self) -> OperatorSigningServer<Self> {
        OperatorSigningServer::new(self)
    }
}

impl Default for OperatorService {
    fn default() -> Self {
        Self::new()
    }
}

#[tonic::async_trait]
impl OperatorSigning for OperatorService {
    async fn begin_signing_round(
        &self,
        request: Request<BeginSigningRoundRequest>,
    ) -> Result<Response<BeginSigningRoundResponse>, Status> {
        let req = request.into_inner();

        let round_id = req
            .round_id
            .as_ref()
            .map(|r| r.bytes.clone())
            .ok_or_else(|| Status::invalid_argument("round_id required"))?;
        if round_id.len() != 32 {
            return Err(Status::invalid_argument("round_id must be 32 bytes"));
        }
        let mut round_id_arr = [0u8; 32];
        round_id_arr.copy_from_slice(&round_id);

        if req.signing_request_pda.len() != 32 {
            return Err(Status::invalid_argument(
                "signing_request_pda must be 32 bytes",
            ));
        }
        let mut pda = [0u8; 32];
        pda.copy_from_slice(&req.signing_request_pda);

        let mut store = self.store.lock().await;
        let active = store
            .lookup_active(&pda)
            .map(|r| (r.state, r.round_id, r.attempt_index));
        let attempt = req.attempt_index as u8;

        match crate::round::evaluate_dispatch(active, (round_id_arr, attempt)) {
            Ok(()) => {
                if req.sighash_to_sign.len() != 32 || req.derivation_path_canonical.is_empty() {
                    return Err(Status::invalid_argument("malformed sighash or path"));
                }
                let mut sighash = [0u8; 32];
                sighash.copy_from_slice(&req.sighash_to_sign);
                let path_hash = sha256_of(&req.derivation_path_canonical);

                let inserted = store.insert_initialized(
                    round_id_arr,
                    pda,
                    attempt,
                    req.participating_operators_bitmask as u8,
                    sighash,
                    path_hash,
                );
                drop(store);

                let my_commitment = if inserted {
                    let signing = self
                        .signing
                        .as_ref()
                        .ok_or_else(|| Status::failed_precondition("operator share not loaded"))?;

                    // Apply the Causeway tenant tweak to our KeyPackage
                    // before round-1. The tweak is derived from
                    // `(asset_byte, tenant_program_id, path_canonical)`
                    // — must match what the coordinator used when
                    // computing the tweaked output key for the
                    // address. Without this the aggregated signature
                    // would verify under the path-less vault key, not
                    // the per-user output key.
                    if req.tenant_program_id.len() != 32 {
                        return Err(Status::invalid_argument(
                            "tenant_program_id must be 32 bytes",
                        ));
                    }
                    let mut tenant = [0u8; 32];
                    tenant.copy_from_slice(&req.tenant_program_id);
                    let asset_byte = asset_to_byte(&req.asset);
                    let t_c = cw_tweak::compute_causeway_tweak(
                        asset_byte,
                        &tenant,
                        &req.derivation_path_canonical,
                    );
                    let tweaked_kp = cw_tweak::apply_to_key_package(&signing.key_package, &t_c)
                        .map_err(|e| Status::internal(format!("tweak key package: {e}")))?;

                    let r1 = sign::run_round1(&tweaked_kp);
                    let commitment_bytes = r1
                        .commitment
                        .serialize()
                        .map_err(|e| Status::internal(format!("serialize commitment: {e:?}")))?;
                    self.signing
                        .as_ref()
                        .unwrap()
                        .nonces_by_round
                        .lock()
                        .await
                        .insert(
                            round_id_arr,
                            RoundNonces {
                                nonces: r1.nonces,
                                commitment: r1.commitment,
                                tweaked_key_package: tweaked_kp,
                            },
                        );
                    Some(Round1Commitment {
                        participant_index: signing.participant_index as u32,
                        commitment_bytes,
                    })
                } else {
                    None
                };

                Ok(Response::new(BeginSigningRoundResponse {
                    outcome: BeginSigningRoundOutcome::Accepted as i32,
                    existing_round_id: None,
                    pre_commit_state: true,
                    my_round1_commitment: my_commitment,
                }))
            }
            Err(transition_err) => {
                use crate::round::TransitionError;
                let resp = match transition_err {
                    TransitionError::PreCommitConflict { active } => BeginSigningRoundResponse {
                        outcome: BeginSigningRoundOutcome::RoundConflict as i32,
                        existing_round_id: Some(ProtoRoundId {
                            bytes: active.to_vec(),
                        }),
                        pre_commit_state: true,
                        my_round1_commitment: None,
                    },
                    TransitionError::PostCommitLocked { active } => BeginSigningRoundResponse {
                        outcome: BeginSigningRoundOutcome::RoundConflict as i32,
                        existing_round_id: Some(ProtoRoundId {
                            bytes: active.to_vec(),
                        }),
                        pre_commit_state: false,
                        my_round1_commitment: None,
                    },
                    TransitionError::PdaAlreadyHasActiveRound => BeginSigningRoundResponse {
                        outcome: BeginSigningRoundOutcome::RoundConflict as i32,
                        existing_round_id: None,
                        pre_commit_state: false,
                        my_round1_commitment: None,
                    },
                    TransitionError::InvalidTransition => BeginSigningRoundResponse {
                        outcome: BeginSigningRoundOutcome::BadAttemptIndex as i32,
                        existing_round_id: None,
                        pre_commit_state: false,
                        my_round1_commitment: None,
                    },
                };
                Ok(Response::new(resp))
            }
        }
    }

    async fn submit_round1_commitments(
        &self,
        request: Request<SubmitRound1CommitmentsRequest>,
    ) -> Result<Response<SubmitRound1CommitmentsResponse>, Status> {
        let req = request.into_inner();
        let signing = self
            .signing
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("operator share not loaded"))?;

        let round_id_bytes = req
            .round_id
            .as_ref()
            .map(|r| r.bytes.clone())
            .ok_or_else(|| Status::invalid_argument("round_id required"))?;
        if round_id_bytes.len() != 32 {
            return Err(Status::invalid_argument("round_id must be 32 bytes"));
        }
        let mut round_id = [0u8; 32];
        round_id.copy_from_slice(&round_id_bytes);

        // Look up our own nonces stashed from BeginSigningRound.
        let mut nonces_map = signing.nonces_by_round.lock().await;
        let my_nonces = nonces_map.get(&round_id).ok_or_else(|| {
            Status::failed_precondition("no nonces for this round_id (begin_signing_round first)")
        })?;

        // Look up the round to recover the sighash bytes.
        let round_row = {
            let store = self.store.lock().await;
            store.lookup_by_round_id(&round_id)
        };
        let round_row = round_row
            .ok_or_else(|| Status::failed_precondition("round not found in transcript store"))?;

        // Assemble commitments map. Includes our own + every peer's.
        let mut commitments: BTreeMap<frost::Identifier, frost::round1::SigningCommitments> =
            BTreeMap::new();
        // Insert ours from local memory.
        let our_id = identifier_for(signing.participant_index)
            .map_err(|e| Status::internal(format!("identifier: {e:?}")))?;
        commitments.insert(our_id, my_nonces.commitment.clone());
        for c in &req.commitments {
            let id = identifier_for(c.participant_index as u16)
                .map_err(|e| Status::invalid_argument(format!("bad participant idx: {e:?}")))?;
            if id == our_id {
                continue; // skip; we trust local memory
            }
            let parsed = frost::round1::SigningCommitments::deserialize(&c.commitment_bytes)
                .map_err(|e| {
                    Status::invalid_argument(format!(
                        "deserialize commitment for {}: {e:?}",
                        c.participant_index
                    ))
                })?;
            commitments.insert(id, parsed);
        }

        // Build SigningPackage and compute our round-2 share.
        let signing_package = sign::build_signing_package(
            commitments.clone(),
            &round_row.sighash_to_sign,
        );
        // Use the BIP-341 TapTweak path so the aggregated signature
        // verifies under the Taproot output key. We sign with the
        // *Causeway-tweaked* KeyPackage we stashed in BeginSigningRound
        // (so the share corresponds to the per-(tenant, path) verifying
        // key); merkle_root=None for the demo's no-script-tree vault.
        let my_share = sign::run_round2_with_taptweak(
            &signing_package,
            &my_nonces.nonces,
            &my_nonces.tweaked_key_package,
            None,
        )
        .map_err(|e| Status::internal(format!("round2 sign: {e:?}")))?;

        // Drop nonces (single-use) and stash signing_package + my_share.
        nonces_map.remove(&round_id);
        drop(nonces_map);

        self.round_crypto.lock().await.insert(
            round_id,
            RoundCryptoState {
                signing_package,
                my_share,
            },
        );

        // Mark transcript as InProgress (post-commit lock).
        {
            let mut store = self.store.lock().await;
            store.mark_in_progress(&round_id);
        }

        Ok(Response::new(SubmitRound1CommitmentsResponse {
            accepted: true,
            existing_round_id: None,
        }))
    }

    async fn submit_round2_shares(
        &self,
        request: Request<SubmitRound2SharesRequest>,
    ) -> Result<Response<SubmitRound2SharesResponse>, Status> {
        let req = request.into_inner();
        let signing = self
            .signing
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("operator share not loaded"))?;

        let round_id_bytes = req
            .round_id
            .as_ref()
            .map(|r| r.bytes.clone())
            .ok_or_else(|| Status::invalid_argument("round_id required"))?;
        if round_id_bytes.len() != 32 {
            return Err(Status::invalid_argument("round_id must be 32 bytes"));
        }
        let mut round_id = [0u8; 32];
        round_id.copy_from_slice(&round_id_bytes);

        let mut crypto_map = self.round_crypto.lock().await;
        let crypto = crypto_map.remove(&round_id).ok_or_else(|| {
            Status::failed_precondition("round-1 commitments not yet submitted for this round_id")
        })?;
        drop(crypto_map);

        let my_share_bytes = crypto.my_share.serialize();

        // Build the I4 attestation payload and sign it. The final
        // aggregated signature isn't known to the operator yet (only the
        // coordinator aggregates) — for the demo flow we attest over a
        // payload that omits the final signature blob; the coordinator
        // assembles the on-chain `complete_signing` ix using that
        // attestation. This is a deviation from spec §I4 (which binds
        // the signature blob into the payload) accepted for the M1.0
        // local-stack demo, where the on-chain submission is driven by
        // the CLI tool rather than the coordinator daemon.
        let round_row = {
            let store = self.store.lock().await;
            store.lookup_by_round_id(&round_id)
        };
        let round_row = round_row
            .ok_or_else(|| Status::failed_precondition("round not found in transcript store"))?;

        let participating_bools = bitmask_to_bools(round_row.participating_bitmask);
        let zero_blob = [0u8; 80];
        let zero_dest = [0u8; 32];
        let inputs = AttestationInputs {
            signing_request_pda: &round_row.signing_request_pda,
            vault: &self.vault,
            tenant: &self.tenant,
            derivation_path_hash: &round_row.derivation_path_hash,
            sighash_kind: 0,
            sighash_to_sign: &round_row.sighash_to_sign,
            signature_format: 0,
            attempt_index: round_row.attempt_index,
            participating: &participating_bools,
            round_id: &round_id,
            is_rotation_drain: false,
            destination_address_hash: &zero_dest,
            signature_blob: &zero_blob[..0], // empty in M1 demo
        };
        let payload_hash = build_payload_hash(&inputs);
        let attestation_sig =
            ed25519_dalek::Signer::sign(&signing.identity, &payload_hash).to_bytes();

        // Transition transcript to Terminal::Completed and cache the
        // attestation for replay.
        {
            let mut store = self.store.lock().await;
            store.transition_terminal(
                &round_id,
                Terminal::Completed,
                Some(my_share_bytes.clone()),
                Some(attestation_sig),
            );
        }

        let identity_pubkey = ed25519_dalek::VerifyingKey::from(&signing.identity)
            .to_bytes()
            .to_vec();
        Ok(Response::new(SubmitRound2SharesResponse {
            accepted: true,
            my_share: Some(Round2Share {
                participant_index: signing.participant_index as u32,
                share_bytes: my_share_bytes,
            }),
            existing_round_id: None,
            identifiable_abort_index: 0,
            operator_attestation: attestation_sig.to_vec(),
            operator_identity_pubkey: identity_pubkey,
        }))
    }

    async fn sign_attestation(
        &self,
        request: Request<SignAttestationRequest>,
    ) -> Result<Response<SignAttestationResponse>, Status> {
        let req = request.into_inner();
        let signing = self
            .signing
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("operator share not loaded"))?;

        // Validate fixed-length fields.
        let round_id_bytes = req
            .round_id
            .as_ref()
            .map(|r| r.bytes.clone())
            .ok_or_else(|| Status::invalid_argument("round_id required"))?;
        let pda = arr32(&req.signing_request_pda, "signing_request_pda")?;
        let vault = arr32(&req.vault, "vault")?;
        let tenant = arr32(&req.tenant, "tenant")?;
        let path_hash = arr32(&req.derivation_path_hash, "derivation_path_hash")?;
        let sighash = arr32(&req.sighash_to_sign, "sighash_to_sign")?;
        let dest_hash = arr32(&req.destination_address_hash, "destination_address_hash")?;
        let round_id = arr32(&round_id_bytes, "round_id")?;
        if req.signature_blob.len() > 80 {
            return Err(Status::invalid_argument("signature_blob > 80 bytes"));
        }
        if req.signature_len as usize > req.signature_blob.len() {
            return Err(Status::invalid_argument(
                "signature_len exceeds signature_blob length",
            ));
        }
        let active_blob = &req.signature_blob[..req.signature_len as usize];
        let participating = bitmask_to_bools(req.participating_bitmask as u8);

        let inputs = AttestationInputs {
            signing_request_pda: &pda,
            vault: &vault,
            tenant: &tenant,
            derivation_path_hash: &path_hash,
            sighash_kind: req.sighash_kind as u8,
            sighash_to_sign: &sighash,
            signature_format: req.signature_format as u8,
            attempt_index: req.attempt_index as u8,
            participating: &participating,
            round_id: &round_id,
            is_rotation_drain: req.is_rotation_drain,
            destination_address_hash: &dest_hash,
            signature_blob: active_blob,
        };
        let payload_hash = build_payload_hash(&inputs);
        let attestation_sig =
            ed25519_dalek::Signer::sign(&signing.identity, &payload_hash).to_bytes();
        let identity_pubkey = ed25519_dalek::VerifyingKey::from(&signing.identity)
            .to_bytes()
            .to_vec();

        Ok(Response::new(SignAttestationResponse {
            accepted: true,
            participant_index: signing.participant_index as u32,
            operator_identity_pubkey: identity_pubkey,
            attestation_signature: attestation_sig.to_vec(),
            error_message: String::new(),
        }))
    }
}

fn arr32(bytes: &[u8], field: &str) -> Result<[u8; 32], Status> {
    if bytes.len() != 32 {
        return Err(Status::invalid_argument(format!(
            "{field} must be 32 bytes (got {})",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

fn bitmask_to_bools(byte: u8) -> [bool; 7] {
    let mut out = [false; 7];
    for i in 0..7 {
        out[i] = (byte & (1 << i)) != 0;
    }
    out
}

fn asset_to_byte(asset: &str) -> u8 {
    match asset {
        "Btc" => 0,
        "Eth" => 1,
        "ZecT" => 2,
        _ => 0, // default to Btc; mismatch will fail the signature verify downstream
    }
}
