//! Operator gRPC service implementation.
//!
//! Skeleton — only the `BeginSigningRound` handler is wired in this
//! commit; the round-1 and round-2 handlers land in commit #126
//! (operator round runner integration). For now `BeginSigningRound`
//! exercises the dispatch evaluator + on-chain validator and returns
//! the appropriate `BeginSigningRoundOutcome`.

use std::sync::Arc;

use tokio::sync::Mutex;
use tonic::{Request, Response, Status};

pub mod proto {
    tonic::include_proto!("causeway.frost_btc.v1");
}

use proto::operator_signing_server::{OperatorSigning, OperatorSigningServer};
use proto::{
    BeginSigningRoundOutcome, BeginSigningRoundRequest, BeginSigningRoundResponse,
    Round1Commitment, RoundId as ProtoRoundId, SubmitRound1CommitmentsRequest,
    SubmitRound1CommitmentsResponse, SubmitRound2SharesRequest, SubmitRound2SharesResponse,
};

use crate::transcript::InMemoryTranscriptStore;

/// Operator service state. The transcript store is shared across all
/// concurrent gRPC calls under a single `Mutex` for now — round
/// dispatch is low-frequency (one per signing request per ~30 seconds)
/// so contention isn't a concern.
#[derive(Default)]
pub struct OperatorService {
    /// In-memory transcript for tests + the `cargo run` happy path.
    /// The Postgres-backed equivalent lands in commit #119 wired into
    /// the same handler.
    pub store: Arc<Mutex<InMemoryTranscriptStore>>,
}

impl OperatorService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn into_server(self) -> OperatorSigningServer<Self> {
        OperatorSigningServer::new(self)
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

        // Evaluate the dispatch against the in-memory store.
        let mut store = self.store.lock().await;
        let active = store.lookup_active(&pda).map(|r| (r.state, r.round_id, r.attempt_index));
        let attempt = req.attempt_index as u8;

        match crate::round::evaluate_dispatch(active, (round_id_arr, attempt)) {
            Ok(()) => {
                if req.sighash_to_sign.len() != 32 || req.derivation_path_canonical.is_empty() {
                    return Err(Status::invalid_argument("malformed sighash or path"));
                }
                let mut sighash = [0u8; 32];
                sighash.copy_from_slice(&req.sighash_to_sign);

                // Path-hash binding: the operator computes the canonical
                // hash from the bytes the coordinator handed it. This is
                // the same hash that goes into round_id and payload_hash
                // downstream.
                let path_hash = sha256_of(&req.derivation_path_canonical);

                let inserted = store.insert_initialized(
                    round_id_arr,
                    pda,
                    attempt,
                    req.participating_operators_bitmask as u8,
                    sighash,
                    path_hash,
                );

                let response = BeginSigningRoundResponse {
                    outcome: BeginSigningRoundOutcome::Accepted as i32,
                    existing_round_id: None,
                    pre_commit_state: true,
                    my_round1_commitment: if inserted {
                        Some(Round1Commitment {
                            participant_index: 0,
                            commitment_bytes: Vec::new(),
                        })
                    } else {
                        None
                    },
                };
                Ok(Response::new(response))
            }
            Err(transition_err) => {
                use crate::round::TransitionError;
                match transition_err {
                    TransitionError::PreCommitConflict { active } => {
                        // Operator hasn't committed cryptographic state yet
                        // for the active round, so the coordinator with
                        // the lex-smaller round_id can still try to
                        // supersede via the lex-tiebreak path.
                        Ok(Response::new(BeginSigningRoundResponse {
                            outcome: BeginSigningRoundOutcome::RoundConflict as i32,
                            existing_round_id: Some(ProtoRoundId {
                                bytes: active.to_vec(),
                            }),
                            pre_commit_state: true,
                            my_round1_commitment: None,
                        }))
                    }
                    TransitionError::PostCommitLocked { active } => {
                        // Cryptographic state entered. Lex tiebreak is
                        // off the table — coordinator must defer.
                        Ok(Response::new(BeginSigningRoundResponse {
                            outcome: BeginSigningRoundOutcome::RoundConflict as i32,
                            existing_round_id: Some(ProtoRoundId {
                                bytes: active.to_vec(),
                            }),
                            pre_commit_state: false,
                            my_round1_commitment: None,
                        }))
                    }
                    TransitionError::PdaAlreadyHasActiveRound => {
                        Ok(Response::new(BeginSigningRoundResponse {
                            outcome: BeginSigningRoundOutcome::RoundConflict as i32,
                            existing_round_id: None,
                            pre_commit_state: false,
                            my_round1_commitment: None,
                        }))
                    }
                    TransitionError::InvalidTransition => {
                        Ok(Response::new(BeginSigningRoundResponse {
                            outcome: BeginSigningRoundOutcome::BadAttemptIndex as i32,
                            existing_round_id: None,
                            pre_commit_state: false,
                            my_round1_commitment: None,
                        }))
                    }
                }
            }
        }
    }

    async fn submit_round1_commitments(
        &self,
        _request: Request<SubmitRound1CommitmentsRequest>,
    ) -> Result<Response<SubmitRound1CommitmentsResponse>, Status> {
        // Body lands in commit #126.
        Err(Status::unimplemented(
            "SubmitRound1Commitments lands in the round-runner integration commit",
        ))
    }

    async fn submit_round2_shares(
        &self,
        _request: Request<SubmitRound2SharesRequest>,
    ) -> Result<Response<SubmitRound2SharesResponse>, Status> {
        Err(Status::unimplemented(
            "SubmitRound2Shares lands in the round-runner integration commit",
        ))
    }
}

fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}
