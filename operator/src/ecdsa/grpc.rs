//! `OperatorEcdsa` gRPC service implementation.
//!
//! Phase A handlers (OpenPresignSession, PumpPresignSession) land in
//! this commit. Phase B (sign) and CloseSession land Day 2.
//!
//! The session pump pattern: callers deliver inbound messages and
//! receive any outbound actions in one round-trip. The handler drains
//! the cait-sith protocol to `Wait` (or `Return`) before responding,
//! batching all outbound actions in the response. This matches the
//! `run_protocol`-style scheduler that the trial proved correct.

use std::sync::Arc;

use cait_sith::protocol::{Action, MessageData, Participant};
use tokio::sync::Mutex;
use tonic::{Request, Response, Status};

use super::presign_session::build_presign_driver;
use super::session_store::{EcdsaSessionStore, SessionEntry, SessionId};
use super::sign_session::{build_sign_driver, scalar_from_be_bytes};
use super::state::EcdsaState;
use super::wire::{decode_point, decode_triple_pub, decode_triple_share};

pub mod proto {
    tonic::include_proto!("causeway.operator_ecdsa.v1");
}

use proto::operator_ecdsa_server::{OperatorEcdsa, OperatorEcdsaServer};
use proto::{
    ActionKind, CloseRequest, CloseResponse, InboundMessage, OpenPresignRequest,
    OpenPresignResponse, OpenSignRequest, OpenSignResponse, OutboundAction, PumpRequest,
    PumpResponse,
};

pub struct OperatorEcdsaService {
    pub state: Arc<EcdsaState>,
    pub sessions: Arc<Mutex<EcdsaSessionStore>>,
}

impl OperatorEcdsaService {
    pub fn new(state: Arc<EcdsaState>) -> Self {
        Self {
            state,
            sessions: Arc::new(Mutex::new(EcdsaSessionStore::new())),
        }
    }

    pub fn into_server(self) -> OperatorEcdsaServer<Self> {
        OperatorEcdsaServer::new(self)
    }
}

#[tonic::async_trait]
impl OperatorEcdsa for OperatorEcdsaService {
    async fn open_presign_session(
        &self,
        request: Request<OpenPresignRequest>,
    ) -> Result<Response<OpenPresignResponse>, Status> {
        let req = request.into_inner();
        let session_id = parse_session_id(req.session_id.as_ref().map(|s| s.bytes.as_slice()))?;
        let tenant = arr32(&req.tenant_program_id, "tenant_program_id")?;

        // Decode triple shares + pubs from our wire format.
        let triple0_share = decode_triple_share(&req.triple0_share)
            .map_err(|e| Status::invalid_argument(format!("triple0_share: {e}")))?;
        let triple0_pub = decode_triple_pub(&req.triple0_pub)
            .map_err(|e| Status::invalid_argument(format!("triple0_pub: {e}")))?;
        let triple1_share = decode_triple_share(&req.triple1_share)
            .map_err(|e| Status::invalid_argument(format!("triple1_share: {e}")))?;
        let triple1_pub = decode_triple_pub(&req.triple1_pub)
            .map_err(|e| Status::invalid_argument(format!("triple1_pub: {e}")))?;

        let participants: Vec<Participant> = req
            .participants
            .iter()
            .map(|p| Participant::from(*p))
            .collect();
        let me = Participant::from(self.state.participant_index as u32);
        if !participants.contains(&me) {
            return Err(Status::failed_precondition(
                "this operator's participant index not in the supplied list",
            ));
        }
        let threshold = participants.len();

        let (driver, tweaked_pk) = build_presign_driver(
            &self.state.key_package,
            me,
            &participants,
            threshold,
            &tenant,
            &req.derivation_path_canonical,
            (triple0_share, triple0_pub),
            (triple1_share, triple1_pub),
        )
        .map_err(|e| Status::invalid_argument(format!("presign init: {e:?}")))?;

        let entry = SessionEntry::PresignDriver {
            protocol: driver,
            tweaked_pk,
            participants,
            me,
        };

        let mut store = self.sessions.lock().await;
        if !store.insert(session_id, entry) {
            return Err(Status::already_exists(
                "session_id already open on this operator",
            ));
        }

        Ok(Response::new(OpenPresignResponse {
            accepted: true,
            error_message: String::new(),
        }))
    }

    async fn pump_presign_session(
        &self,
        request: Request<PumpRequest>,
    ) -> Result<Response<PumpResponse>, Status> {
        let req = request.into_inner();
        let session_id = parse_session_id(req.session_id.as_ref().map(|s| s.bytes.as_slice()))?;

        let entry_arc = {
            let store = self.sessions.lock().await;
            store
                .get(&session_id)
                .ok_or_else(|| Status::not_found("unknown session_id"))?
        };
        let mut entry = entry_arc.lock().await;

        // Pull out the driver mutably; we replace the variant below
        // if the protocol returns.
        let (mut outbound, finished, replacement) = match &mut *entry {
            SessionEntry::PresignDriver {
                protocol,
                tweaked_pk,
                participants,
                me,
            } => {
                // Deliver inbound messages first.
                for msg in &req.inbound {
                    let from = Participant::from(msg.from_participant);
                    protocol.message(from, MessageData::from(msg.data.clone()));
                }

                // Drain to Wait or Return.
                let mut outbound = Vec::new();
                let mut maybe_output = None;
                loop {
                    match protocol.poke() {
                        Ok(Action::Wait) => break,
                        Ok(Action::SendMany(data)) => {
                            outbound.push(OutboundAction {
                                kind: ActionKind::SendMany as i32,
                                to_participant: 0,
                                data: data.into(),
                            });
                        }
                        Ok(Action::SendPrivate(to, data)) => {
                            outbound.push(OutboundAction {
                                kind: ActionKind::SendPrivate as i32,
                                to_participant: participant_to_u32(&to),
                                data: data.into(),
                            });
                        }
                        Ok(Action::Return(presign_output)) => {
                            maybe_output = Some(presign_output);
                            break;
                        }
                        Err(e) => {
                            return Ok(Response::new(PumpResponse {
                                outbound: Vec::new(),
                                finished: true,
                                error_message: format!("presign poke error: {e:?}"),
                            }));
                        }
                    }
                }

                let replacement = maybe_output.map(|presign_output| {
                    SessionEntry::PresignOutputStashed {
                        presign_output,
                        tweaked_pk: *tweaked_pk,
                        participants: participants.clone(),
                        me: *me,
                    }
                });
                let finished = replacement.is_some();
                (outbound, finished, replacement)
            }
            SessionEntry::PresignOutputStashed { .. } => {
                // Already finished — repeat-pump is idempotent.
                (Vec::new(), true, None)
            }
            other => {
                let phase = phase_label(other);
                return Err(Status::failed_precondition(format!(
                    "session is in phase {phase}, not Presigning"
                )));
            }
        };

        if let Some(new_entry) = replacement {
            *entry = new_entry;
        }

        // Drop the inner lock before returning.
        drop(entry);
        let _ = (&mut outbound,);
        Ok(Response::new(PumpResponse {
            outbound,
            finished,
            error_message: String::new(),
        }))
    }

    async fn open_sign_session(
        &self,
        request: Request<OpenSignRequest>,
    ) -> Result<Response<OpenSignResponse>, Status> {
        let req = request.into_inner();
        let session_id = parse_session_id(req.session_id.as_ref().map(|s| s.bytes.as_slice()))?;
        if req.msg_hash.len() != 32 {
            return Err(Status::invalid_argument("msg_hash must be 32 bytes"));
        }
        let msg_scalar = scalar_from_be_bytes(&req.msg_hash)
            .map_err(|e| Status::invalid_argument(format!("msg_hash: {e}")))?;
        let coordinator_tweaked_pk = decode_point(&req.tweaked_public_key)
            .map_err(|e| Status::invalid_argument(format!("tweaked_public_key: {e}")))?;

        let entry_arc = {
            let store = self.sessions.lock().await;
            store
                .get(&session_id)
                .ok_or_else(|| Status::not_found("unknown session_id"))?
        };
        let mut entry = entry_arc.lock().await;

        // Pull the stashed PresignOutput out of the entry and replace
        // with a SignDriver. We also confirm the coordinator's claimed
        // tweaked_pk matches what the operator computed — defensive
        // against a misconfigured coordinator. They MUST agree because
        // both sides ran the same SHA-256 over the same inputs.
        let new_entry = match std::mem::replace(
            &mut *entry,
            SessionEntry::Errored {
                message: "transient: replaced during open_sign".into(),
            },
        ) {
            SessionEntry::PresignOutputStashed {
                presign_output,
                tweaked_pk,
                participants,
                me,
            } => {
                if tweaked_pk != coordinator_tweaked_pk {
                    SessionEntry::Errored {
                        message: format!(
                            "tweaked_pk mismatch: operator computed one value, \
                             coordinator supplied another. tenant/path inputs disagree."
                        ),
                    }
                } else {
                    match build_sign_driver(&participants, me, tweaked_pk, presign_output, msg_scalar) {
                        Ok(driver) => SessionEntry::SignDriver {
                            protocol: driver,
                            tweaked_pk,
                        },
                        Err(e) => SessionEntry::Errored {
                            message: format!("sign init failed: {e:?}"),
                        },
                    }
                }
            }
            other => SessionEntry::Errored {
                message: format!(
                    "session must be in PresignOutputStashed to open sign; was in {}",
                    phase_label(&other)
                ),
            },
        };
        let is_error = matches!(&new_entry, SessionEntry::Errored { .. });
        let err_msg = match &new_entry {
            SessionEntry::Errored { message } => message.clone(),
            _ => String::new(),
        };
        *entry = new_entry;
        drop(entry);

        if is_error {
            return Ok(Response::new(OpenSignResponse {
                accepted: false,
                error_message: err_msg,
            }));
        }
        Ok(Response::new(OpenSignResponse {
            accepted: true,
            error_message: String::new(),
        }))
    }

    async fn pump_sign_session(
        &self,
        request: Request<PumpRequest>,
    ) -> Result<Response<PumpResponse>, Status> {
        let req = request.into_inner();
        let session_id = parse_session_id(req.session_id.as_ref().map(|s| s.bytes.as_slice()))?;
        let entry_arc = {
            let store = self.sessions.lock().await;
            store
                .get(&session_id)
                .ok_or_else(|| Status::not_found("unknown session_id"))?
        };
        let mut entry = entry_arc.lock().await;

        let (outbound, finished, replacement) = match &mut *entry {
            SessionEntry::SignDriver {
                protocol,
                tweaked_pk,
            } => {
                for msg in &req.inbound {
                    let from = Participant::from(msg.from_participant);
                    protocol.message(from, MessageData::from(msg.data.clone()));
                }

                let mut outbound = Vec::new();
                let mut maybe_output = None;
                loop {
                    match protocol.poke() {
                        Ok(Action::Wait) => break,
                        Ok(Action::SendMany(data)) => {
                            outbound.push(OutboundAction {
                                kind: ActionKind::SendMany as i32,
                                to_participant: 0,
                                data: data.into(),
                            });
                        }
                        Ok(Action::SendPrivate(to, data)) => {
                            outbound.push(OutboundAction {
                                kind: ActionKind::SendPrivate as i32,
                                to_participant: participant_to_u32(&to),
                                data: data.into(),
                            });
                        }
                        Ok(Action::Return(sig)) => {
                            maybe_output = Some(sig);
                            break;
                        }
                        Err(e) => {
                            return Ok(Response::new(PumpResponse {
                                outbound: Vec::new(),
                                finished: true,
                                error_message: format!("sign poke error: {e:?}"),
                            }));
                        }
                    }
                }

                let replacement = maybe_output.map(|sig| SessionEntry::SignedReady {
                    signature: sig,
                    tweaked_pk: *tweaked_pk,
                });
                let finished = replacement.is_some();
                (outbound, finished, replacement)
            }
            SessionEntry::SignedReady { .. } => (Vec::new(), true, None),
            other => {
                let phase = phase_label(other);
                return Err(Status::failed_precondition(format!(
                    "session is in phase {phase}, not Signing"
                )));
            }
        };

        if let Some(new_entry) = replacement {
            *entry = new_entry;
        }

        drop(entry);
        Ok(Response::new(PumpResponse {
            outbound,
            finished,
            error_message: String::new(),
        }))
    }

    async fn close_session(
        &self,
        _request: Request<CloseRequest>,
    ) -> Result<Response<CloseResponse>, Status> {
        // Lands in next commit (close + attestation).
        Err(Status::unimplemented(
            "close_session attestation handler lands next commit",
        ))
    }
}

fn phase_label(entry: &SessionEntry) -> &'static str {
    match entry {
        SessionEntry::PresignDriver { .. } => "PresignDriver",
        SessionEntry::PresignOutputStashed { .. } => "PresignOutputStashed",
        SessionEntry::SignDriver { .. } => "SignDriver",
        SessionEntry::SignedReady { .. } => "SignedReady",
        SessionEntry::Errored { .. } => "Errored",
    }
}

fn parse_session_id(opt: Option<&[u8]>) -> Result<SessionId, Status> {
    let bytes = opt.ok_or_else(|| Status::invalid_argument("session_id required"))?;
    if bytes.len() != 32 {
        return Err(Status::invalid_argument("session_id must be 32 bytes"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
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

fn participant_to_u32(p: &Participant) -> u32 {
    // cait-sith Participant wraps a u32 internally; the public API
    // doesn't expose a getter, so we round-trip through bytes.
    let bytes = p.bytes();
    u32::from_be_bytes(bytes)
}

