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

use crate::attestation::AttestationInputs;
use super::attestation::{
    eth_address_from_secret, pack_eth_signature_blob, pack_zec_signature_blob_from_rs,
    sign_eth_attestation,
};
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
    /// Per-asset state, keyed by Causeway AssetId byte (1=Eth, 2=ZecT).
    /// Each asset has its own DKG output (private share + identity
    /// secret), so they live in separate `EcdsaState`s and bootstrap
    /// independently. `OpenPresignSession` carries the asset byte so
    /// the service routes to the right state.
    pub states: std::collections::HashMap<u8, Arc<EcdsaState>>,
    pub sessions: Arc<Mutex<EcdsaSessionStore>>,
}

impl OperatorEcdsaService {
    /// Construct with one or more per-asset states. At least one
    /// state must be present; use `add_state` to register additional
    /// assets after construction.
    pub fn new(asset_byte: u8, state: Arc<EcdsaState>) -> Self {
        let mut states = std::collections::HashMap::new();
        states.insert(asset_byte, state);
        Self {
            states,
            sessions: Arc::new(Mutex::new(EcdsaSessionStore::new())),
        }
    }

    pub fn add_state(&mut self, asset_byte: u8, state: Arc<EcdsaState>) {
        self.states.insert(asset_byte, state);
    }

    pub fn into_server(self) -> OperatorEcdsaServer<Self> {
        OperatorEcdsaServer::new(self)
    }

    fn state_for(&self, asset_byte: u8) -> Result<&Arc<EcdsaState>, Status> {
        self.states.get(&asset_byte).ok_or_else(|| {
            Status::failed_precondition(format!(
                "operator has no ECDSA state for asset byte {asset_byte} (not bootstrapped)"
            ))
        })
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

        // Default to ETH (asset=1) when the field is absent (zero) so
        // existing clients that haven't been recompiled against the
        // new proto keep working. Existing ETH e2e tests cover the
        // zero-default path.
        let asset_byte = if req.asset == 0 { 1u8 } else { req.asset as u8 };
        let state = self.state_for(asset_byte)?;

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
        let me = Participant::from(state.participant_index as u32);
        if !participants.contains(&me) {
            return Err(Status::failed_precondition(
                "this operator's participant index not in the supplied list",
            ));
        }
        let threshold = participants.len();

        let (driver, tweaked_pk) = build_presign_driver(
            &state.key_package,
            asset_byte,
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
            asset_byte,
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
                asset_byte,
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
                        asset_byte: *asset_byte,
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
                asset_byte,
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
                            asset_byte,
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
                asset_byte,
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
                    asset_byte: *asset_byte,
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
        request: Request<CloseRequest>,
    ) -> Result<Response<CloseResponse>, Status> {
        let req = request.into_inner();
        let session_id = parse_session_id(req.session_id.as_ref().map(|s| s.bytes.as_slice()))?;
        if req.round_id.len() != 32 {
            return Err(Status::invalid_argument("round_id must be 32 bytes"));
        }
        let mut round_id = [0u8; 32];
        round_id.copy_from_slice(&req.round_id);
        if req.recovery_byte > 1 {
            return Err(Status::invalid_argument(
                "recovery_byte must be 0 or 1 for EthEcdsa65",
            ));
        }
        let bitmask_byte = req.participating_bitmask as u8;

        // I4 payload-binding fields. Without these the operator would
        // sign over zero placeholders; the precompile then recovers a
        // pubkey from (sig, real_payload_hash) that doesn't match this
        // operator's address → InvalidSignature.
        let signing_request_pda = arr32(&req.signing_request_pda, "signing_request_pda")?;
        let vault_pda = arr32(&req.vault_pda, "vault_pda")?;
        let tenant_authority_pda = arr32(&req.tenant_authority_pda, "tenant_authority_pda")?;
        let derivation_path_hash = arr32(&req.derivation_path_hash, "derivation_path_hash")?;
        let sighash_to_sign = arr32(&req.sighash_to_sign, "sighash_to_sign")?;

        // Drain the SignedReady entry. The session is removed from
        // the store as part of close — repeat-close returns NotFound.
        let entry_arc = {
            let mut store = self.sessions.lock().await;
            store
                .remove(&session_id)
                .ok_or_else(|| Status::not_found("unknown session_id"))?
        };
        let entry = entry_arc.lock().await;

        let (signature, tweaked_pk, asset_byte) = match &*entry {
            SessionEntry::SignedReady {
                signature,
                tweaked_pk,
                asset_byte,
            } => (signature.clone(), *tweaked_pk, *asset_byte),
            SessionEntry::Errored { message } => {
                return Ok(Response::new(CloseResponse {
                    accepted: false,
                    signature_r: Vec::new(),
                    signature_s: Vec::new(),
                    operator_attestation: Vec::new(),
                    operator_identity_pubkey: Vec::new(),
                    operator_eth_address: Vec::new(),
                    error_message: message.clone(),
                }));
            }
            other => {
                return Err(Status::failed_precondition(format!(
                    "session is in phase {}, not SignedReady",
                    phase_label(other)
                )));
            }
        };
        drop(entry);

        // Look up the per-asset state stashed at session-open time.
        // Coordinator's CloseRequest doesn't carry the asset byte
        // (legacy proto); we rely on the session entry to remember.
        let state = self.state_for(asset_byte)?;

        // Pull the (r, s) bytes out of cait-sith's FullSignature.
        let r_bytes: [u8; 32] = {
            use k256::elliptic_curve::point::AffineCoordinates;
            let bytes = signature.big_r.x();
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            out
        };
        let s_bytes: [u8; 32] = {
            let bytes: [u8; 32] = signature.s.to_bytes().into();
            bytes
        };

        // Compute the real recovery byte locally rather than trusting
        // `req.recovery_byte` — operators have all the inputs (r, s,
        // msg_hash, expected tweaked pk) and so does the coordinator,
        // but doing it here means the I4 payload the operator signs
        // contains the SAME v the on-chain handler will see in the
        // CompletedSignature blob (which the CLI submits via
        // CompleteSigningArgs.signature_blob). Otherwise we'd need a
        // two-pass close protocol.
        let recovery_byte = compute_recovery_byte_locally(
            &tweaked_pk,
            &sighash_to_sign,
            &r_bytes,
            &s_bytes,
        )
        .ok_or_else(|| {
            Status::internal("could not compute recovery byte from (r,s,msg_hash,pk)")
        })?;
        let _ = req.recovery_byte; // intentionally ignored

        // Build the FULL I4 payload binding the asset-specific
        // signature_blob plus the request's vault/tenant/path/sighash.
        // The secp256k1 precompile recovers a pubkey from
        // (sig, keccak(payload_hash)) — if ANY of these inputs differ
        // from what the on-chain handler recomputes, the recovered
        // address won't match this operator's address → the precompile
        // bounces with InvalidSignature.
        //
        // For ZEC the on-chain blob is the DER aggregate (70-72 bytes
        // after low-S normalization); for ETH it's the 65-byte
        // recoverable form. Different bytes → different payload_hash
        // for the SAME (r, s, v), which is fine because the on-chain
        // side computes its payload_hash with the matching format.
        let (sig_blob, sig_len) = match asset_byte {
            1 => pack_eth_signature_blob(&r_bytes, &s_bytes, recovery_byte),
            2 => pack_zec_signature_blob_from_rs(&r_bytes, &s_bytes)
                .map_err(|e| Status::internal(format!("zec sig pack: {e}")))?,
            _ => unreachable!("asset_byte validated earlier"),
        };

        let zeros32 = [0u8; 32];
        let participating = bitmask_to_bools(bitmask_byte);
        // SighashKind: 3=EthEip1559 (asset 1), 4=ZecTransparentZip244
        // (asset 2). The on-chain handler reads
        // `signing_request.sighash_kind` from the SigningRequest stored
        // at I3 time and feeds the same byte into compute_payload_hash;
        // any drift here breaks the precompile sysvar walk.
        let sighash_kind: u8 = match asset_byte {
            1 => 3, // SighashKind::EthEip1559
            2 => 4, // SighashKind::ZecTransparentZip244
            other => return Err(Status::internal(format!("unknown asset {other} in session"))),
        };
        let inputs = AttestationInputs {
            signing_request_pda: &signing_request_pda,
            vault: &vault_pda,
            tenant: &tenant_authority_pda,
            derivation_path_hash: &derivation_path_hash,
            sighash_kind,
            sighash_to_sign: &sighash_to_sign,
            // SignatureFormat: per-operator attestations always carry
            // the SAME byte the on-chain CompletedSignature stores.
            // ETH = EcdsaRecoverable65 (=2), ZEC = EcdsaDer (=1).
            signature_format: match asset_byte {
                1 => 2,
                2 => 1,
                _ => unreachable!(),
            },
            attempt_index: req.attempt_index as u8,
            participating: &participating,
            round_id: &round_id,
            is_rotation_drain: false,
            destination_address_hash: &zeros32,
            signature_blob: &sig_blob[..sig_len as usize],
        };
        // Sign with the per-asset secp256k1 identity. Operators bootstrap
        // ETH and ZEC identities separately on disk so each asset's
        // operator-set can rotate independently; the routing happens in
        // `state_for`.
        let eth_attestation = sign_eth_attestation(&state.eth_identity_secret, &inputs);
        let eth_address = eth_address_from_secret(&state.eth_identity_secret);
        let identity_pubkey = ed25519_dalek::VerifyingKey::from(state.identity.as_ref())
            .to_bytes()
            .to_vec();

        Ok(Response::new(CloseResponse {
            accepted: true,
            signature_r: r_bytes.to_vec(),
            signature_s: s_bytes.to_vec(),
            operator_attestation: eth_attestation.to_vec(),
            operator_identity_pubkey: identity_pubkey,
            operator_eth_address: eth_address.to_vec(),
            error_message: String::new(),
        }))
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

fn bitmask_to_bools(byte: u8) -> [bool; 7] {
    let mut out = [false; 7];
    for i in 0..7 {
        out[i] = (byte & (1 << i)) != 0;
    }
    out
}

fn participant_to_u32(p: &Participant) -> u32 {
    // cait-sith Participant wraps a u32 internally; the public API
    // doesn't expose a getter, so we round-trip through bytes.
    let bytes = p.bytes();
    u32::from_be_bytes(bytes)
}

/// Try both candidate recovery bytes and return the one that
/// recovers the operator's expected `tweaked_pk` from the (r, s)
/// signature over `msg_hash`. Mirror of
/// `coordinator::ecdsa_recovery::compute_recovery_byte` — duplicated
/// here so the operator computes v locally and signs the I4
/// attestation over the same v the on-chain handler will see (avoids
/// a two-pass close protocol).
fn compute_recovery_byte_locally(
    tweaked_pk: &k256::AffinePoint,
    msg_hash: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
) -> Option<u8> {
    use ecdsa::{RecoveryId, Signature};
    use k256::ecdsa::VerifyingKey;
    use k256::elliptic_curve::scalar::FromUintUnchecked;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use k256::{Scalar, Secp256k1, U256};

    let r_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(r));
    let s_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(s));
    let signature: Signature<Secp256k1> = Signature::from_scalars(r_scalar, s_scalar).ok()?;

    let expected_uncompressed = tweaked_pk.to_encoded_point(false);

    for v in 0u8..=1 {
        let recovery_id = RecoveryId::from_byte(v)?;
        if let Ok(recovered) =
            VerifyingKey::recover_from_prehash(msg_hash, &signature, recovery_id)
        {
            let recovered_uncompressed = recovered.to_encoded_point(false);
            if recovered_uncompressed.as_bytes() == expected_uncompressed.as_bytes() {
                return Some(v);
            }
        }
    }
    None
}

