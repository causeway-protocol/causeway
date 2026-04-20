//! CoordinatorControl gRPC service — the CLI's hand into the daemon.
//!
//! The daemon exposes a single RPC, `RunSigningRound`, that takes a
//! signing tuple and returns the aggregated 64-byte BIP-340 Schnorr
//! signature plus per-operator attestations. The CLI then assembles
//! the on-chain `complete_signing` transaction.

use std::sync::Arc;

use causeway_frost_btc::frost;
use tonic::{Request, Response, Status};

use crate::orchestrator::{self, OrchestratorInputs};

pub mod proto {
    tonic::include_proto!("causeway.coordinator.v1");
}

use proto::coordinator_control_server::{CoordinatorControl, CoordinatorControlServer};
use proto::{
    OperatorAttestation, RunSigningRoundRequest, RunSigningRoundResponse,
};

/// Per-process state for the control plane.
pub struct ControlService {
    /// Operator gRPC endpoints, indexed 0..=6 (matches participating
    /// bitmask layout).
    pub operator_endpoints: [String; 7],
    /// Public key package for the active vault epoch — needed for
    /// FROST aggregation.
    pub public_key_package: Arc<frost::keys::PublicKeyPackage>,
    /// Tenant program id — feeds the per-(tenant, path) Causeway
    /// tweak. Loaded from `CAUSEWAY_TENANT_PROGRAM_ID_BS58` at boot.
    pub tenant_program_id: [u8; 32],
}

impl ControlService {
    pub fn new(
        operator_endpoints: [String; 7],
        public_key_package: Arc<frost::keys::PublicKeyPackage>,
        tenant_program_id: [u8; 32],
    ) -> Self {
        Self {
            operator_endpoints,
            public_key_package,
            tenant_program_id,
        }
    }

    pub fn into_server(self) -> CoordinatorControlServer<Self> {
        CoordinatorControlServer::new(self)
    }
}

#[tonic::async_trait]
impl CoordinatorControl for ControlService {
    async fn run_signing_round(
        &self,
        request: Request<RunSigningRoundRequest>,
    ) -> Result<Response<RunSigningRoundResponse>, Status> {
        let req = request.into_inner();
        let pda = arr32(&req.signing_request_pda, "signing_request_pda")?;
        let sighash = arr32(&req.sighash_to_sign, "sighash_to_sign")?;
        let path_hash = arr32(&req.derivation_path_hash, "derivation_path_hash")?;
        if req.attempt_index > u8::MAX as u32 {
            return Err(Status::invalid_argument("attempt_index out of range"));
        }
        let vault = arr32(&req.vault, "vault")?;
        let dest_hash = if req.destination_address_hash.is_empty() {
            [0u8; 32]
        } else {
            arr32(&req.destination_address_hash, "destination_address_hash")?
        };

        let bitmask_byte = req.participating_bitmask as u8;
        let participating = bitmask_to_bools(bitmask_byte);

        let inputs = OrchestratorInputs {
            signing_request_pda: &pda,
            sighash_to_sign: &sighash,
            derivation_path_canonical: &req.derivation_path_canonical,
            derivation_path_hash: &path_hash,
            attempt_index: req.attempt_index as u8,
            participating: &participating,
            asset: &req.asset,
            sighash_kind: req.sighash_kind as u8,
            endpoints: &self.operator_endpoints,
            public_key_package: self.public_key_package.as_ref(),
            tenant_program_id: &self.tenant_program_id,
            vault: &vault,
            is_rotation_drain: req.is_rotation_drain,
            destination_address_hash: &dest_hash,
            signature_format: req.signature_format as u8,
        };

        let outcome = match orchestrator::run_signing_round(inputs).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "signing round failed");
                return Ok(Response::new(RunSigningRoundResponse {
                    success: false,
                    round_id: Vec::new(),
                    final_signature: Vec::new(),
                    attestations: Vec::new(),
                    error_message: format!("{e:#}"),
                }));
            }
        };

        Ok(Response::new(RunSigningRoundResponse {
            success: true,
            round_id: outcome.round_id.to_vec(),
            final_signature: outcome.final_signature.to_vec(),
            attestations: outcome
                .attestations
                .into_iter()
                .map(|entry| OperatorAttestation {
                    participant_index: entry.participant_index as u32,
                    ed25519_signature: entry.attestation_signature.to_vec(),
                    identity_pubkey: entry.identity_pubkey.to_vec(),
                })
                .collect(),
            error_message: String::new(),
        }))
    }
}

fn bitmask_to_bools(byte: u8) -> [bool; 7] {
    let mut out = [false; 7];
    for i in 0..7 {
        out[i] = (byte & (1 << i)) != 0;
    }
    out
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
