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
    OperatorAttestation, OperatorEthAttestation, RunEthSigningRoundRequest,
    RunEthSigningRoundResponse, RunSigningRoundRequest, RunSigningRoundResponse,
};

use crate::ecdsa_orchestrator::{self, EcdsaOrchestratorInputs};

/// Per-process state for the control plane.
pub struct ControlService {
    /// Operator gRPC endpoints, indexed 0..=6 (matches participating
    /// bitmask layout).
    pub operator_endpoints: [String; 7],
    /// FROST public key package for the active BTC vault epoch.
    pub public_key_package: Arc<frost::keys::PublicKeyPackage>,
    /// Tenant program id — feeds the per-(tenant, path) Causeway
    /// tweak. Loaded from `CAUSEWAY_TENANT_PROGRAM_ID_BS58` at boot.
    pub tenant_program_id: [u8; 32],
    /// cait-sith ETH vault verifying key (compressed). Optional — the
    /// coordinator boots BTC-only when no ETH bootstrap is present.
    /// Used to compute the per-(tenant, path) tweaked ETH pubkey
    /// the operators verify against in OpenSignSession.
    pub eth_vault_pubkey: Option<[u8; 33]>,
}

impl ControlService {
    pub fn new(
        operator_endpoints: [String; 7],
        public_key_package: Arc<frost::keys::PublicKeyPackage>,
        tenant_program_id: [u8; 32],
        eth_vault_pubkey: Option<[u8; 33]>,
    ) -> Self {
        Self {
            operator_endpoints,
            public_key_package,
            tenant_program_id,
            eth_vault_pubkey,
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

    async fn run_eth_signing_round(
        &self,
        request: Request<RunEthSigningRoundRequest>,
    ) -> Result<Response<RunEthSigningRoundResponse>, Status> {
        let req = request.into_inner();

        let eth_vault_pubkey = self
            .eth_vault_pubkey
            .ok_or_else(|| Status::failed_precondition("ETH vault not initialised on this coordinator"))?;

        let pda = arr32(&req.signing_request_pda, "signing_request_pda")?;
        let msg_hash = arr32(&req.msg_hash, "msg_hash")?;
        let path_hash = arr32(&req.derivation_path_hash, "derivation_path_hash")?;
        let vault = arr32(&req.vault, "vault")?;
        let tenant_program_id = arr32(&req.tenant_program_id, "tenant_program_id")?;

        if req.attempt_index > u8::MAX as u32 {
            return Err(Status::invalid_argument("attempt_index out of range"));
        }
        let bitmask_byte = req.participating_bitmask as u8;

        // Compute the expected tweaked vault pubkey. Operator side
        // does the same math in build_presign_driver; mismatch in
        // OpenSignSession means the tenant or path inputs disagree
        // and the operator will reject — defensive double-check.
        let tweaked_pk = compute_tweaked_eth_pubkey(
            &eth_vault_pubkey,
            &tenant_program_id,
            &req.derivation_path_canonical,
        )
        .map_err(|e| Status::internal(format!("eth tweak compute: {e}")))?;

        // Use the SigningRequest PDA as the session id — globally
        // unique per signing flow and deterministic from on-chain
        // state.
        let session_id = pda;

        let inputs = EcdsaOrchestratorInputs {
            session_id,
            vault: &vault,
            tenant_program_id: &tenant_program_id,
            derivation_path_canonical: &req.derivation_path_canonical,
            epoch: req.epoch,
            attempt_index: req.attempt_index as u8,
            participating_bitmask: bitmask_byte,
            msg_hash: &msg_hash,
            endpoints: &self.operator_endpoints,
            tweaked_pubkey_compressed: &tweaked_pk,
        };

        let outcome = match ecdsa_orchestrator::run_ecdsa_signing_round(inputs).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "eth signing round failed");
                return Ok(Response::new(RunEthSigningRoundResponse {
                    success: false,
                    round_id: Vec::new(),
                    signature_r: Vec::new(),
                    signature_s: Vec::new(),
                    recovery_byte: 0,
                    tweaked_pubkey_compressed: Vec::new(),
                    attestations: Vec::new(),
                    error_message: format!("{e:#}"),
                }));
            }
        };

        // Recovery byte: attempt v=0 then v=1, return whichever
        // recovers the tweaked pubkey. The actual byte is computed
        // by the verification trial in a follow-up commit; for now,
        // pass through whatever the operators agreed on (close
        // session passed recovery_byte=0 which the operators echoed
        // into the I4 attestation).
        let recovery_byte = compute_recovery_byte(&tweaked_pk, &msg_hash, &outcome.signature_r, &outcome.signature_s)
            .unwrap_or(0);

        Ok(Response::new(RunEthSigningRoundResponse {
            success: true,
            round_id: outcome.session_id.to_vec(),
            signature_r: outcome.signature_r.to_vec(),
            signature_s: outcome.signature_s.to_vec(),
            recovery_byte: recovery_byte as u32,
            tweaked_pubkey_compressed: tweaked_pk.to_vec(),
            attestations: outcome
                .attestations
                .into_iter()
                .map(|att| OperatorEthAttestation {
                    participant_index: att.participant_index,
                    ed25519_signature: att.attestation_signature.to_vec(),
                    identity_pubkey: att.identity_pubkey.to_vec(),
                    eth_address: att.eth_address.to_vec(),
                })
                .collect(),
            error_message: String::new(),
        }))
    }
}

/// Apply the Causeway ETH tweak to a 33-byte compressed vault pubkey
/// and return the tweaked compressed pubkey.
fn compute_tweaked_eth_pubkey(
    vault_pubkey: &[u8; 33],
    tenant_program_id: &[u8; 32],
    derivation_path_canonical: &[u8],
) -> Result<[u8; 33], String> {
    use k256::elliptic_curve::scalar::FromUintUnchecked;
    use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
    use k256::{EncodedPoint, ProjectivePoint, PublicKey, Scalar, U256};
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"causeway:tweak:v1");
    hasher.update([1u8]); // AssetId::Eth
    hasher.update(tenant_program_id);
    hasher.update(derivation_path_canonical);
    let tweak_bytes = hasher.finalize();
    let tweak = Scalar::from_uint_unchecked(U256::from_be_slice(&tweak_bytes));

    let encoded = EncodedPoint::from_bytes(vault_pubkey).map_err(|e| format!("decode vault pk: {e}"))?;
    let pk: PublicKey = PublicKey::from_encoded_point(&encoded)
        .into_option()
        .ok_or_else(|| "invalid vault pk".to_string())?;
    let tweaked = (ProjectivePoint::from(pk) + ProjectivePoint::GENERATOR * tweak).to_affine();
    let out_encoded = tweaked.to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(out_encoded.as_bytes());
    Ok(out)
}

/// Compute the recovery byte (0 or 1) by trying both candidates.
/// Returns Some when one of them recovers the expected tweaked pk.
fn compute_recovery_byte(
    tweaked_pk: &[u8; 33],
    msg_hash: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
) -> Option<u8> {
    use ecdsa::Signature;
    use ecdsa::RecoveryId;
    use k256::ecdsa::VerifyingKey;
    use k256::elliptic_curve::scalar::FromUintUnchecked;
    use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
    use k256::{EncodedPoint, PublicKey, Scalar, Secp256k1, U256};

    let r_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(r));
    let s_scalar = Scalar::from_uint_unchecked(U256::from_be_slice(s));
    let signature: Signature<Secp256k1> = Signature::from_scalars(r_scalar, s_scalar).ok()?;

    let expected_encoded = EncodedPoint::from_bytes(tweaked_pk).ok()?;
    let expected_pk: PublicKey = PublicKey::from_encoded_point(&expected_encoded).into_option()?;
    let expected_uncompressed = expected_pk.to_encoded_point(false);

    for v in 0u8..=1 {
        let recovery_id = RecoveryId::from_byte(v)?;
        if let Ok(recovered) = VerifyingKey::recover_from_prehash(msg_hash, &signature, recovery_id) {
            let recovered_uncompressed = recovered.to_encoded_point(false);
            if recovered_uncompressed.as_bytes() == expected_uncompressed.as_bytes() {
                return Some(v);
            }
        }
    }
    None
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
