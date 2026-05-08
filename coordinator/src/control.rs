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
    OperatorAttestation, OperatorEcdsaAttestation, RunEcdsaSigningRoundRequest,
    RunEcdsaSigningRoundResponse, RunSigningRoundRequest, RunSigningRoundResponse,
};

use crate::ecdsa_orchestrator::{self, EcdsaOrchestratorInputs};
use crate::ecdsa_recovery::compute_recovery_byte;
use crate::sapling::state::SaplingRuntimeState;
use crate::sapling::spend::{build_threshold_signed_sapling_spend, ShieldedSpendInputs};

use proto::{BuildAndSignSaplingSpendRequest, BuildAndSignSaplingSpendResponse};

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
    /// cait-sith ZEC-T vault verifying key (compressed). Optional —
    /// loaded only when the operator has been bootstrapped with ZEC
    /// shares. Same role as `eth_vault_pubkey` but for asset=2.
    pub zec_vault_pubkey: Option<[u8; 33]>,
    /// Sapling runtime: vault FVK + sapling FROST PublicKeyPackage +
    /// scanner + prover. Optional — coordinator boots fine without
    /// shielded support if the bootstrap files aren't present.
    pub sapling: Option<Arc<SaplingRuntimeState>>,
}

impl ControlService {
    pub fn new(
        operator_endpoints: [String; 7],
        public_key_package: Arc<frost::keys::PublicKeyPackage>,
        tenant_program_id: [u8; 32],
        eth_vault_pubkey: Option<[u8; 33]>,
        zec_vault_pubkey: Option<[u8; 33]>,
        sapling: Option<Arc<SaplingRuntimeState>>,
    ) -> Self {
        Self {
            operator_endpoints,
            public_key_package,
            tenant_program_id,
            eth_vault_pubkey,
            zec_vault_pubkey,
            sapling,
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

    async fn run_ecdsa_signing_round(
        &self,
        request: Request<RunEcdsaSigningRoundRequest>,
    ) -> Result<Response<RunEcdsaSigningRoundResponse>, Status> {
        let req = request.into_inner();

        // Route to the right vault threshold pubkey by asset byte.
        // 1=Eth, 2=ZecT — anything else is rejected.
        let asset_byte = match req.asset {
            1 => 1u8,
            2 => 2u8,
            other => {
                return Err(Status::invalid_argument(format!(
                    "asset must be 1 (Eth) or 2 (ZecT), got {other}"
                )));
            }
        };
        let vault_pubkey = match asset_byte {
            1 => self
                .eth_vault_pubkey
                .ok_or_else(|| Status::failed_precondition("ETH vault not initialised on this coordinator"))?,
            2 => self
                .zec_vault_pubkey
                .ok_or_else(|| Status::failed_precondition("ZEC vault not initialised on this coordinator"))?,
            _ => unreachable!(),
        };

        let pda = arr32(&req.signing_request_pda, "signing_request_pda")?;
        let msg_hash = arr32(&req.msg_hash, "msg_hash")?;
        let path_hash = arr32(&req.derivation_path_hash, "derivation_path_hash")?;
        let vault = arr32(&req.vault, "vault")?;
        let tenant_program_id = arr32(&req.tenant_program_id, "tenant_program_id")?;
        let tenant_authority_pda = arr32(&req.tenant_authority_pda, "tenant_authority_pda")?;

        if req.attempt_index > u8::MAX as u32 {
            return Err(Status::invalid_argument("attempt_index out of range"));
        }
        let bitmask_byte = req.participating_bitmask as u8;

        // Compute the expected tweaked vault pubkey. Operator side
        // does the same math in build_presign_driver; mismatch in
        // OpenSignSession means the tenant or path inputs disagree
        // and the operator will reject — defensive double-check.
        let tweaked_pk = compute_tweaked_ecdsa_pubkey(
            asset_byte,
            &vault_pubkey,
            &tenant_program_id,
            &req.derivation_path_canonical,
        )
        .map_err(|e| Status::internal(format!("ecdsa tweak compute: {e}")))?;

        // Use the SigningRequest PDA as the session id — globally
        // unique per signing flow and deterministic from on-chain
        // state.
        let session_id = pda;

        let _ = tenant_authority_pda; // unused; on-chain `signing_request.tenant` is tenant_program_id
        let inputs = EcdsaOrchestratorInputs {
            session_id,
            asset: asset_byte,
            vault: &vault,
            tenant_program_id: &tenant_program_id,
            derivation_path_canonical: &req.derivation_path_canonical,
            epoch: req.epoch,
            attempt_index: req.attempt_index as u8,
            participating_bitmask: bitmask_byte,
            msg_hash: &msg_hash,
            endpoints: &self.operator_endpoints,
            tweaked_pubkey_compressed: &tweaked_pk,
            signing_request_pda: &pda,
            // I4 payload uses `signing_request.tenant` which is the
            // tenant_program ID (see programs/causeway/src/instructions/
            // request_signing.rs: `tenant: ctx.accounts.tenant_program.key()`).
            // The proto field is named `tenant_authority_pda` for
            // historical reasons but carries tenant_program_id.
            tenant_authority_pda: &tenant_program_id,
            derivation_path_hash: &path_hash,
            sighash_to_sign: &msg_hash,
        };

        let outcome = match ecdsa_orchestrator::run_ecdsa_signing_round(inputs).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(asset = asset_byte, error = %e, "ecdsa signing round failed");
                return Ok(Response::new(RunEcdsaSigningRoundResponse {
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
        // recovers the tweaked pubkey. Meaningful for ETH (where the
        // CLI assembles a recoverable r∥s∥v); for ZEC DER it's
        // unused but we still compute + return for protocol
        // uniformity. Operators sign the I4 attestation locally with
        // the same recovery byte (see operator's
        // `compute_recovery_byte_locally`), so the value here is
        // always consistent across operators.
        let recovery_byte = compute_recovery_byte(
            &tweaked_pk,
            &msg_hash,
            &outcome.signature_r,
            &outcome.signature_s,
        )
        .unwrap_or(0);

        Ok(Response::new(RunEcdsaSigningRoundResponse {
            success: true,
            round_id: outcome.session_id.to_vec(),
            signature_r: outcome.signature_r.to_vec(),
            signature_s: outcome.signature_s.to_vec(),
            recovery_byte: recovery_byte as u32,
            tweaked_pubkey_compressed: tweaked_pk.to_vec(),
            attestations: outcome
                .attestations
                .into_iter()
                .map(|att| OperatorEcdsaAttestation {
                    participant_index: att.participant_index,
                    ed25519_signature: att.attestation_signature.to_vec(),
                    identity_pubkey: att.identity_pubkey.to_vec(),
                    eth_address: att.eth_address.to_vec(),
                })
                .collect(),
            error_message: String::new(),
        }))
    }

    async fn build_and_sign_sapling_spend(
        &self,
        request: Request<BuildAndSignSaplingSpendRequest>,
    ) -> Result<Response<BuildAndSignSaplingSpendResponse>, Status> {
        let req = request.into_inner();
        let sapling = self
            .sapling
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("sapling runtime not initialised on this coordinator"))?
            .clone();

        if req.recipient_payment_address_raw.len() != 43 {
            return Err(Status::invalid_argument(
                "recipient_payment_address_raw must be 43 bytes",
            ));
        }
        let mut recipient_raw = [0u8; 43];
        recipient_raw.copy_from_slice(&req.recipient_payment_address_raw);
        let recipient = sapling_crypto::PaymentAddress::from_bytes(&recipient_raw)
            .ok_or_else(|| Status::invalid_argument("recipient_payment_address_raw rejected by sapling-crypto"))?;

        // Pick a note: prefer the one matching `note_position` if set,
        // otherwise the largest unspent ≥ amount + fee.
        let needed = req
            .amount_zat
            .checked_add(req.fee_zat)
            .ok_or_else(|| Status::invalid_argument("amount + fee overflow"))?;
        let pick = sapling.scanner.pick_note_for_spend(needed).await.ok_or_else(|| {
            Status::failed_precondition(format!(
                "no unspent note ≥ {} zat available",
                needed
            ))
        })?;
        let (note, _position, merkle_path, anchor_height, anchor_root) = pick;

        let anchor = sapling_crypto::Anchor::from_bytes(anchor_root)
            .into_option()
            .ok_or_else(|| Status::internal("anchor root not a valid bls12_381 scalar"))?;

        let inputs = ShieldedSpendInputs {
            vault_fvk: sapling.vault_fvk.clone(),
            vault_payment_address: sapling.vault_payment_address.clone(),
            note,
            merkle_path,
            anchor,
            recipient,
            amount_zat: req.amount_zat,
            fee_zat: req.fee_zat,
            nsk_bytes: sapling.nsk_bytes,
            pubkey_package: &sapling.pubkey_package,
            operator_endpoints: &self.operator_endpoints,
            anchor_height: anchor_height as u32,
            branch_id: zcash_protocol::consensus::BranchId::Nu6,
        };
        let outcome = match build_threshold_signed_sapling_spend(sapling.prover.clone(), inputs).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "sapling spend build/sign failed");
                return Ok(Response::new(BuildAndSignSaplingSpendResponse {
                    success: false,
                    raw_tx: Vec::new(),
                    sighash: Vec::new(),
                    txid: Vec::new(),
                    error_message: format!("{e:#}"),
                }));
            }
        };

        // Compute txid by parsing the raw tx (zcash_primitives Transaction has txid()).
        let txid = match zcash_primitives::transaction::Transaction::read(
            &outcome.raw_tx[..],
            zcash_protocol::consensus::BranchId::Nu6,
        ) {
            Ok(tx) => tx.txid().as_ref().to_vec(),
            Err(e) => {
                tracing::warn!(error = %e, "could not re-parse signed tx for txid");
                Vec::new()
            }
        };

        Ok(Response::new(BuildAndSignSaplingSpendResponse {
            success: true,
            raw_tx: outcome.raw_tx,
            sighash: outcome.sighash.to_vec(),
            txid,
            error_message: String::new(),
        }))
    }
}

/// Apply the Causeway tweak to a 33-byte compressed vault pubkey and
/// return the tweaked compressed pubkey. `asset_byte` parameterizes
/// the tweak hash (1=Eth, 2=ZecT) so ETH and ZEC vaults derive
/// distinct addresses even from the same threshold pubkey + tenant +
/// path.
fn compute_tweaked_ecdsa_pubkey(
    asset_byte: u8,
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
    hasher.update([asset_byte]);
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
