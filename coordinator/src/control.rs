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
use crate::sapling::session::{SaplingSession, SessionCache, SessionId};
use crate::sapling::spend::{
    build_threshold_signed_sapling_spend, prepare_sapling_spend, run_signing_round_for_session,
    PrepareSpendInputs, SessionRunInputs, ShieldedSpendInputs,
};
use crate::sapling::state::SaplingRuntimeState;

use crate::orchard::session::{OrchardSessionCache, OrchardSessionId};
use crate::orchard::spend::{
    prepare_orchard_spend, run_signing_round_for_session as run_orchard_signing_round_for_session,
    OrchardSessionRunInputs, PrepareOrchardSpendInputs,
};
use crate::orchard::state::OrchardRuntimeState;

use proto::{
    BroadcastOrchardTxRequest, BroadcastOrchardTxResponse, BroadcastSaplingTxRequest,
    BroadcastSaplingTxResponse, BuildAndSignSaplingSpendRequest,
    BuildAndSignSaplingSpendResponse, GetOrchardVaultAddressRequest,
    GetOrchardVaultAddressResponse, GetSaplingVaultAddressRequest,
    GetSaplingVaultAddressResponse, GetUserOrchardAddressRequest,
    GetUserOrchardAddressResponse, GetUserOrchardBalanceRequest, GetUserOrchardBalanceResponse,
    GetUserSaplingAddressRequest, GetUserSaplingAddressResponse,
    GetUserSaplingBalanceRequest, GetUserSaplingBalanceResponse, PrepareOrchardSpendResponse,
    PrepareSaplingSpendRequest, PrepareSaplingSpendResponse, PrepareUserOrchardSpendRequest,
    PrepareUserSaplingSpendRequest, RunOrchardSigningRoundRequest,
    RunOrchardSigningRoundResponse, RunSaplingSigningRoundRequest,
    RunSaplingSigningRoundResponse,
};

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
    /// In-memory cache of prepared Sapling spend sessions (the
    /// two-phase `PrepareSaplingSpend` → on-chain initiate →
    /// `RunSaplingSigningRound` flow). Stays Default-empty when
    /// `sapling` is None.
    pub sapling_sessions: SessionCache,
    /// Orchard runtime: vault FVK + orchard FROST PublicKeyPackage +
    /// scanner + Halo 2 prover. Optional — coordinator boots fine
    /// without shielded-orchard support if the bootstrap files
    /// aren't present.
    pub orchard: Option<Arc<OrchardRuntimeState>>,
    /// Orchard prepare→run session cache. Stays empty when
    /// `orchard` is None.
    pub orchard_sessions: OrchardSessionCache,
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
        Self::with_orchard(
            operator_endpoints,
            public_key_package,
            tenant_program_id,
            eth_vault_pubkey,
            zec_vault_pubkey,
            sapling,
            None,
        )
    }

    /// Build a coordinator that supports both sapling AND orchard.
    /// Either runtime may be None — coordinator boots fine without.
    pub fn with_orchard(
        operator_endpoints: [String; 7],
        public_key_package: Arc<frost::keys::PublicKeyPackage>,
        tenant_program_id: [u8; 32],
        eth_vault_pubkey: Option<[u8; 33]>,
        zec_vault_pubkey: Option<[u8; 33]>,
        sapling: Option<Arc<SaplingRuntimeState>>,
        orchard: Option<Arc<OrchardRuntimeState>>,
    ) -> Self {
        Self {
            operator_endpoints,
            public_key_package,
            tenant_program_id,
            eth_vault_pubkey,
            zec_vault_pubkey,
            sapling,
            sapling_sessions: SessionCache::new(),
            orchard,
            orchard_sessions: OrchardSessionCache::new(),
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
            branch_id: zcash_protocol::consensus::BranchId::Nu6_1,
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
            zcash_protocol::consensus::BranchId::Nu6_1,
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

    async fn prepare_sapling_spend(
        &self,
        request: Request<PrepareSaplingSpendRequest>,
    ) -> Result<Response<PrepareSaplingSpendResponse>, Status> {
        let req = request.into_inner();
        let sapling = self
            .sapling
            .as_ref()
            .ok_or_else(|| {
                Status::failed_precondition("sapling runtime not initialised on this coordinator")
            })?
            .clone();
        let vault = arr32(&req.vault, "vault")?;
        let path_hash = arr32(&req.derivation_path_hash, "derivation_path_hash")?;
        if req.recipient_payment_address_raw.len() != 43 {
            return Err(Status::invalid_argument(
                "recipient_payment_address_raw must be 43 bytes",
            ));
        }
        let mut recipient_raw = [0u8; 43];
        recipient_raw.copy_from_slice(&req.recipient_payment_address_raw);
        let recipient = sapling_crypto::PaymentAddress::from_bytes(&recipient_raw)
            .ok_or_else(|| {
                Status::invalid_argument(
                    "recipient_payment_address_raw rejected by sapling-crypto",
                )
            })?;

        let needed = req
            .amount_zat
            .checked_add(req.fee_zat)
            .ok_or_else(|| Status::invalid_argument("amount + fee overflow"))?;
        let pick = sapling
            .scanner
            .pick_note_for_spend(needed)
            .await
            .ok_or_else(|| {
                Status::failed_precondition(format!(
                    "no unspent note ≥ {} zat available",
                    needed
                ))
            })?;
        let (note, _position, merkle_path, anchor_height, anchor_root) = pick;
        let anchor = sapling_crypto::Anchor::from_bytes(anchor_root)
            .into_option()
            .ok_or_else(|| Status::internal("anchor root not a valid bls12_381 scalar"))?;

        let inputs = PrepareSpendInputs {
            vault_fvk: sapling.vault_fvk.clone(),
            vault_payment_address: sapling.vault_payment_address.clone(),
            note,
            merkle_path,
            anchor,
            recipient,
            amount_zat: req.amount_zat,
            fee_zat: req.fee_zat,
            nsk_bytes: sapling.nsk_bytes,
            anchor_height: anchor_height as u32,
            branch_id: zcash_protocol::consensus::BranchId::Nu6_1,
            vault_pda: vault,
            derivation_path_hash: path_hash,
        };
        let session = match prepare_sapling_spend(sapling.prover.clone(), inputs).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "sapling prepare failed");
                return Ok(Response::new(PrepareSaplingSpendResponse {
                    success: false,
                    sighash_to_sign: Vec::new(),
                    session_id: Vec::new(),
                    anchor_height: 0,
                    error_message: format!("{e:#}"),
                }));
            }
        };
        let sighash = session.sighash_bytes;
        let anchor_height_out = session.anchor_height;
        let mut rng = rand::rngs::OsRng;
        let id = self.sapling_sessions.insert(&mut rng, session).await;
        Ok(Response::new(PrepareSaplingSpendResponse {
            success: true,
            sighash_to_sign: sighash.to_vec(),
            session_id: id.0.to_vec(),
            anchor_height: anchor_height_out,
            error_message: String::new(),
        }))
    }

    async fn run_sapling_signing_round(
        &self,
        request: Request<RunSaplingSigningRoundRequest>,
    ) -> Result<Response<RunSaplingSigningRoundResponse>, Status> {
        let req = request.into_inner();
        let sapling = self
            .sapling
            .as_ref()
            .ok_or_else(|| {
                Status::failed_precondition("sapling runtime not initialised on this coordinator")
            })?
            .clone();
        if req.session_id.len() != 16 {
            return Err(Status::invalid_argument("session_id must be 16 bytes"));
        }
        let mut sid_bytes = [0u8; 16];
        sid_bytes.copy_from_slice(&req.session_id);
        let session_id = SessionId(sid_bytes);
        let signing_request_pda = arr32(&req.signing_request_pda, "signing_request_pda")?;
        let vault = arr32(&req.vault, "vault")?;
        let path_hash = arr32(&req.derivation_path_hash, "derivation_path_hash")?;

        let session: SaplingSession = self
            .sapling_sessions
            .take(session_id)
            .await
            .ok_or_else(|| Status::failed_precondition("session_id unknown or expired"))?;
        if session.vault != vault {
            return Err(Status::failed_precondition(
                "vault does not match prepared session",
            ));
        }
        if session.derivation_path_hash != path_hash {
            return Err(Status::failed_precondition(
                "derivation_path_hash does not match prepared session",
            ));
        }

        let bitmask = req.participating_bitmask as u8;
        let participating = bitmask_to_bools(bitmask);
        let attempt_index = req.attempt_index as u8;
        let sighash_bytes = session.sighash_bytes;
        // Canonical round_id per spec — also used as the operator-side
        // FROST session key. The on-chain `complete_signing` validates
        // this exact tuple, so the round-id formula MUST match
        // `causeway::derivation_path::compute_round_id`.
        let round_id = crate::dispatch::compute_round_id(
            &signing_request_pda,
            attempt_index,
            &participating,
            &sighash_bytes,
            &path_hash,
        );

        let run_inputs = SessionRunInputs {
            session,
            round_id,
            pubkey_package: &sapling.pubkey_package,
            operator_endpoints: &self.operator_endpoints,
            participating_bitmask: bitmask,
        };
        let out = match run_signing_round_for_session(run_inputs).await {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "sapling FROST round failed");
                return Ok(Response::new(RunSaplingSigningRoundResponse {
                    success: false,
                    round_id: round_id.to_vec(),
                    final_signature: Vec::new(),
                    attestations: Vec::new(),
                    raw_tx: Vec::new(),
                    txid: Vec::new(),
                    error_message: format!("{e:#}"),
                }));
            }
        };

        // I4 attestation phase — every participating operator signs
        // the canonical complete_signing payload binding the *real*
        // 64-byte aggregated signature blob. Reuses the BTC
        // `OperatorSigning.SignAttestation` RPC since the payload
        // shape is asset-agnostic.
        let attestations = match self
            .collect_sapling_attestations(
                &signing_request_pda,
                &vault,
                &path_hash,
                attempt_index,
                bitmask,
                &round_id,
                &sighash_bytes,
                &out.final_signature,
                &participating,
            )
            .await
        {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(error = %e, "sapling attestation phase failed");
                return Ok(Response::new(RunSaplingSigningRoundResponse {
                    success: false,
                    round_id: round_id.to_vec(),
                    final_signature: out.final_signature.to_vec(),
                    attestations: Vec::new(),
                    raw_tx: out.raw_tx.clone(),
                    txid: Vec::new(),
                    error_message: format!("attestation: {e:#}"),
                }));
            }
        };

        let txid = match zcash_primitives::transaction::Transaction::read(
            &out.raw_tx[..],
            zcash_protocol::consensus::BranchId::Nu6_1,
        ) {
            Ok(tx) => tx.txid().as_ref().to_vec(),
            Err(e) => {
                tracing::warn!(error = %e, "could not re-parse signed tx for txid");
                Vec::new()
            }
        };

        Ok(Response::new(RunSaplingSigningRoundResponse {
            success: true,
            round_id: round_id.to_vec(),
            final_signature: out.final_signature.to_vec(),
            attestations,
            raw_tx: out.raw_tx,
            txid,
            error_message: String::new(),
        }))
    }

    async fn get_sapling_vault_address(
        &self,
        _request: Request<GetSaplingVaultAddressRequest>,
    ) -> Result<Response<GetSaplingVaultAddressResponse>, Status> {
        let sapling = self.sapling.as_ref().ok_or_else(|| {
            Status::failed_precondition("sapling runtime not initialised on this coordinator")
        })?;
        let raw43: [u8; 43] = sapling.vault_payment_address.to_bytes();
        let hrp_str = match sapling.network.as_str() {
            "mainnet" => "zs",
            "testnet" => "ztestsapling",
            "regtest" => "zregtestsapling",
            other => {
                return Ok(Response::new(GetSaplingVaultAddressResponse {
                    success: false,
                    payment_address_bech32: String::new(),
                    payment_address_raw: Vec::new(),
                    network: other.to_string(),
                    error_message: format!("unknown sapling network '{other}'"),
                }));
            }
        };
        let hrp = bech32::Hrp::parse(hrp_str)
            .map_err(|e| Status::internal(format!("hrp parse: {e}")))?;
        let bech32_addr = bech32::encode::<bech32::Bech32>(hrp, &raw43)
            .map_err(|e| Status::internal(format!("bech32 encode: {e}")))?;
        Ok(Response::new(GetSaplingVaultAddressResponse {
            success: true,
            payment_address_bech32: bech32_addr,
            payment_address_raw: raw43.to_vec(),
            network: sapling.network.clone(),
            error_message: String::new(),
        }))
    }

    async fn broadcast_sapling_tx(
        &self,
        request: Request<BroadcastSaplingTxRequest>,
    ) -> Result<Response<BroadcastSaplingTxResponse>, Status> {
        let sapling = self.sapling.as_ref().ok_or_else(|| {
            Status::failed_precondition("sapling runtime not initialised on this coordinator")
        })?;
        let raw_tx = request.into_inner().raw_tx;
        if raw_tx.is_empty() {
            return Ok(Response::new(BroadcastSaplingTxResponse {
                success: false,
                txid: Vec::new(),
                lwd_error_code: 0,
                error_message: "raw_tx is empty".into(),
            }));
        }

        let txid = match zcash_primitives::transaction::Transaction::read(
            &raw_tx[..],
            zcash_protocol::consensus::BranchId::Nu6_1,
        ) {
            Ok(tx) => tx.txid().as_ref().to_vec(),
            Err(e) => {
                return Ok(Response::new(BroadcastSaplingTxResponse {
                    success: false,
                    txid: Vec::new(),
                    lwd_error_code: 0,
                    error_message: format!("raw_tx parse failed: {e}"),
                }));
            }
        };

        let mut lwd = match crate::sapling::lwd_subscribe::LwdClient::connect(&sapling.lwd_url).await {
            Ok(c) => c,
            Err(e) => {
                return Ok(Response::new(BroadcastSaplingTxResponse {
                    success: false,
                    txid,
                    lwd_error_code: 0,
                    error_message: format!("connect lwd: {e:#}"),
                }));
            }
        };

        match lwd.send_transaction(raw_tx).await {
            Ok(0) => Ok(Response::new(BroadcastSaplingTxResponse {
                success: true,
                txid,
                lwd_error_code: 0,
                error_message: String::new(),
            })),
            Ok(code) => Ok(Response::new(BroadcastSaplingTxResponse {
                success: false,
                txid,
                lwd_error_code: code,
                error_message: format!("lwd rejected tx with error code {code}"),
            })),
            Err(e) => Ok(Response::new(BroadcastSaplingTxResponse {
                success: false,
                txid,
                lwd_error_code: 0,
                error_message: format!("lwd send_transaction: {e:#}"),
            })),
        }
    }

    async fn get_user_sapling_address(
        &self,
        request: Request<GetUserSaplingAddressRequest>,
    ) -> Result<Response<GetUserSaplingAddressResponse>, Status> {
        let sapling = self.sapling.as_ref().ok_or_else(|| {
            Status::failed_precondition("sapling runtime not initialised on this coordinator")
        })?;
        let req = request.into_inner();
        if req.tenant_program_id.len() != 32 {
            return Err(Status::invalid_argument("tenant_program_id must be 32 bytes"));
        }
        if req.user_pubkey.len() != 32 {
            return Err(Status::invalid_argument("user_pubkey must be 32 bytes"));
        }
        let mut tenant = [0u8; 32];
        tenant.copy_from_slice(&req.tenant_program_id);
        let mut user = [0u8; 32];
        user.copy_from_slice(&req.user_pubkey);

        let (div, pa) = crate::sapling::diversifier::derive_user_payment_address(
            &sapling.vault_fvk.vk,
            &tenant,
            &user,
        );
        let raw43: [u8; 43] = pa.to_bytes();

        let hrp_str = match sapling.network.as_str() {
            "mainnet" => "zs",
            "testnet" => "ztestsapling",
            "regtest" => "zregtestsapling",
            other => {
                return Ok(Response::new(GetUserSaplingAddressResponse {
                    success: false,
                    payment_address_bech32: String::new(),
                    payment_address_raw: Vec::new(),
                    network: other.to_string(),
                    diversifier: Vec::new(),
                    error_message: format!("unknown sapling network '{other}'"),
                }));
            }
        };
        let hrp = bech32::Hrp::parse(hrp_str)
            .map_err(|e| Status::internal(format!("hrp parse: {e}")))?;
        let bech32_addr = bech32::encode::<bech32::Bech32>(hrp, &raw43)
            .map_err(|e| Status::internal(format!("bech32 encode: {e}")))?;
        Ok(Response::new(GetUserSaplingAddressResponse {
            success: true,
            payment_address_bech32: bech32_addr,
            payment_address_raw: raw43.to_vec(),
            network: sapling.network.clone(),
            diversifier: div.0.to_vec(),
            error_message: String::new(),
        }))
    }

    async fn get_user_sapling_balance(
        &self,
        request: Request<GetUserSaplingBalanceRequest>,
    ) -> Result<Response<GetUserSaplingBalanceResponse>, Status> {
        let sapling = self.sapling.as_ref().ok_or_else(|| {
            Status::failed_precondition("sapling runtime not initialised on this coordinator")
        })?;
        let req = request.into_inner();
        if req.tenant_program_id.len() != 32 {
            return Err(Status::invalid_argument("tenant_program_id must be 32 bytes"));
        }
        if req.user_pubkey.len() != 32 {
            return Err(Status::invalid_argument("user_pubkey must be 32 bytes"));
        }
        let mut tenant = [0u8; 32];
        tenant.copy_from_slice(&req.tenant_program_id);
        let mut user = [0u8; 32];
        user.copy_from_slice(&req.user_pubkey);

        let (div, _pa) = crate::sapling::diversifier::derive_user_payment_address(
            &sapling.vault_fvk.vk,
            &tenant,
            &user,
        );
        let div_bytes: [u8; 11] = div.0;

        let state = sapling.scanner.state.read().await;
        let unspent_zat = state.unspent_balance_for_diversifier(&div_bytes);
        let unspent_note_count = state.unspent_notes_for_diversifier(&div_bytes).len() as u32;
        let last_seen_height = state.last_seen_height;
        Ok(Response::new(GetUserSaplingBalanceResponse {
            success: true,
            unspent_zat,
            unspent_note_count,
            last_seen_height,
            error_message: String::new(),
        }))
    }

    async fn prepare_user_sapling_spend(
        &self,
        request: Request<PrepareUserSaplingSpendRequest>,
    ) -> Result<Response<PrepareSaplingSpendResponse>, Status> {
        let req = request.into_inner();
        let sapling = self
            .sapling
            .as_ref()
            .ok_or_else(|| {
                Status::failed_precondition("sapling runtime not initialised on this coordinator")
            })?
            .clone();
        let vault = arr32(&req.vault, "vault")?;
        let path_hash = arr32(&req.derivation_path_hash, "derivation_path_hash")?;
        if req.tenant_program_id.len() != 32 {
            return Err(Status::invalid_argument("tenant_program_id must be 32 bytes"));
        }
        if req.user_pubkey.len() != 32 {
            return Err(Status::invalid_argument("user_pubkey must be 32 bytes"));
        }
        if req.recipient_payment_address_raw.len() != 43 {
            return Err(Status::invalid_argument(
                "recipient_payment_address_raw must be 43 bytes",
            ));
        }
        let mut recipient_raw = [0u8; 43];
        recipient_raw.copy_from_slice(&req.recipient_payment_address_raw);
        let recipient = sapling_crypto::PaymentAddress::from_bytes(&recipient_raw)
            .ok_or_else(|| {
                Status::invalid_argument(
                    "recipient_payment_address_raw rejected by sapling-crypto",
                )
            })?;
        let mut tenant_arr = [0u8; 32];
        tenant_arr.copy_from_slice(&req.tenant_program_id);
        let mut user_arr = [0u8; 32];
        user_arr.copy_from_slice(&req.user_pubkey);
        let (div, user_payment_address) = crate::sapling::diversifier::derive_user_payment_address(
            &sapling.vault_fvk.vk,
            &tenant_arr,
            &user_arr,
        );

        let needed = req
            .amount_zat
            .checked_add(req.fee_zat)
            .ok_or_else(|| Status::invalid_argument("amount + fee overflow"))?;
        let pick = sapling
            .scanner
            .pick_note_for_spend_by_diversifier(&div.0, needed)
            .await
            .ok_or_else(|| {
                Status::failed_precondition(format!(
                    "no unspent note ≥ {} zat at user's diversifier",
                    needed
                ))
            })?;
        let (note, _position, merkle_path, anchor_height, anchor_root) = pick;
        let anchor = sapling_crypto::Anchor::from_bytes(anchor_root)
            .into_option()
            .ok_or_else(|| Status::internal("anchor root not a valid bls12_381 scalar"))?;

        // Per-user mode: change goes back to the user's per-diversifier
        // address so leftover value stays attributed to the same user
        // instead of pooling into the shared bare-vault diversifier.
        let inputs = PrepareSpendInputs {
            vault_fvk: sapling.vault_fvk.clone(),
            vault_payment_address: user_payment_address,
            note,
            merkle_path,
            anchor,
            recipient,
            amount_zat: req.amount_zat,
            fee_zat: req.fee_zat,
            nsk_bytes: sapling.nsk_bytes,
            anchor_height: anchor_height as u32,
            branch_id: zcash_protocol::consensus::BranchId::Nu6_1,
            vault_pda: vault,
            derivation_path_hash: path_hash,
        };
        let session = match prepare_sapling_spend(sapling.prover.clone(), inputs).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "sapling prepare (user) failed");
                return Ok(Response::new(PrepareSaplingSpendResponse {
                    success: false,
                    sighash_to_sign: Vec::new(),
                    session_id: Vec::new(),
                    anchor_height: 0,
                    error_message: format!("{e:#}"),
                }));
            }
        };
        let sighash = session.sighash_bytes;
        let anchor_height_out = session.anchor_height;
        let mut rng = rand::rngs::OsRng;
        let id = self.sapling_sessions.insert(&mut rng, session).await;
        Ok(Response::new(PrepareSaplingSpendResponse {
            success: true,
            sighash_to_sign: sighash.to_vec(),
            session_id: id.0.to_vec(),
            anchor_height: anchor_height_out,
            error_message: String::new(),
        }))
    }

    // ─── Orchard RPCs ───────────────────────────────────────────

    async fn get_orchard_vault_address(
        &self,
        _request: Request<GetOrchardVaultAddressRequest>,
    ) -> Result<Response<GetOrchardVaultAddressResponse>, Status> {
        let orchard = self.orchard.as_ref().ok_or_else(|| {
            Status::failed_precondition("orchard runtime not initialised on this coordinator")
        })?;
        let raw43 = orchard.vault_payment_address.to_raw_address_bytes();
        let bech32_addr = encode_orchard_bech32m(&orchard.network, &raw43)
            .map_err(|e| Status::internal(format!("orchard bech32m encode: {e}")))?;
        Ok(Response::new(GetOrchardVaultAddressResponse {
            success: true,
            payment_address_bech32: bech32_addr,
            payment_address_raw: raw43.to_vec(),
            diversifier: orchard.diversifier.as_array().to_vec(),
            network: orchard.network.clone(),
            error_message: String::new(),
        }))
    }

    async fn get_user_orchard_address(
        &self,
        request: Request<GetUserOrchardAddressRequest>,
    ) -> Result<Response<GetUserOrchardAddressResponse>, Status> {
        let req = request.into_inner();
        let orchard = self.orchard.as_ref().ok_or_else(|| {
            Status::failed_precondition("orchard runtime not initialised on this coordinator")
        })?;
        let tenant = arr32(&req.tenant_program_id, "tenant_program_id")?;
        let user = arr32(&req.user_pubkey, "user_pubkey")?;
        let (div, addr) = crate::orchard::diversifier::derive_user_payment_address(
            &orchard.vault_fvk,
            &tenant,
            &user,
        );
        let raw43 = addr.to_raw_address_bytes();
        let bech32_addr = encode_orchard_bech32m(&orchard.network, &raw43)
            .map_err(|e| Status::internal(format!("orchard bech32m encode: {e}")))?;
        Ok(Response::new(GetUserOrchardAddressResponse {
            success: true,
            payment_address_bech32: bech32_addr,
            payment_address_raw: raw43.to_vec(),
            diversifier: div.as_array().to_vec(),
            network: orchard.network.clone(),
            error_message: String::new(),
        }))
    }

    async fn get_user_orchard_balance(
        &self,
        request: Request<GetUserOrchardBalanceRequest>,
    ) -> Result<Response<GetUserOrchardBalanceResponse>, Status> {
        let req = request.into_inner();
        let orchard = self.orchard.as_ref().ok_or_else(|| {
            Status::failed_precondition("orchard runtime not initialised on this coordinator")
        })?;
        let tenant = arr32(&req.tenant_program_id, "tenant_program_id")?;
        let user = arr32(&req.user_pubkey, "user_pubkey")?;
        let (div, _) = crate::orchard::diversifier::derive_user_payment_address(
            &orchard.vault_fvk,
            &tenant,
            &user,
        );
        let div_bytes = *div.as_array();
        let state = orchard.scanner.state.read().await;
        let unspent_zat = state.unspent_balance_for_diversifier(&div_bytes);
        let note_count = state.unspent_notes_for_diversifier(&div_bytes).len() as u32;
        let last_seen_height = state.last_seen_height;
        Ok(Response::new(GetUserOrchardBalanceResponse {
            success: true,
            unspent_zat,
            note_count,
            last_seen_height,
            error_message: String::new(),
        }))
    }

    async fn prepare_user_orchard_spend(
        &self,
        request: Request<PrepareUserOrchardSpendRequest>,
    ) -> Result<Response<PrepareOrchardSpendResponse>, Status> {
        let req = request.into_inner();
        let orchard = self
            .orchard
            .as_ref()
            .ok_or_else(|| {
                Status::failed_precondition("orchard runtime not initialised on this coordinator")
            })?
            .clone();
        let vault = arr32(&req.vault, "vault")?;
        let path_hash = arr32(&req.derivation_path_hash, "derivation_path_hash")?;
        let tenant = arr32(&req.tenant_program_id, "tenant_program_id")?;
        let user = arr32(&req.user_pubkey, "user_pubkey")?;
        if req.recipient_payment_address_raw.len() != 43 {
            return Err(Status::invalid_argument(
                "recipient_payment_address_raw must be 43 bytes",
            ));
        }
        let mut recipient_raw = [0u8; 43];
        recipient_raw.copy_from_slice(&req.recipient_payment_address_raw);
        let recipient = orchard::Address::from_raw_address_bytes(&recipient_raw)
            .into_option()
            .ok_or_else(|| {
                Status::invalid_argument("recipient_payment_address_raw rejected by orchard")
            })?;

        let (div, user_payment_address) = crate::orchard::diversifier::derive_user_payment_address(
            &orchard.vault_fvk,
            &tenant,
            &user,
        );
        let needed = req
            .amount_zat
            .checked_add(req.fee_zat)
            .ok_or_else(|| Status::invalid_argument("amount + fee overflow"))?;
        let pick = orchard
            .scanner
            .pick_note_for_spend_by_diversifier(div.as_array(), needed)
            .await
            .ok_or_else(|| {
                Status::failed_precondition(format!(
                    "no unspent orchard note ≥ {} zat at user's diversifier",
                    needed
                ))
            })?;
        let (note, _position, merkle_path, anchor_height, anchor_root) = pick;
        let anchor = orchard::Anchor::from_bytes(anchor_root)
            .into_option()
            .ok_or_else(|| Status::internal("anchor root not a valid pallas::Base"))?;

        let inputs = PrepareOrchardSpendInputs {
            vault_fvk: orchard.vault_fvk.clone(),
            vault_payment_address: user_payment_address,
            note,
            merkle_path: merkle_path.into(),
            anchor,
            recipient,
            amount_zat: req.amount_zat,
            fee_zat: req.fee_zat,
            anchor_height: anchor_height as u32,
            branch_id: orchard_branch_id(),
            vault_pda: vault,
            derivation_path_hash: path_hash,
            scanner: &orchard.scanner,
            prover_pool: orchard.prover_pool.clone(),
        };
        match prepare_orchard_spend(orchard.prover.clone(), &self.orchard_sessions, inputs).await
        {
            Ok((session_id, sighash, anchor_h)) => {
                Ok(Response::new(PrepareOrchardSpendResponse {
                    success: true,
                    sighash_to_sign: sighash.to_vec(),
                    session_id: session_id.0.to_vec(),
                    anchor_height: anchor_h as u64,
                    error_message: String::new(),
                }))
            }
            Err(e) => {
                tracing::warn!(error = %e, "orchard prepare (user) failed");
                Ok(Response::new(PrepareOrchardSpendResponse {
                    success: false,
                    sighash_to_sign: Vec::new(),
                    session_id: Vec::new(),
                    anchor_height: 0,
                    error_message: format!("{e:#}"),
                }))
            }
        }
    }

    async fn run_orchard_signing_round(
        &self,
        request: Request<RunOrchardSigningRoundRequest>,
    ) -> Result<Response<RunOrchardSigningRoundResponse>, Status> {
        let req = request.into_inner();
        let orchard = self
            .orchard
            .as_ref()
            .ok_or_else(|| {
                Status::failed_precondition("orchard runtime not initialised on this coordinator")
            })?
            .clone();
        if req.session_id.len() != 16 {
            return Err(Status::invalid_argument("session_id must be 16 bytes"));
        }
        if req.signing_request_pda.len() != 32 {
            return Err(Status::invalid_argument("signing_request_pda must be 32 bytes"));
        }
        if req.vault.len() != 32 {
            return Err(Status::invalid_argument("vault must be 32 bytes"));
        }
        if req.derivation_path_hash.len() != 32 {
            return Err(Status::invalid_argument("derivation_path_hash must be 32 bytes"));
        }
        let mut sid_bytes = [0u8; 16];
        sid_bytes.copy_from_slice(&req.session_id);
        let session_id = OrchardSessionId(sid_bytes);
        let mut signing_request_pda = [0u8; 32];
        signing_request_pda.copy_from_slice(&req.signing_request_pda);
        let mut vault = [0u8; 32];
        vault.copy_from_slice(&req.vault);
        let mut path_hash = [0u8; 32];
        path_hash.copy_from_slice(&req.derivation_path_hash);

        let bitmask = req.participating_bitmask as u8;
        let participating = bitmask_to_bools(bitmask);
        let attempt_index = req.attempt_index as u8;

        // We need round_id before the FROST round so operators sign
        // the right session label, but it depends on the cached
        // sighash. Peek the session to read it without removing.
        let cached_sighash = match self.orchard_sessions.peek_sighash(session_id).await {
            Some(s) => s,
            None => {
                return Ok(Response::new(RunOrchardSigningRoundResponse {
                    success: false,
                    round_id: Vec::new(),
                    final_signature: Vec::new(),
                    attestations: Vec::new(),
                    raw_tx: Vec::new(),
                    txid: Vec::new(),
                    error_message: "orchard session id unknown or expired".to_string(),
                }));
            }
        };
        let round_id = crate::dispatch::compute_round_id(
            &signing_request_pda,
            attempt_index,
            &participating,
            &cached_sighash,
            &path_hash,
        );

        let inputs = OrchardSessionRunInputs {
            session_id,
            participating_bitmask: bitmask,
            operator_endpoints: &self.operator_endpoints,
            pubkey_package: &orchard.pubkey_package,
            scanner: &orchard.scanner,
            round_id,
            signing_request_pda,
            attempt_index,
        };
        let out = match run_orchard_signing_round_for_session(&self.orchard_sessions, inputs).await
        {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, "orchard FROST round failed");
                return Ok(Response::new(RunOrchardSigningRoundResponse {
                    success: false,
                    round_id: Vec::new(),
                    final_signature: Vec::new(),
                    attestations: Vec::new(),
                    raw_tx: Vec::new(),
                    txid: Vec::new(),
                    error_message: format!("{e:#}"),
                }));
            }
        };

        // I4 attestation phase — every participating operator signs
        // the canonical complete_signing payload binding the *real*
        // 64-byte aggregated RedPallas spend-auth signature blob.
        // Reuses the BTC `OperatorSigning.SignAttestation` RPC since
        // the payload shape is asset-agnostic.
        let attestations = match self
            .collect_orchard_attestations(
                &signing_request_pda,
                &vault,
                &path_hash,
                attempt_index,
                bitmask,
                &round_id,
                &out.sighash,
                &out.signature,
                &participating,
            )
            .await
        {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(error = %e, "orchard attestation phase failed");
                return Ok(Response::new(RunOrchardSigningRoundResponse {
                    success: false,
                    round_id: round_id.to_vec(),
                    final_signature: out.signature.to_vec(),
                    attestations: Vec::new(),
                    raw_tx: out.raw_tx.clone(),
                    txid: Vec::new(),
                    error_message: format!("attestation: {e:#}"),
                }));
            }
        };

        Ok(Response::new(RunOrchardSigningRoundResponse {
            success: true,
            round_id: round_id.to_vec(),
            final_signature: out.signature.to_vec(),
            attestations,
            raw_tx: out.raw_tx,
            txid: out.txid.to_vec(),
            error_message: String::new(),
        }))
    }

    async fn broadcast_orchard_tx(
        &self,
        request: Request<BroadcastOrchardTxRequest>,
    ) -> Result<Response<BroadcastOrchardTxResponse>, Status> {
        let orchard = self.orchard.as_ref().ok_or_else(|| {
            Status::failed_precondition("orchard runtime not initialised on this coordinator")
        })?;
        let raw_tx = request.into_inner().raw_tx;
        if raw_tx.is_empty() {
            return Ok(Response::new(BroadcastOrchardTxResponse {
                success: false,
                txid: Vec::new(),
                lwd_error_code: 0,
                error_message: "raw_tx is empty".into(),
            }));
        }

        let txid = match zcash_primitives::transaction::Transaction::read(
            &raw_tx[..],
            orchard_branch_id(),
        ) {
            Ok(tx) => tx.txid().as_ref().to_vec(),
            Err(e) => {
                return Ok(Response::new(BroadcastOrchardTxResponse {
                    success: false,
                    txid: Vec::new(),
                    lwd_error_code: 0,
                    error_message: format!("raw_tx parse failed: {e}"),
                }));
            }
        };

        let mut lwd = match crate::sapling::lwd_subscribe::LwdClient::connect(&orchard.lwd_url).await {
            Ok(c) => c,
            Err(e) => {
                return Ok(Response::new(BroadcastOrchardTxResponse {
                    success: false,
                    txid,
                    lwd_error_code: 0,
                    error_message: format!("connect lwd: {e:#}"),
                }));
            }
        };

        match lwd.send_transaction(raw_tx).await {
            Ok(0) => Ok(Response::new(BroadcastOrchardTxResponse {
                success: true,
                txid,
                lwd_error_code: 0,
                error_message: String::new(),
            })),
            Ok(code) => Ok(Response::new(BroadcastOrchardTxResponse {
                success: false,
                txid,
                lwd_error_code: code,
                error_message: format!("lwd rejected orchard tx with error code {code}"),
            })),
            Err(e) => Ok(Response::new(BroadcastOrchardTxResponse {
                success: false,
                txid,
                lwd_error_code: 0,
                error_message: format!("lwd send_transaction (orchard): {e:#}"),
            })),
        }
    }
}

impl ControlService {
    /// Drive the post-aggregation I4 attestation phase across the 5
    /// participating operators. Reuses the BTC `OperatorSigning.SignAttestation`
    /// RPC — its payload shape is asset-agnostic, so the same Ed25519
    /// identity key the operator uses for transparent attestations
    /// signs the shielded payload bytes.
    #[allow(clippy::too_many_arguments)]
    /// Orchard variant of `collect_sapling_attestations`. Identical
    /// wire shape (the operator's `OperatorSigning.SignAttestation`
    /// RPC is asset-agnostic), differs only in the I4 payload's
    /// `sighash_kind` (OrchardSpendAuth=6) and `signature_format`
    /// (RedPallas64=4).
    async fn collect_orchard_attestations(
        &self,
        signing_request_pda: &[u8; 32],
        vault: &[u8; 32],
        derivation_path_hash: &[u8; 32],
        attempt_index: u8,
        participating_bitmask: u8,
        round_id: &[u8; 32],
        sighash_to_sign: &[u8; 32],
        final_signature: &[u8; 64],
        participating: &[bool; 7],
    ) -> Result<Vec<OperatorAttestation>, anyhow::Error> {
        use anyhow::{anyhow, Context};
        use crate::dispatch::proto;
        use proto::operator_signing_client::OperatorSigningClient;
        use proto::{RoundId as BtcRoundId, SignAttestationRequest as BtcSignAttestationRequest};
        use tonic::transport::Channel;

        let mut signature_blob = [0u8; 80];
        signature_blob[..64].copy_from_slice(final_signature);
        let mut attestations = Vec::new();
        for (slot, endpoint) in self.operator_endpoints.iter().enumerate() {
            if !participating[slot] {
                continue;
            }
            let url = if endpoint.starts_with("http") {
                endpoint.clone()
            } else {
                format!("http://{endpoint}")
            };
            let channel = Channel::from_shared(url.clone())
                .with_context(|| format!("invalid uri operator {slot}: {url}"))?
                .connect()
                .await
                .with_context(|| format!("connect operator {slot} ({url})"))?;
            let mut client = OperatorSigningClient::new(channel);
            let resp = client
                .sign_attestation(BtcSignAttestationRequest {
                    round_id: Some(BtcRoundId {
                        bytes: round_id.to_vec(),
                    }),
                    signing_request_pda: signing_request_pda.to_vec(),
                    vault: vault.to_vec(),
                    tenant: self.tenant_program_id.to_vec(),
                    derivation_path_hash: derivation_path_hash.to_vec(),
                    sighash_kind: 6, // OrchardSpendAuth = 6 (state/types.rs)
                    sighash_to_sign: sighash_to_sign.to_vec(),
                    // RedPallas64 = 4 on-chain.
                    signature_format: 4,
                    attempt_index: attempt_index as u32,
                    participating_bitmask: participating_bitmask as u32,
                    is_rotation_drain: false,
                    destination_address_hash: vec![0u8; 32],
                    signature_blob: signature_blob.to_vec(),
                    signature_len: 64,
                })
                .await
                .with_context(|| format!("sign_attestation operator {slot}"))?
                .into_inner();
            if !resp.accepted {
                return Err(anyhow!(
                    "operator {slot} rejected sign_attestation: {}",
                    resp.error_message
                ));
            }
            if resp.attestation_signature.len() != 64 {
                return Err(anyhow!(
                    "operator {slot} attestation_signature wrong length: {}",
                    resp.attestation_signature.len()
                ));
            }
            attestations.push(OperatorAttestation {
                participant_index: resp.participant_index,
                ed25519_signature: resp.attestation_signature,
                identity_pubkey: resp.operator_identity_pubkey,
            });
        }
        Ok(attestations)
    }

    async fn collect_sapling_attestations(
        &self,
        signing_request_pda: &[u8; 32],
        vault: &[u8; 32],
        derivation_path_hash: &[u8; 32],
        attempt_index: u8,
        participating_bitmask: u8,
        round_id: &[u8; 32],
        sighash_to_sign: &[u8; 32],
        final_signature: &[u8; 64],
        participating: &[bool; 7],
    ) -> Result<Vec<OperatorAttestation>, anyhow::Error> {
        use anyhow::{anyhow, Context};
        use crate::dispatch::proto;
        use proto::operator_signing_client::OperatorSigningClient;
        use proto::{RoundId as BtcRoundId, SignAttestationRequest as BtcSignAttestationRequest};
        use tonic::transport::Channel;

        let mut signature_blob = [0u8; 80];
        signature_blob[..64].copy_from_slice(final_signature);
        let mut attestations = Vec::new();
        for (slot, endpoint) in self.operator_endpoints.iter().enumerate() {
            if !participating[slot] {
                continue;
            }
            let url = if endpoint.starts_with("http") {
                endpoint.clone()
            } else {
                format!("http://{endpoint}")
            };
            let channel = Channel::from_shared(url.clone())
                .with_context(|| format!("invalid uri operator {slot}: {url}"))?
                .connect()
                .await
                .with_context(|| format!("connect operator {slot} ({url})"))?;
            let mut client = OperatorSigningClient::new(channel);
            let resp = client
                .sign_attestation(BtcSignAttestationRequest {
                    round_id: Some(BtcRoundId {
                        bytes: round_id.to_vec(),
                    }),
                    signing_request_pda: signing_request_pda.to_vec(),
                    vault: vault.to_vec(),
                    tenant: self.tenant_program_id.to_vec(),
                    derivation_path_hash: derivation_path_hash.to_vec(),
                    sighash_kind: 5, // SaplingSpendAuth = 5 (state/types.rs)
                    sighash_to_sign: sighash_to_sign.to_vec(),
                    // RedJubjub64 = 3 on-chain; matches the
                    // signature_format byte in I4 payload.
                    signature_format: 3,
                    attempt_index: attempt_index as u32,
                    participating_bitmask: participating_bitmask as u32,
                    is_rotation_drain: false,
                    destination_address_hash: vec![0u8; 32],
                    signature_blob: signature_blob.to_vec(),
                    signature_len: 64,
                })
                .await
                .with_context(|| format!("sign_attestation operator {slot}"))?
                .into_inner();
            if !resp.accepted {
                return Err(anyhow!(
                    "operator {slot} rejected sign_attestation: {}",
                    resp.error_message
                ));
            }
            if resp.attestation_signature.len() != 64 {
                return Err(anyhow!(
                    "operator {slot} attestation_signature wrong length: {}",
                    resp.attestation_signature.len()
                ));
            }
            attestations.push(OperatorAttestation {
                participant_index: resp.participant_index,
                ed25519_signature: resp.attestation_signature,
                identity_pubkey: resp.operator_identity_pubkey,
            });
        }
        Ok(attestations)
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


/// Bech32m-encode an Orchard raw payment address (43 bytes) under one
/// of the per-network HRPs. Not a canonical Unified Address (which uses
/// f4jumble + UA wrappers via the `zcash_address` crate) — SDK consumers
/// decode this with the off-the-shelf `bech32` library.
fn encode_orchard_bech32m(network: &str, raw43: &[u8; 43]) -> Result<String, String> {
    let hrp_str = match network {
        "mainnet" => "uorchardmain",
        "testnet" => "uorchardtest",
        "regtest" => "uorchardreg",
        other => return Err(format!("unknown orchard network '{other}'")),
    };
    let hrp = bech32::Hrp::parse(hrp_str).map_err(|e| format!("hrp parse: {e}"))?;
    bech32::encode::<bech32::Bech32m>(hrp, raw43).map_err(|e| format!("bech32m encode: {e}"))
}

/// Resolve the Orchard consensus branch id from environment.
///
///   - `CAUSEWAY_ORCHARD_BRANCH_ID=nu6` (regtest pre-NU6.1 / mainnet
///     before NU6.1 activation) → `BranchId::Nu6`
///   - `CAUSEWAY_ORCHARD_BRANCH_ID=nu6_1` (mainnet after Apr 2025) →
///     `BranchId::Nu6_1`
///   - unset → `Nu6_1` (mainnet default)
///
/// Sapling uses `Nu6_1` hardcoded because Sapling deployments are
/// mainnet-only today; Orchard's regtest stack runs at the pre-NU6.1
/// chaintip, so the orchard handlers need to be tunable.
fn orchard_branch_id() -> zcash_protocol::consensus::BranchId {
    match std::env::var("CAUSEWAY_ORCHARD_BRANCH_ID")
        .ok()
        .as_deref()
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("nu6") => zcash_protocol::consensus::BranchId::Nu6,
        Some("nu6_1") | Some("nu61") | None => zcash_protocol::consensus::BranchId::Nu6_1,
        Some(other) => {
            tracing::warn!(
                "unknown CAUSEWAY_ORCHARD_BRANCH_ID '{other}'; defaulting to Nu6_1"
            );
            zcash_protocol::consensus::BranchId::Nu6_1
        }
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
