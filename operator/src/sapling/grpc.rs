//! Operator-side ReddsaSigning gRPC service. Drives FROST-RedJubjub
//! (Sapling) AND FROST-RedPallas (Orchard) round-1 commit + round-2
//! sign through the operator's per-pool handlers, with wire
//! serialization via `causeway_reddsa::wire_codec`.

use std::collections::BTreeMap;
use std::sync::Arc;

use causeway_reddsa::orchard_share::identifier_to_u16 as orchard_identifier_to_u16;
use causeway_reddsa::share::identifier_to_u16;
use causeway_reddsa::wire::reddsa_signing_server::ReddsaSigning;
use causeway_reddsa::wire::{
    BeginReddsaRoundOutcome, BeginReddsaRoundRequest, BeginReddsaRoundResponse, Pool,
    SubmitReddsaRound2Request, SubmitReddsaRound2Response, SubmitReddsaShareOutcome,
};
use causeway_reddsa::wire_codec::{
    decode_orchard_commitment, decode_sapling_commitment, encode_orchard_commitment,
    encode_orchard_signature_share, encode_sapling_commitment, encode_sapling_signature_share,
};
use causeway_reddsa::{orchard, sapling};
use frost_rerandomized::RandomizedParams;
use rand::rngs::OsRng;
use tokio::sync::Mutex;
use tonic::{Request, Response, Status};

use crate::orchard::handler::OrchardHandler;
use crate::sapling::handler::SaplingHandler;

/// Per-round transient state. In production this maps to a
/// transcript-DB row keyed by `(round_id, vault_id)`. v0.1 in-memory.
pub struct ReddsaRoundState {
    pub randomizers: BTreeMap<[u8; 32], [u8; 32]>,
    /// Sighash the operator commits to in round 1 and signs in round
    /// 2. Stored alongside the randomizer because round_id is only an
    /// operator-side session label — it is NOT what FROST signs.
    pub sighashes: BTreeMap<[u8; 32], [u8; 32]>,
    /// Per-round pool tag — round 2 must dispatch to the same pool
    /// that round 1 committed for.
    pub pools: BTreeMap<[u8; 32], Pool>,
}

pub struct ReddsaSigningService {
    pub sapling_handler: Option<Arc<SaplingHandler>>,
    pub orchard_handler: Option<Arc<OrchardHandler>>,
    pub round_state: Arc<Mutex<ReddsaRoundState>>,
}

impl ReddsaSigningService {
    /// Build a sapling-only service. Backwards-compatible with the
    /// pre-Orchard operator that only mounted Sapling.
    pub fn new(sapling_handler: Arc<SaplingHandler>) -> Self {
        Self {
            sapling_handler: Some(sapling_handler),
            orchard_handler: None,
            round_state: Self::empty_state(),
        }
    }

    /// Build a multi-pool service. Either handler may be None if the
    /// operator wasn't bootstrapped for that pool.
    pub fn with_pools(
        sapling_handler: Option<Arc<SaplingHandler>>,
        orchard_handler: Option<Arc<OrchardHandler>>,
    ) -> Self {
        Self {
            sapling_handler,
            orchard_handler,
            round_state: Self::empty_state(),
        }
    }

    fn empty_state() -> Arc<Mutex<ReddsaRoundState>> {
        Arc::new(Mutex::new(ReddsaRoundState {
            randomizers: BTreeMap::new(),
            sighashes: BTreeMap::new(),
            pools: BTreeMap::new(),
        }))
    }
}

#[tonic::async_trait]
impl ReddsaSigning for ReddsaSigningService {
    async fn begin_reddsa_round(
        &self,
        req: Request<BeginReddsaRoundRequest>,
    ) -> Result<Response<BeginReddsaRoundResponse>, Status> {
        let req = req.into_inner();
        let round_id = req
            .round_id
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("missing round_id"))?;
        if round_id.bytes.len() != 32 {
            return Err(Status::invalid_argument("round_id must be 32 bytes"));
        }
        let mut round_id_arr = [0u8; 32];
        round_id_arr.copy_from_slice(&round_id.bytes);

        let pool = Pool::try_from(req.pool).unwrap_or(Pool::Unspecified);
        if !matches!(pool, Pool::Sapling | Pool::Orchard) {
            return Err(Status::invalid_argument("pool must be Sapling or Orchard"));
        }

        if req.randomizer_bytes.len() != 32 {
            return Err(Status::invalid_argument(
                "randomizer_bytes must be 32 bytes (Jubjub/Pallas scalar little-endian)",
            ));
        }
        let mut randomizer_arr = [0u8; 32];
        randomizer_arr.copy_from_slice(&req.randomizer_bytes);

        if req.sighash_to_sign.len() != 32 {
            return Err(Status::invalid_argument("sighash_to_sign must be 32 bytes"));
        }
        let mut sighash_arr = [0u8; 32];
        sighash_arr.copy_from_slice(&req.sighash_to_sign);

        {
            let mut state = self.round_state.lock().await;
            state.randomizers.insert(round_id_arr, randomizer_arr);
            state.sighashes.insert(round_id_arr, sighash_arr);
            state.pools.insert(round_id_arr, pool);
        }

        let (commitment_bytes, participant_id) = match pool {
            Pool::Sapling => {
                let handler = self.sapling_handler.as_ref().ok_or_else(|| {
                    Status::failed_precondition("operator not bootstrapped for sapling")
                })?;
                let mut rng = OsRng;
                let commitment = handler
                    .round1_commit(round_id_arr, &mut rng)
                    .await
                    .map_err(|e| Status::internal(format!("round1 commit (sapling): {e}")))?;
                let bytes = encode_sapling_commitment(&commitment).to_vec();
                let pid = identifier_to_u16(&handler.identifier().await)
                    .map_err(|e| Status::internal(format!("identifier_to_u16: {e}")))?
                    as u32;
                (bytes, pid)
            }
            Pool::Orchard => {
                let handler = self.orchard_handler.as_ref().ok_or_else(|| {
                    Status::failed_precondition("operator not bootstrapped for orchard")
                })?;
                let mut rng = OsRng;
                let commitment = handler
                    .round1_commit(round_id_arr, &mut rng)
                    .await
                    .map_err(|e| Status::internal(format!("round1 commit (orchard): {e}")))?;
                let bytes = encode_orchard_commitment(&commitment).to_vec();
                let pid = orchard_identifier_to_u16(&handler.identifier().await)
                    .map_err(|e| Status::internal(format!("identifier_to_u16: {e}")))?
                    as u32;
                (bytes, pid)
            }
            _ => unreachable!("pool already validated"),
        };

        Ok(Response::new(BeginReddsaRoundResponse {
            outcome: BeginReddsaRoundOutcome::BeginReddsaOutcomeOk as i32,
            commitment_bytes,
            participant_id,
        }))
    }

    async fn submit_reddsa_round2(
        &self,
        req: Request<SubmitReddsaRound2Request>,
    ) -> Result<Response<SubmitReddsaRound2Response>, Status> {
        let req = req.into_inner();
        let round_id = req
            .round_id
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("missing round_id"))?;
        if round_id.bytes.len() != 32 {
            return Err(Status::invalid_argument("round_id must be 32 bytes"));
        }
        let mut round_id_arr = [0u8; 32];
        round_id_arr.copy_from_slice(&round_id.bytes);

        let pool = Pool::try_from(req.pool).unwrap_or(Pool::Unspecified);

        let (randomizer_arr, sighash_arr, stored_pool) = {
            let state = self.round_state.lock().await;
            let randomizer = *state
                .randomizers
                .get(&round_id_arr)
                .ok_or_else(|| Status::failed_precondition("no randomizer for round_id"))?;
            let sighash = *state
                .sighashes
                .get(&round_id_arr)
                .ok_or_else(|| Status::failed_precondition("no sighash for round_id"))?;
            let stored_pool = *state
                .pools
                .get(&round_id_arr)
                .ok_or_else(|| Status::failed_precondition("no pool for round_id"))?;
            (randomizer, sighash, stored_pool)
        };

        if pool != stored_pool {
            return Err(Status::invalid_argument(
                "round 2 pool must match round 1 pool",
            ));
        }

        match pool {
            Pool::Sapling => {
                let handler = self.sapling_handler.as_ref().ok_or_else(|| {
                    Status::failed_precondition("operator not bootstrapped for sapling")
                })?;

                let mut commitments: BTreeMap<
                    sapling::Identifier,
                    sapling::SigningCommitments,
                > = BTreeMap::new();
                for c in &req.commitments {
                    let id = sapling::Identifier::try_from(c.participant_id as u16).map_err(|e| {
                        Status::invalid_argument(format!("identifier {}: {e}", c.participant_id))
                    })?;
                    let commitment = decode_sapling_commitment(&c.commitment_bytes)
                        .map_err(|e| Status::invalid_argument(format!("decode commitment: {e}")))?;
                    commitments.insert(id, commitment);
                }

                let signing_package =
                    causeway_reddsa::wire_codec::build_sapling_signing_package(
                        commitments,
                        &sighash_arr,
                    );

                let pp = handler.pubkey_package().await;
                let randomizer = sapling_scalar_from_bytes(&randomizer_arr).ok_or_else(|| {
                    Status::internal("randomizer scalar deserialize (jubjub)")
                })?;
                let real_params = RandomizedParams::from_randomizer(&pp, randomizer);
                let randomizer_point = real_params.randomizer_point();

                let share = handler
                    .round2_sign(round_id_arr, &signing_package, randomizer_point)
                    .await
                    .map_err(|e| Status::internal(format!("round2 sign (sapling): {e}")))?;

                let signature_share_bytes = encode_sapling_signature_share(&share).to_vec();
                let participant_id = identifier_to_u16(&handler.identifier().await)
                    .map_err(|e| Status::internal(format!("identifier_to_u16: {e}")))?
                    as u32;

                Ok(Response::new(SubmitReddsaRound2Response {
                    outcome: SubmitReddsaShareOutcome::Ok as i32,
                    signature_share_bytes,
                    participant_id,
                }))
            }
            Pool::Orchard => {
                let handler = self.orchard_handler.as_ref().ok_or_else(|| {
                    Status::failed_precondition("operator not bootstrapped for orchard")
                })?;

                let mut commitments: BTreeMap<
                    orchard::Identifier,
                    orchard::SigningCommitments,
                > = BTreeMap::new();
                for c in &req.commitments {
                    let id = orchard::Identifier::try_from(c.participant_id as u16).map_err(|e| {
                        Status::invalid_argument(format!("identifier {}: {e}", c.participant_id))
                    })?;
                    let commitment = decode_orchard_commitment(&c.commitment_bytes)
                        .map_err(|e| Status::invalid_argument(format!("decode commitment: {e}")))?;
                    commitments.insert(id, commitment);
                }

                let signing_package =
                    causeway_reddsa::wire_codec::build_orchard_signing_package(
                        commitments,
                        &sighash_arr,
                    );

                let pp = handler.pubkey_package().await;
                let randomizer = orchard_scalar_from_bytes(&randomizer_arr).ok_or_else(|| {
                    Status::internal("randomizer scalar deserialize (pallas)")
                })?;
                let real_params = RandomizedParams::from_randomizer(&pp, randomizer);
                let randomizer_point = real_params.randomizer_point();

                let share = handler
                    .round2_sign(round_id_arr, &signing_package, randomizer_point)
                    .await
                    .map_err(|e| Status::internal(format!("round2 sign (orchard): {e}")))?;

                let signature_share_bytes = encode_orchard_signature_share(&share).to_vec();
                let participant_id = orchard_identifier_to_u16(&handler.identifier().await)
                    .map_err(|e| Status::internal(format!("identifier_to_u16: {e}")))?
                    as u32;

                Ok(Response::new(SubmitReddsaRound2Response {
                    outcome: SubmitReddsaShareOutcome::Ok as i32,
                    signature_share_bytes,
                    participant_id,
                }))
            }
            _ => Err(Status::invalid_argument("pool must be Sapling or Orchard")),
        }
    }
}

fn sapling_scalar_from_bytes(
    bytes: &[u8; 32],
) -> Option<frost_rerandomized::frost_core::Scalar<reddsa::frost::redjubjub::JubjubBlake2b512>> {
    use frost_rerandomized::frost_core::{Field, Group};
    type C = reddsa::frost::redjubjub::JubjubBlake2b512;
    <<C as frost_rerandomized::frost_core::Ciphersuite>::Group as Group>::Field::deserialize(bytes)
        .ok()
}

fn orchard_scalar_from_bytes(
    bytes: &[u8; 32],
) -> Option<frost_rerandomized::frost_core::Scalar<reddsa::frost::redpallas::PallasBlake2b512>> {
    use frost_rerandomized::frost_core::{Field, Group};
    type C = reddsa::frost::redpallas::PallasBlake2b512;
    <<C as frost_rerandomized::frost_core::Ciphersuite>::Group as Group>::Field::deserialize(bytes)
        .ok()
}
