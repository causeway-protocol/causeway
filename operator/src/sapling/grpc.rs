//! Operator-side ReddsaSigning gRPC service. Drives FROST-RedJubjub
//! (Sapling) round-1 commit + round-2 sign through the operator's
//! `SaplingHandler`, with wire serialization via
//! `causeway_reddsa::wire_codec`.

use std::collections::BTreeMap;
use std::sync::Arc;

use causeway_reddsa::sapling;
use causeway_reddsa::share::identifier_to_u16;
use causeway_reddsa::wire::reddsa_signing_server::ReddsaSigning;
use causeway_reddsa::wire::{
    BeginReddsaRoundOutcome, BeginReddsaRoundRequest, BeginReddsaRoundResponse, Pool,
    SubmitReddsaRound2Request, SubmitReddsaRound2Response, SubmitReddsaShareOutcome,
};
use causeway_reddsa::wire_codec::{
    decode_sapling_commitment, encode_sapling_commitment, encode_sapling_signature_share,
};
use frost_rerandomized::RandomizedParams;
use rand::rngs::OsRng;
use tokio::sync::Mutex;
use tonic::{Request, Response, Status};

use crate::sapling::handler::SaplingHandler;

/// Per-round transient state. In production this maps to a
/// transcript-DB row keyed by `(round_id, vault_id)`. v0.1 in-memory.
pub struct ReddsaRoundState {
    pub randomizers: BTreeMap<[u8; 32], [u8; 32]>,
    /// Sighash the operator commits to in round 1 and signs in round
    /// 2. Stored alongside the randomizer because round_id is only an
    /// operator-side session label — it is NOT what FROST signs.
    pub sighashes: BTreeMap<[u8; 32], [u8; 32]>,
}

pub struct ReddsaSigningService {
    pub sapling_handler: Arc<SaplingHandler>,
    pub round_state: Arc<Mutex<ReddsaRoundState>>,
}

impl ReddsaSigningService {
    pub fn new(sapling_handler: Arc<SaplingHandler>) -> Self {
        Self {
            sapling_handler,
            round_state: Arc::new(Mutex::new(ReddsaRoundState {
                randomizers: BTreeMap::new(),
                sighashes: BTreeMap::new(),
            })),
        }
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
        if pool != Pool::Sapling {
            return Err(Status::unimplemented(
                "Pool::Sapling supported; Orchard plumbs same shape",
            ));
        }

        if req.randomizer_bytes.len() != 32 {
            return Err(Status::invalid_argument(
                "randomizer_bytes must be 32 bytes (Jubjub scalar little-endian)",
            ));
        }
        let mut randomizer_arr = [0u8; 32];
        randomizer_arr.copy_from_slice(&req.randomizer_bytes);

        if req.sighash_to_sign.len() != 32 {
            return Err(Status::invalid_argument(
                "sighash_to_sign must be 32 bytes",
            ));
        }
        let mut sighash_arr = [0u8; 32];
        sighash_arr.copy_from_slice(&req.sighash_to_sign);

        {
            let mut state = self.round_state.lock().await;
            state.randomizers.insert(round_id_arr, randomizer_arr);
            state.sighashes.insert(round_id_arr, sighash_arr);
        }

        let commitment = {
            let mut rng = OsRng;
            self.sapling_handler
                .round1_commit(round_id_arr, &mut rng)
                .await
                .map_err(|e| Status::internal(format!("round1 commit: {e}")))?
        };

        let commitment_bytes = encode_sapling_commitment(&commitment).to_vec();
        let participant_id = identifier_to_u16(&self.sapling_handler.identifier().await)
            .map_err(|e| Status::internal(format!("identifier_to_u16: {e}")))?
            as u32;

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
        if pool != Pool::Sapling {
            return Err(Status::unimplemented("Pool::Sapling only"));
        }

        let mut commitments: BTreeMap<sapling::Identifier, sapling::SigningCommitments> =
            BTreeMap::new();
        for c in &req.commitments {
            let id = sapling::Identifier::try_from(c.participant_id as u16).map_err(|e| {
                Status::invalid_argument(format!("identifier {}: {e}", c.participant_id))
            })?;
            let commitment = decode_sapling_commitment(&c.commitment_bytes)
                .map_err(|e| Status::invalid_argument(format!("decode commitment: {e}")))?;
            commitments.insert(id, commitment);
        }

        let (randomizer_arr, sighash_arr) = {
            let state = self.round_state.lock().await;
            let randomizer = *state
                .randomizers
                .get(&round_id_arr)
                .ok_or_else(|| Status::failed_precondition("no randomizer for round_id"))?;
            let sighash = *state
                .sighashes
                .get(&round_id_arr)
                .ok_or_else(|| Status::failed_precondition("no sighash for round_id"))?;
            (randomizer, sighash)
        };

        // FROST signs `sighash` (the v5 shielded sighash committed in
        // round 1). round_id is only a session key, not the message.
        let signing_package = causeway_reddsa::wire_codec::build_sapling_signing_package(
            commitments,
            &sighash_arr,
        );

        let pp = self.sapling_handler.pubkey_package().await;
        let randomizer = scalar_from_bytes(&randomizer_arr)
            .ok_or_else(|| Status::internal("randomizer scalar deserialize"))?;
        let real_params = RandomizedParams::from_randomizer(&pp, randomizer);
        let randomizer_point = real_params.randomizer_point();

        let share = self
            .sapling_handler
            .round2_sign(round_id_arr, &signing_package, randomizer_point)
            .await
            .map_err(|e| Status::internal(format!("round2 sign: {e}")))?;

        let signature_share_bytes = encode_sapling_signature_share(&share).to_vec();
        let participant_id = identifier_to_u16(&self.sapling_handler.identifier().await)
            .map_err(|e| Status::internal(format!("identifier_to_u16: {e}")))?
            as u32;

        Ok(Response::new(SubmitReddsaRound2Response {
            outcome: SubmitReddsaShareOutcome::Ok as i32,
            signature_share_bytes,
            participant_id,
        }))
    }
}

fn scalar_from_bytes(
    bytes: &[u8; 32],
) -> Option<frost_rerandomized::frost_core::Scalar<reddsa::frost::redjubjub::JubjubBlake2b512>>
{
    use frost_rerandomized::frost_core::{Field, Group};
    type C = reddsa::frost::redjubjub::JubjubBlake2b512;
    <<C as frost_rerandomized::frost_core::Ciphersuite>::Group as Group>::Field::deserialize(bytes)
        .ok()
}
