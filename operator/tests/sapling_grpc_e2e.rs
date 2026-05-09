//! End-to-end test: 7 ReddsaSigningService instances behind real
//! tonic servers + a coordinator-shaped client driving them through
//! BeginReddsaRound + SubmitReddsaRound2. Output must aggregate to a
//! valid Sapling spend-auth signature.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use causeway_operator::sapling::grpc::ReddsaSigningService;
use causeway_operator::sapling::handler::SaplingHandler;
use causeway_reddsa::sapling;
use causeway_reddsa::share::SaplingShareFile;
use causeway_reddsa::wire::reddsa_signing_client::ReddsaSigningClient;
use causeway_reddsa::wire::reddsa_signing_server::ReddsaSigningServer;
use causeway_reddsa::wire::{
    BeginReddsaRoundRequest, Pool, ReddsaCommitment, ReddsaRoundId, SubmitReddsaRound2Request,
};
use causeway_reddsa::wire_codec::{decode_sapling_signature_share, decode_sapling_commitment};
use frost_rerandomized::RandomizedParams;
use rand::thread_rng;
use reddsa::frost::redjubjub::{self as frost_jub, keys};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Channel, Server};

const N_OP: u16 = 7;
const T_SIG: u16 = 5;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_grpc_round_produces_valid_sapling_spend_auth_sig() {
    let mut rng = thread_rng();

    // 1. Dealer keygen for 7 operators.
    let (shares, pubkey_package) =
        keys::generate_with_dealer(N_OP, T_SIG, keys::IdentifierList::Default, &mut rng)
            .expect("dkg");

    // 2. Start 7 in-process tonic servers, one per operator. Each
    //    holds a SaplingHandler with its share.
    let mut endpoints: Vec<String> = Vec::new();
    let mut id_for_slot: Vec<sapling::Identifier> = Vec::new();

    for (id, share) in shares.into_iter() {
        let kp = sapling::KeyPackage::try_from(share).expect("kp");
        let pid = causeway_reddsa::share::identifier_to_u16(&id).expect("pid");
        let file = SaplingShareFile::from_packages(pid, &kp, &pubkey_package).expect("share file");
        let handler = Arc::new(SaplingHandler::from_share_file(file).expect("handler"));
        let svc = ReddsaSigningService::new(handler);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let stream = TcpListenerStream::new(listener);

        tokio::spawn(async move {
            Server::builder()
                .add_service(ReddsaSigningServer::new(svc))
                .serve_with_incoming(stream)
                .await
                .expect("tonic serve");
        });
        endpoints.push(format!("http://127.0.0.1:{}", addr.port()));
        id_for_slot.push(id);
    }

    // Give servers a beat to come up.
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 3. Coordinator-shaped client picks the first 5 operators.
    let participating_slots: Vec<usize> = (0..T_SIG as usize).collect();

    let randomized_params = RandomizedParams::new(&pubkey_package, &mut rng);
    let randomizer_bytes: [u8; 32] = {
        use frost_rerandomized::frost_core::{Field, Group};
        type C = reddsa::frost::redjubjub::JubjubBlake2b512;
        <<C as frost_rerandomized::frost_core::Ciphersuite>::Group as Group>::Field::serialize(
            randomized_params.randomizer(),
        )
    };

    // round_id is the operator-side session key only; the actual
    // signing message is `sighash_to_sign`. They are deliberately
    // DIFFERENT bytes in this test to guard against the regression
    // where the operator signed round_id and the coordinator-side
    // aggregate happened to also use round_id as the message.
    let mut round_id_arr = [0u8; 32];
    round_id_arr.copy_from_slice(b"causeway: sapling round-id  v01 ");
    let mut sighash_arr = [0u8; 32];
    sighash_arr.copy_from_slice(b"causeway: sapling sighash    v01");

    // Round 1 fan-out.
    let mut commitments_wire: Vec<(sapling::Identifier, Vec<u8>)> = Vec::new();
    for &slot in &participating_slots {
        let endpoint = endpoints[slot].clone();
        let channel = Channel::from_shared(endpoint.clone())
            .expect("uri")
            .connect()
            .await
            .expect("connect");
        let mut client = ReddsaSigningClient::new(channel);
        let resp = client
            .begin_reddsa_round(BeginReddsaRoundRequest {
                round_id: Some(ReddsaRoundId { bytes: round_id_arr.to_vec() }),
                pool: Pool::Sapling as i32,
                attempt_index: 0,
                signing_request_pda: vec![0u8; 32],
                participating_operators_bitmask: 0b1_1111,
                sighash_to_sign: sighash_arr.to_vec(),
                randomizer_bytes: randomizer_bytes.to_vec(),
            })
            .await
            .expect("begin")
            .into_inner();
        commitments_wire.push((id_for_slot[slot], resp.commitment_bytes));
    }

    // Build the commitments list to fan out to round-2.
    let commitments_list: Vec<ReddsaCommitment> = commitments_wire
        .iter()
        .map(|(id, bytes)| ReddsaCommitment {
            participant_id: causeway_reddsa::share::identifier_to_u16(id).unwrap() as u32,
            commitment_bytes: bytes.clone(),
        })
        .collect();

    // Round 2 fan-out.
    let mut signature_shares: HashMap<sapling::Identifier, sapling::SignatureShare> =
        HashMap::new();
    for &slot in &participating_slots {
        let endpoint = endpoints[slot].clone();
        let channel = Channel::from_shared(endpoint.clone())
            .expect("uri")
            .connect()
            .await
            .expect("connect");
        let mut client = ReddsaSigningClient::new(channel);
        let resp = client
            .submit_reddsa_round2(SubmitReddsaRound2Request {
                round_id: Some(ReddsaRoundId { bytes: round_id_arr.to_vec() }),
                pool: Pool::Sapling as i32,
                commitments: commitments_list.clone(),
            })
            .await
            .expect("submit")
            .into_inner();
        let share = decode_sapling_signature_share(&resp.signature_share_bytes).expect("decode share");
        signature_shares.insert(id_for_slot[slot], share);
    }

    // Aggregate with the same SigningPackage the operators built.
    let mut commitments_map: BTreeMap<sapling::Identifier, sapling::SigningCommitments> =
        BTreeMap::new();
    for (id, bytes) in commitments_wire.iter() {
        commitments_map.insert(*id, decode_sapling_commitment(bytes).expect("decode"));
    }
    // Aggregate against the actual SIGHASH (not round_id) — this is
    // what FROST signed; round_id is just the session key.
    let signing_package = frost_jub::SigningPackage::new(commitments_map, &sighash_arr);

    let group_signature = sapling::aggregate(
        &signing_package,
        &signature_shares,
        &pubkey_package,
        &randomized_params,
    )
    .expect("aggregate");

    let sig_bytes: [u8; 64] = group_signature.serialize().as_slice().try_into().unwrap();
    let rk_bytes: [u8; 32] = randomized_params
        .randomized_group_public_key()
        .serialize()
        .as_slice()
        .try_into()
        .unwrap();
    sapling::verify_as_sapling_spend_auth(rk_bytes, sig_bytes, &sighash_arr)
        .expect("aggregated signature must verify as Sapling spend-auth");
}
