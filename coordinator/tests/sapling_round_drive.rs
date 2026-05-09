//! Drive `coordinator::sapling::round::run_sapling_round` against
//! 7 in-process tonic servers running the operator's
//! `ReddsaSigningService`. End-to-end FROST round through the
//! coordinator's public driver entry point.

use std::sync::Arc;
use std::time::Duration;

use causeway_coordinator::sapling::round::{run_sapling_round, SaplingRoundInputs};
use causeway_operator::sapling::grpc::ReddsaSigningService;
use causeway_operator::sapling::handler::SaplingHandler;
use causeway_reddsa::sapling;
use causeway_reddsa::share::SaplingShareFile;
use causeway_reddsa::wire::reddsa_signing_server::ReddsaSigningServer;
use rand::thread_rng;
use reddsa::frost::redjubjub::keys;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coordinator_drives_5_of_7_sapling_round_against_real_operators() {
    let mut rng = thread_rng();
    let (shares, pubkey_package) =
        keys::generate_with_dealer(7, 5, keys::IdentifierList::Default, &mut rng).expect("dkg");

    let mut endpoints: Vec<String> = Vec::new();
    for (id, share) in shares.into_iter() {
        let kp = sapling::KeyPackage::try_from(share).expect("kp");
        let pid = causeway_reddsa::share::identifier_to_u16(&id).expect("pid");
        let file = SaplingShareFile::from_packages(pid, &kp, &pubkey_package).expect("share file");
        let handler = Arc::new(SaplingHandler::from_share_file(file).expect("handler"));
        let svc = ReddsaSigningService::new(handler);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let stream = TcpListenerStream::new(listener);
        tokio::spawn(async move {
            Server::builder()
                .add_service(ReddsaSigningServer::new(svc))
                .serve_with_incoming(stream)
                .await
                .expect("serve");
        });
        endpoints.push(format!("http://127.0.0.1:{}", addr.port()));
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut endpoints_arr: [String; 7] = Default::default();
    for (i, e) in endpoints.into_iter().enumerate() {
        endpoints_arr[i] = e;
    }

    // round_id and sighash are deliberately DISTINCT to guard against
    // the regression where the operator signed round_id and the
    // coordinator-side aggregate happened to also use round_id as the
    // message — that combination silently passed FROST aggregate
    // verification but `Spend::apply_signature` (which verifies
    // against the v5 shielded sighash) rejected the signature.
    let mut round_id = [0u8; 32];
    round_id[0] = 0xC3;
    let mut sighash = [0u8; 32];
    sighash[0] = 0xA1;

    // Pick a fresh α for this round; the test verifies the aggregated
    // sig under the rerandomized vk this α produces, so any uniform
    // scalar works.
    let mut alpha_bytes = [0u8; 32];
    alpha_bytes[0] = 0x42;
    alpha_bytes[31] &= 0x3F; // clamp top bits so the bytes parse as a Jubjub scalar.

    let outcome = run_sapling_round(SaplingRoundInputs {
        round_id,
        sighash_to_sign: sighash,
        operator_endpoints: &endpoints_arr,
        participating_bitmask: 0b001_1111, // first 5
        pubkey_package: &pubkey_package,
        alpha_bytes,
    })
    .await
    .expect("run_sapling_round");

    sapling::verify_as_sapling_spend_auth(outcome.rk, outcome.signature, &sighash)
        .expect("aggregated signature must verify under rk against sighash");
}
