//! Validates the two-phase session pattern by driving 5-of-7 ECDSA
//! signing in-process through the SAME modules the gRPC handlers
//! use:
//!
//!   build_presign_driver  — operator/src/ecdsa/presign_session.rs
//!   apply_tweak           — same
//!   wire encode/decode    — operator/src/ecdsa/wire.rs
//!
//! If this passes, the production gRPC handlers (which wrap these
//! same primitives behind a tonic Request/Response shell) will work
//! over the network too.

use cait_sith::protocol::{run_protocol, Action, Participant, Protocol};
use cait_sith::triples::deal;
use cait_sith::{keygen, sign, FullSignature, KeygenOutput, PresignOutput};
use causeway_operator::ecdsa::presign_session::{apply_tweak, build_presign_driver, compute_eth_causeway_tweak};
use causeway_operator::ecdsa::wire::{
    decode_triple_pub, decode_triple_share, encode_triple_pub, encode_triple_share,
};
use ecdsa::Signature;
use k256::ecdsa::{signature::Verifier, VerifyingKey};
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::scalar::FromUintUnchecked;
use k256::{PublicKey, Scalar, Secp256k1, U256};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const N: usize = 7;
const K: usize = 5;

#[test]
fn two_phase_session_produces_verifying_signature() {
    // ---- DKG ----
    let participants: Vec<Participant> = (0..N as u32).map(Participant::from).collect();
    let dkg_protos: Vec<(Participant, Box<dyn Protocol<Output = KeygenOutput<Secp256k1>>>)> =
        participants
            .iter()
            .map(|&p| {
                let proto = keygen::<Secp256k1>(&participants, p, K).unwrap();
                (
                    p,
                    Box::new(proto) as Box<dyn Protocol<Output = KeygenOutput<Secp256k1>>>,
                )
            })
            .collect();
    let dkg_outputs: HashMap<Participant, KeygenOutput<Secp256k1>> =
        run_protocol(dkg_protos).unwrap().into_iter().collect();
    let group_pk = dkg_outputs[&participants[0]].public_key;

    // ---- Coordinator picks subset, derives tweak, deals triples ----
    let subset: Vec<Participant> = participants[..K].to_vec();
    let tenant: [u8; 32] = [0x42; 32];
    let path_canonical = b"\x01\x05alice";
    let tweak = compute_eth_causeway_tweak(&tenant, path_canonical);
    let expected_tweaked_pk = apply_tweak(&dkg_outputs[&subset[0]], tweak).public_key;

    let mut rng = OsRng;
    let (triple0_pub, triple0_shares) = deal::<Secp256k1>(&mut rng, &subset, K);
    let (triple1_pub, triple1_shares) = deal::<Secp256k1>(&mut rng, &subset, K);

    // Round-trip through the wire format to mirror what gRPC does.
    let triple0_pub_wire = encode_triple_pub(&triple0_pub).unwrap();
    let triple1_pub_wire = encode_triple_pub(&triple1_pub).unwrap();
    let triple0_share_wire: Vec<Vec<u8>> = triple0_shares.iter().map(encode_triple_share).collect();
    let triple1_share_wire: Vec<Vec<u8>> = triple1_shares.iter().map(encode_triple_share).collect();

    // ---- Phase A: build presign drivers via production module ----
    let mut presign_drivers: HashMap<
        Participant,
        Box<dyn Protocol<Output = PresignOutput<Secp256k1>>>,
    > = HashMap::new();
    for (i, &p) in subset.iter().enumerate() {
        let triple0_share = decode_triple_share(&triple0_share_wire[i]).unwrap();
        let triple1_share = decode_triple_share(&triple1_share_wire[i]).unwrap();
        let triple0_pub_dec = decode_triple_pub(&triple0_pub_wire).unwrap();
        let triple1_pub_dec = decode_triple_pub(&triple1_pub_wire).unwrap();

        let (driver, tweaked_pk) = build_presign_driver(
            &dkg_outputs[&p],
            p,
            &subset,
            K,
            &tenant,
            path_canonical,
            (triple0_share, triple0_pub_dec),
            (triple1_share, triple1_pub_dec),
        )
        .unwrap();
        assert_eq!(tweaked_pk, expected_tweaked_pk);
        // Production code wraps in `Box<dyn Protocol + Send>`; the
        // test only needs `Box<dyn Protocol>` so we transmute the
        // bound away by re-boxing without Send.
        let proto: Box<dyn Protocol<Output = PresignOutput<Secp256k1>>> = driver;
        presign_drivers.insert(p, proto);
    }

    // Pump presign to completion.
    let presign_outputs = run_round_robin(presign_drivers, &subset);
    println!("presign complete for {} operators", presign_outputs.len());

    // ---- Phase B: sign with stashed PresignOutputs ----
    let msg = b"two-phase via production modules";
    let msg_hash = sha256_scalar(msg);
    let mut sign_drivers: HashMap<
        Participant,
        Box<dyn Protocol<Output = FullSignature<Secp256k1>>>,
    > = HashMap::new();
    for &p in &subset {
        let presign_out = presign_outputs[&p].clone();
        let proto = sign::<Secp256k1>(&subset, p, expected_tweaked_pk, presign_out, msg_hash).unwrap();
        sign_drivers.insert(
            p,
            Box::new(proto) as Box<dyn Protocol<Output = FullSignature<Secp256k1>>>,
        );
    }
    let sigs = run_round_robin(sign_drivers, &subset);
    let sig = sigs[&subset[0]].clone();

    // ---- Verify ----
    let r = {
        let x = sig.big_r.x();
        Scalar::from_uint_unchecked(U256::from_be_slice(&x))
    };
    let signature = Signature::from_scalars(r, sig.s).unwrap();
    let pk_full = PublicKey::from_affine(expected_tweaked_pk).unwrap();
    let vk = VerifyingKey::from(&pk_full);
    vk.verify(msg, &signature).expect("must verify under tweaked pk");

    // Negative: must NOT verify under untweaked pk.
    let untweaked_full = PublicKey::from_affine(group_pk).unwrap();
    let untweaked_vk = VerifyingKey::from(&untweaked_full);
    assert!(untweaked_vk.verify(msg, &signature).is_err());
}

fn run_round_robin<T: Clone>(
    mut drivers: HashMap<Participant, Box<dyn Protocol<Output = T>>>,
    subset: &[Participant],
) -> HashMap<Participant, T> {
    let mut outputs: HashMap<Participant, T> = HashMap::new();
    let mut iter = 0;
    let max_iter = 100_000;
    while outputs.len() < subset.len() && iter < max_iter {
        iter += 1;
        for &p in subset {
            if outputs.contains_key(&p) {
                continue;
            }
            loop {
                let driver = drivers.get_mut(&p).unwrap();
                match driver.poke().unwrap() {
                    Action::Wait => break,
                    Action::SendMany(d) => {
                        for &q in subset {
                            if q != p {
                                if let Some(other) = drivers.get_mut(&q) {
                                    other.message(p, d.clone());
                                }
                            }
                        }
                    }
                    Action::SendPrivate(to, d) => {
                        if let Some(other) = drivers.get_mut(&to) {
                            other.message(p, d);
                        }
                    }
                    Action::Return(out) => {
                        outputs.insert(p, out);
                        break;
                    }
                }
            }
        }
    }
    assert_eq!(outputs.len(), subset.len(), "all drivers must finish");
    outputs
}

fn sha256_scalar(msg: &[u8]) -> Scalar {
    let mut h = Sha256::new();
    h.update(msg);
    let bytes = h.finalize();
    Scalar::from_uint_unchecked(U256::from_be_slice(&bytes))
}
