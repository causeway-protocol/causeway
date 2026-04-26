//! Reproduce the precompile failure offline. Take the same secp256k1
//! ix the CLI builds, run it through Solana's `verify` function, and
//! print the exact PrecompileError variant — the on-chain wrapper
//! collapses everything to `InvalidAccountIndex`, hiding the real
//! cause.

use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, SigningKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use sha3::{Digest, Keccak256};

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(bytes);
    let r = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

fn build_ix_bytes(addr: &[u8; 20], sig: &[u8; 64], recid: u8, msg: &[u8], tx_index: u8) -> Vec<u8> {
    const HEADER_LEN: usize = 1;
    const OFFSETS_LEN: usize = 11;
    const ADDR_LEN: usize = 20;
    const SIG_LEN: usize = 64;
    const RECID_LEN: usize = 1;
    let mut data =
        Vec::with_capacity(HEADER_LEN + OFFSETS_LEN + ADDR_LEN + SIG_LEN + RECID_LEN + msg.len());
    data.push(1u8);
    let eth_address_offset = (HEADER_LEN + OFFSETS_LEN) as u16;
    let signature_offset = eth_address_offset + ADDR_LEN as u16;
    let message_offset = signature_offset + SIG_LEN as u16 + RECID_LEN as u16;
    data.extend_from_slice(&signature_offset.to_le_bytes());
    data.push(tx_index);
    data.extend_from_slice(&eth_address_offset.to_le_bytes());
    data.push(tx_index);
    data.extend_from_slice(&message_offset.to_le_bytes());
    data.extend_from_slice(&(msg.len() as u16).to_le_bytes());
    data.push(tx_index);
    data.extend_from_slice(addr);
    data.extend_from_slice(sig);
    data.push(recid);
    data.extend_from_slice(msg);
    data
}

/// Manually run the same recovery libsecp256k1 does to find what the
/// signature ACTUALLY recovers to.
#[test]
fn manual_recover_from_live_operator_data() {
    use libsecp256k1::{Message, RecoveryId, Signature};
    let cases = [
        // (sig_hex 64, recid, msg_hex, expected_addr_hex)
        (
            "1ac928f173ecf69601cab35718507b524a345cae00c62d03d603b0fae7c5b5b648971c45fa81566dfed5c453e7c9e6229360488ddf16a45d557660921f56c763",
            0u8,
            "3a4513a19c977a4ace3c9bac4c5c5dba6290cb4504212b0daff63d3aca9182ff",
            "9b438b40f48600a579f74f8780da441999857e54",
        ),
    ];
    for (sig_hex, recid, msg_hex, expected_addr_hex) in cases {
        let sig_bytes = hex::decode(sig_hex).unwrap();
        let msg = hex::decode(msg_hex).unwrap();
        // Precompile keccak256-hashes the message then recovers.
        let mut h = Keccak256::new();
        h.update(&msg);
        let prehash = h.finalize();
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = match Signature::parse_standard_slice(&sig_arr) {
            Ok(s) => s,
            Err(e) => {
                println!("Signature::parse failed: {e:?}");
                continue;
            }
        };
        let rid = RecoveryId::parse(recid).unwrap();
        let m = Message::parse_slice(&prehash).unwrap();
        match libsecp256k1::recover(&m, &sig, &rid) {
            Ok(pk) => {
                let pk_serialized = pk.serialize();
                let xy = &pk_serialized[1..];
                let mut keccak = Keccak256::new();
                keccak.update(xy);
                let h = keccak.finalize();
                let recovered_addr_hex = hex::encode(&h[12..]);
                println!("expected={expected_addr_hex} recovered={recovered_addr_hex}");
            }
            Err(e) => println!("recover failed: {e:?}"),
        }
        // Also check the OTHER recid:
        let other = if recid == 0 { 1 } else { 0 };
        let rid_other = RecoveryId::parse(other).unwrap();
        if let Ok(pk) = libsecp256k1::recover(&m, &sig, &rid_other) {
            let pk_serialized = pk.serialize();
            let xy = &pk_serialized[1..];
            let mut keccak = Keccak256::new();
            keccak.update(xy);
            let h = keccak.finalize();
            println!("with recid={other}: recovered={}", hex::encode(&h[12..]));
        }
    }
}

/// Replays the actual operator-produced ix bytes captured from a live
/// run. Each entry is `(ix_data_hex, expected_addr_hex, sig_hex,
/// recid, msg_hex)`. If verify() fails, prints the variant.
#[test]
fn precompile_replays_live_operator_ix_data() {
    let cases = [
        ("012000000c000061002000009b438b40f48600a579f74f8780da441999857e541ac928f173ecf69601cab35718507b524a345cae00c62d03d603b0fae7c5b5b648971c45fa81566dfed5c453e7c9e6229360488ddf16a45d557660921f56c763003a4513a19c977a4ace3c9bac4c5c5dba6290cb4504212b0daff63d3aca9182ff", "9b438b40f48600a579f74f8780da441999857e54"),
        ("012000010c000161002000012a9d38ad35eceef786f6ba5b589a12d88a006ee7958eebaf0ad1409f013e3831d60f7c77805ef5289e01088a097b3d8c57791b452a53871be9e65358d9f4b392fadd1bfa0d1800a64ff95e38479d315dbe89d395013a4513a19c977a4ace3c9bac4c5c5dba6290cb4504212b0daff63d3aca9182ff", "2a9d38ad35eceef786f6ba5b589a12d88a006ee7"),
    ];
    let feature_set = solana_feature_set::FeatureSet::all_enabled();
    for (i, (ix_hex, addr_hex)) in cases.iter().enumerate() {
        let ix_data = hex::decode(ix_hex).unwrap();
        // The instruction_index in this captured data is `i` (matching
        // its position in the real tx). For verify, we need to pass an
        // instruction_datas array that has at least `i+1` entries; the
        // entry at position `i` must be this ix's data so the offsets
        // resolve correctly.
        let ix_index = ix_data[3]; // signature_instruction_index byte
        let mut instruction_datas: Vec<&[u8]> = vec![&[]; (ix_index as usize) + 1];
        instruction_datas[ix_index as usize] = &ix_data;
        let res = solana_secp256k1_program::verify(&ix_data, &instruction_datas, &feature_set);
        println!("ix[{i}] addr={addr_hex} ix_index={ix_index} verify={res:?}");
    }
}

#[test]
fn precompile_accepts_our_ix_for_real_signature() {
    // Generate a real secp256k1 keypair, build the ix exactly as the
    // CLI does, and call Solana's verify directly.
    let signer_bytes: [u8; 32] = [
        0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF, 0x10, 0x11,
        0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    ];
    let sk = SigningKey::from_bytes(&signer_bytes.into()).unwrap();
    let vk = sk.verifying_key();
    let pk_uncompressed = vk.to_encoded_point(false);
    let xy = &pk_uncompressed.as_bytes()[1..];
    let h = keccak256(xy);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&h[12..]);

    // Operator's attestation flow: payload_hash is whatever 32 bytes;
    // operator signs over keccak(payload_hash); precompile recomputes
    // that internally.
    let payload_hash = [0xA1u8; 32];
    let keccak_msg = keccak256(&payload_hash);
    let (sig, recid): (k256::ecdsa::Signature, RecoveryId) =
        sk.sign_prehash(&keccak_msg).unwrap();
    let sig_bytes = sig.to_bytes();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let recid_byte = recid.to_byte();

    let ix_data = build_ix_bytes(&addr, &sig_arr, recid_byte, &payload_hash, 0);

    // Run Solana's reference verifier.
    let feature_set = solana_feature_set::FeatureSet::all_enabled();
    let res = solana_secp256k1_program::verify(&ix_data, &[&ix_data], &feature_set);
    println!("verify result: {res:?}");
    println!("recid_byte: {recid_byte}");
    println!("sig low-S? r={} s={}", hex::encode(&sig_arr[..32]), hex::encode(&sig_arr[32..]));
    res.expect("precompile should accept a valid signature");
}
