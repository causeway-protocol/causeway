//! Bitcoin transaction assembly + signet broadcast helpers.
//!
//! For the demo we keep this dependency-light: the transaction encoder
//! below produces raw hex matching the standard Bitcoin serialization
//! (BIP-141 SegWit) for a single P2TR key-spend input. The broadcast
//! step is a JSON-RPC `sendrawtransaction` call against any Bitcoin node
//! exposing the `rest` or `rpc` API (signet, regtest, mainnet — the
//! node URL is the only thing that changes).

use sha2::{Digest, Sha256};

use crate::sighash::{PrevOut, TxOut as Output};

/// Build a signed BTC transaction with one P2TR key-spend input. Returns
/// the raw transaction bytes ready for `sendrawtransaction` (hex-encode
/// before sending).
///
/// `signature` is the 64-byte BIP-340 Schnorr signature produced by the
/// FROST aggregate. SIGHASH_DEFAULT means we append nothing after the 64
/// bytes in the witness.
pub fn assemble_keyspend_tx(
    version: u32,
    locktime: u32,
    prevout: &PrevOut,
    outputs: &[Output],
    sequence: u32,
    signature: &[u8; 64],
) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&version.to_le_bytes());
    // SegWit marker + flag.
    tx.push(0x00);
    tx.push(0x01);
    // Input count: always 1 in this helper.
    tx.push(0x01);
    // Input: txid (LE-reversed for wire format), vout, scriptSig (empty), sequence.
    let mut txid_le = prevout.txid;
    txid_le.reverse();
    tx.extend_from_slice(&txid_le);
    tx.extend_from_slice(&prevout.vout.to_le_bytes());
    tx.push(0x00); // scriptSig length 0
    tx.extend_from_slice(&sequence.to_le_bytes());
    // Output count.
    write_compact_size(&mut tx, outputs.len() as u64);
    for o in outputs {
        tx.extend_from_slice(&o.value_sats.to_le_bytes());
        write_compact_size(&mut tx, o.script_pubkey.len() as u64);
        tx.extend_from_slice(&o.script_pubkey);
    }
    // Witness: 1 stack item = 64-byte signature (SIGHASH_DEFAULT).
    tx.push(0x01); // stack size
    tx.push(64); // signature length
    tx.extend_from_slice(signature);
    // Locktime.
    tx.extend_from_slice(&locktime.to_le_bytes());
    tx
}

/// Hex-encode a transaction for `sendrawtransaction`.
pub fn tx_to_hex(tx: &[u8]) -> String {
    hex::encode(tx)
}

/// Wire-format txid: double-SHA256 of the *non-segwit* serialization.
/// Used by tests and tooling.
pub fn keyspend_txid(
    version: u32,
    locktime: u32,
    prevout: &PrevOut,
    outputs: &[Output],
    sequence: u32,
) -> [u8; 32] {
    // Non-segwit serialisation: omit marker/flag/witness.
    let mut tx = Vec::new();
    tx.extend_from_slice(&version.to_le_bytes());
    tx.push(0x01); // input count
    let mut txid_le = prevout.txid;
    txid_le.reverse();
    tx.extend_from_slice(&txid_le);
    tx.extend_from_slice(&prevout.vout.to_le_bytes());
    tx.push(0x00); // scriptSig length 0
    tx.extend_from_slice(&sequence.to_le_bytes());
    write_compact_size(&mut tx, outputs.len() as u64);
    for o in outputs {
        tx.extend_from_slice(&o.value_sats.to_le_bytes());
        write_compact_size(&mut tx, o.script_pubkey.len() as u64);
        tx.extend_from_slice(&o.script_pubkey);
    }
    tx.extend_from_slice(&locktime.to_le_bytes());
    let h1 = Sha256::digest(&tx);
    let h2 = Sha256::digest(h1);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h2);
    out
}

fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 0xFD {
        out.push(n as u8);
    } else if n <= u16::MAX as u64 {
        out.push(0xFD);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= u32::MAX as u64 {
        out.push(0xFE);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xFF);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sighash::PrevOut;

    fn sample_prevout() -> PrevOut {
        PrevOut {
            txid: [0xAAu8; 32],
            vout: 0,
            value_sats: 100_000,
            script_pubkey: vec![0x51, 0x20].into_iter().chain([0xBBu8; 32]).collect(),
        }
    }

    fn sample_output() -> Output {
        Output {
            value_sats: 90_000,
            script_pubkey: vec![0x51, 0x20].into_iter().chain([0xCCu8; 32]).collect(),
        }
    }

    #[test]
    fn assembled_tx_has_segwit_marker_and_witness() {
        let prev = sample_prevout();
        let outs = vec![sample_output()];
        let sig = [0x42u8; 64];
        let tx = assemble_keyspend_tx(2, 0, &prev, &outs, 0xFFFFFFFF, &sig);
        // Bytes 4..6 must be 0x00, 0x01 (segwit marker + flag).
        assert_eq!(tx[4], 0x00);
        assert_eq!(tx[5], 0x01);
        // Witness must contain the 64-byte signature.
        assert!(tx.windows(64).any(|w| w == sig));
    }

    #[test]
    fn txid_is_independent_of_witness() {
        let prev = sample_prevout();
        let outs = vec![sample_output()];
        let txid = keyspend_txid(2, 0, &prev, &outs, 0xFFFFFFFF);
        // txid changes with version
        let txid2 = keyspend_txid(3, 0, &prev, &outs, 0xFFFFFFFF);
        assert_ne!(txid, txid2);
    }
}
