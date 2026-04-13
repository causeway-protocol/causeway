//! BIP-341 Taproot key-path-spend sighash construction.
//!
//! Implements the SIGHASH_DEFAULT (= SIGHASH_ALL) case for a P2TR key-spend
//! input. We don't import `rust-bitcoin` to keep the dep tree small for M1;
//! the slimmed-down builder below covers exactly the input shape produced
//! by the Causeway tenant demo. Out of scope: script-path spends,
//! ANYONECANPAY, single-input partial sighashes — those are M2 features.
//!
//! Reference: BIP-341 "Common signature message" + "Common signature
//! message extension" (epoch 0).

use sha2::{Digest, Sha256};

use crate::tweak::tagged_hash;

/// One previous output committed in the sighash. Callers pass these for
/// every input in the transaction (BIP-341 mandates committing to all
/// prevouts under SIGHASH_DEFAULT).
#[derive(Clone, Debug)]
pub struct PrevOut {
    pub txid: [u8; 32],
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

/// One destination output of the spending transaction.
#[derive(Clone, Debug)]
pub struct TxOut {
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

/// Inputs to `bip341_keyspend_sighash`.
#[derive(Clone, Debug)]
pub struct SighashInputs<'a> {
    pub version: u32,
    pub locktime: u32,
    pub prevouts: &'a [PrevOut],
    pub outputs: &'a [TxOut],
    pub input_index: u32,
    /// Sequence numbers for every input (must match `prevouts` length).
    pub sequences: &'a [u32],
}

/// Compute a BIP-341 key-spend sighash with the SIGHASH_DEFAULT flag.
///
/// The output is the 32-byte message that the FROST signing round signs.
/// The matching signature is appended verbatim to the witness (no flag
/// suffix, since SIGHASH_DEFAULT is the witness's "no flag" case).
pub fn bip341_keyspend_sighash(inputs: &SighashInputs<'_>) -> [u8; 32] {
    assert_eq!(
        inputs.prevouts.len(),
        inputs.sequences.len(),
        "sequences must match prevouts"
    );

    // sha_prevouts: SHA256(concat of all (txid, vout)).
    let sha_prevouts = {
        let mut h = Sha256::new();
        for p in inputs.prevouts {
            h.update(p.txid);
            h.update(p.vout.to_le_bytes());
        }
        h.finalize()
    };

    // sha_amounts: SHA256(concat of all prevout values).
    let sha_amounts = {
        let mut h = Sha256::new();
        for p in inputs.prevouts {
            h.update(p.value_sats.to_le_bytes());
        }
        h.finalize()
    };

    // sha_scriptpubkeys: SHA256(concat of all (CompactSize(len) || script)).
    let sha_scriptpubkeys = {
        let mut h = Sha256::new();
        for p in inputs.prevouts {
            write_compact_size(&mut h, p.script_pubkey.len() as u64);
            h.update(&p.script_pubkey);
        }
        h.finalize()
    };

    // sha_sequences: SHA256(concat of all sequence numbers).
    let sha_sequences = {
        let mut h = Sha256::new();
        for &s in inputs.sequences {
            h.update(s.to_le_bytes());
        }
        h.finalize()
    };

    // sha_outputs: SHA256(concat of all (value || CompactSize(spk_len) || spk)).
    let sha_outputs = {
        let mut h = Sha256::new();
        for o in inputs.outputs {
            h.update(o.value_sats.to_le_bytes());
            write_compact_size(&mut h, o.script_pubkey.len() as u64);
            h.update(&o.script_pubkey);
        }
        h.finalize()
    };

    // Build the BIP-341 sighash message:
    //   epoch (1 byte = 0x00)
    //   hash_type (1 byte = 0x00 = SIGHASH_DEFAULT)
    //   nVersion (u32 LE)
    //   nLockTime (u32 LE)
    //   sha_prevouts (32)
    //   sha_amounts (32)
    //   sha_scriptpubkeys (32)
    //   sha_sequences (32)
    //   sha_outputs (32)
    //   spend_type (1 byte: 0 = no annex, key-path)
    //   input_index (u32 LE)
    let mut msg = Vec::with_capacity(174);
    msg.push(0x00); // epoch
    msg.push(0x00); // hash_type SIGHASH_DEFAULT
    msg.extend_from_slice(&inputs.version.to_le_bytes());
    msg.extend_from_slice(&inputs.locktime.to_le_bytes());
    msg.extend_from_slice(sha_prevouts.as_slice());
    msg.extend_from_slice(sha_amounts.as_slice());
    msg.extend_from_slice(sha_scriptpubkeys.as_slice());
    msg.extend_from_slice(sha_sequences.as_slice());
    msg.extend_from_slice(sha_outputs.as_slice());
    msg.push(0x00); // spend_type: bit 0 = annex, bit 1 = script-path; both off
    msg.extend_from_slice(&inputs.input_index.to_le_bytes());

    tagged_hash(b"TapSighash", &msg)
}

/// Bitcoin "compact size" varint encoding. Used for script-pubkey lengths.
fn write_compact_size(h: &mut sha2::Sha256, n: u64) {
    if n < 0xFD {
        h.update([n as u8]);
    } else if n <= u16::MAX as u64 {
        h.update([0xFD]);
        h.update((n as u16).to_le_bytes());
    } else if n <= u32::MAX as u64 {
        h.update([0xFE]);
        h.update((n as u32).to_le_bytes());
    } else {
        h.update([0xFF]);
        h.update(n.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_prevout() -> PrevOut {
        PrevOut {
            txid: [0xAAu8; 32],
            vout: 0,
            value_sats: 100_000,
            script_pubkey: vec![0x51, 0x20].into_iter().chain([0xBBu8; 32]).collect(),
        }
    }

    fn sample_output() -> TxOut {
        TxOut {
            value_sats: 90_000,
            script_pubkey: vec![0x51, 0x20].into_iter().chain([0xCCu8; 32]).collect(),
        }
    }

    #[test]
    fn sighash_is_deterministic() {
        let prevouts = vec![sample_prevout()];
        let outputs = vec![sample_output()];
        let sequences = vec![0xFFFFFFFFu32];
        let inputs = SighashInputs {
            version: 2,
            locktime: 0,
            prevouts: &prevouts,
            outputs: &outputs,
            input_index: 0,
            sequences: &sequences,
        };
        let h1 = bip341_keyspend_sighash(&inputs);
        let h2 = bip341_keyspend_sighash(&inputs);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
    }

    #[test]
    fn sighash_changes_with_output_value() {
        let prevouts = vec![sample_prevout()];
        let mut outputs = vec![sample_output()];
        let sequences = vec![0xFFFFFFFFu32];
        let inputs1 = SighashInputs {
            version: 2,
            locktime: 0,
            prevouts: &prevouts,
            outputs: &outputs,
            input_index: 0,
            sequences: &sequences,
        };
        let h1 = bip341_keyspend_sighash(&inputs1);
        outputs[0].value_sats = 80_000;
        let inputs2 = SighashInputs {
            version: 2,
            locktime: 0,
            prevouts: &prevouts,
            outputs: &outputs,
            input_index: 0,
            sequences: &sequences,
        };
        let h2 = bip341_keyspend_sighash(&inputs2);
        assert_ne!(h1, h2);
    }

    #[test]
    fn sighash_changes_with_input_index() {
        let prevouts = vec![sample_prevout(), sample_prevout()];
        let outputs = vec![sample_output()];
        let sequences = vec![0xFFFFFFFFu32, 0xFFFFFFFEu32];
        let h1 = bip341_keyspend_sighash(&SighashInputs {
            version: 2,
            locktime: 0,
            prevouts: &prevouts,
            outputs: &outputs,
            input_index: 0,
            sequences: &sequences,
        });
        let h2 = bip341_keyspend_sighash(&SighashInputs {
            version: 2,
            locktime: 0,
            prevouts: &prevouts,
            outputs: &outputs,
            input_index: 1,
            sequences: &sequences,
        });
        assert_ne!(h1, h2);
    }
}
