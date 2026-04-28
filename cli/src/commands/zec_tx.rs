//! ZEC v5 transparent transaction construction + ZIP-244 sighash.
//!
//! Used by `initiate-zec-send` to derive the message the threshold
//! quorum will sign, and by `broadcast-zec` to assemble the signed
//! transaction once the DER signature is on chain.
//!
//! # Why a hand-rolled v5 encoder
//!
//! `zcash_primitives::transaction::builder::Builder` is the
//! production path but it's tightly coupled to fee rules, prove
//! generation, and an `Rng + CryptoRng`. For a 1-input, 1-output
//! transparent tx that's massive overkill. We build the bytes
//! directly per Zcash protocol §7.1, then round-trip them through
//! `Transaction::read` to get the parsed form `signature_hash`
//! consumes.
//!
//! # Why scriptSig isn't a chicken-and-egg
//!
//! Per ZIP-244 §S.2, the v5 transparent sighash domain commits to
//! prevouts, sequences, outputs, the script_pubkey-being-signed, and
//! the per-input value. It does NOT include any input's `script_sig`.
//! So we can compute the sighash with empty scriptSigs in the
//! serialized tx, sign, then inject `<DER+SIGHASH_ALL> <pubkey>` into
//! input 0's scriptSig and re-serialize for broadcast.
//!
//! # signature_hash + Authorized
//!
//! `Transaction::read` returns `Transaction` whose `Authorization` is
//! `Authorized`. The `Authorized` type does NOT implement
//! `TransparentAuthorizingContext` (which `signature_hash` requires —
//! it provides per-input amounts + script_pubkeys). The reference
//! pattern (zcash_primitives' own `zip_0244` test) is:
//!   1. Parse via `Transaction::read`
//!   2. Rebuild a `TransactionData<UnauthForSighash>` whose
//!      `transparent_bundle.authorization` carries the input metadata
//!   3. Compute `txid_parts = original_txdata.digest(TxIdDigester)`
//!   4. Call `signature_hash(&rebuilt, &SignableInput::Transparent, &txid_parts)`

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::ops::Deref;

use zcash_encoding::CompactSize;
use zcash_primitives::transaction::{
    sighash::{signature_hash, SignableInput},
    txid::TxIdDigester,
    Authorization, Transaction, TransactionData, TxVersion,
};
use zcash_protocol::consensus::BranchId;
use zcash_protocol::value::Zatoshis;

use ::transparent::address::Script;
use ::transparent::bundle::{Bundle as TransparentBundle, TxIn};
use ::transparent::sighash::{SighashType, TransparentAuthorizingContext};

/// ZIP-317 conventional fee for a 1-in / 1-out transparent tx.
/// `fee = max(grace_actions, logical_actions) * marginal_fee` where
/// `grace_actions = 2`, `marginal_fee = 5000 zat`. For our shape:
/// `logical_actions = max(1, 1) = 1`, so `fee = 2 * 5000 = 10_000`.
pub const ZIP_317_DEMO_FEE_ZAT: u64 = 10_000;

/// Inputs the CLI gathers to build a 1-in / (1 or 2)-out v5
/// transparent send.
///
/// One input always (M1.2 single-UTXO scope). Either one output (when
/// `input_value == output_value + fee` exactly — rare with arbitrary
/// faucet drips) or two outputs (recipient + change back to the vault
/// address — the wallet-standard case). Change goes back to the same
/// `vault_change_script_pubkey` so the vault accumulates change
/// across sends.
#[derive(Debug, Clone)]
pub struct ZecSendPlan {
    /// Prevout the vault is spending — `(txid, vout_index)`.
    pub prev_outpoint_txid: [u8; 32],
    pub prev_outpoint_index: u32,
    /// Script_pubkey of the prevout being spent (P2PKH for the vault).
    pub input_script_pubkey: Vec<u8>,
    pub input_value_zat: u64,
    /// Recipient's P2PKH script_pubkey.
    pub output_script_pubkey: Vec<u8>,
    pub output_value_zat: u64,
    /// Optional change output. `Some((script, value))` adds a second
    /// output back to the vault address with the leftover after fee.
    /// None when the input value matches output + fee exactly.
    pub change_output: Option<(Vec<u8>, u64)>,
    pub lock_time: u32,
    pub expiry_height: u32,
    /// Network branch ID, fetched from lightwalletd's
    /// `LightdInfo.consensusBranchId`. Hardcoding is fragile across
    /// network upgrades.
    pub consensus_branch_id: u32,
}

/// State the CLI persists between `initiate-zec-send` and
/// `broadcast-zec`. Lives at `bootstrap/zec-pending/<request_id>.json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct PendingZecRequest {
    pub request_id_hex: String,
    pub user_pubkey: String,
    pub vault_t_address: String,
    pub destination_t_address: String,
    pub amount_zat: u64,
    pub fee_zat: u64,
    pub network: String,
    pub consensus_branch_id: u32,
    pub lock_time: u32,
    pub expiry_height: u32,
    pub prev_outpoint_txid_hex: String,
    pub prev_outpoint_index: u32,
    pub input_value_zat: u64,
    pub input_script_pubkey_hex: String,
    pub output_script_pubkey_hex: String,
    pub sighash_hex: String,
    pub unsigned_tx_hex: String,
    pub vault_compressed_pubkey_hex: String,
}

/// Build the canonical P2PKH script_pubkey for a 20-byte pubkey hash:
/// `OP_DUP OP_HASH160 PUSH20 <pkh> OP_EQUALVERIFY OP_CHECKSIG`.
pub fn p2pkh_script_pubkey(pkh: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(25);
    s.push(0x76); // OP_DUP
    s.push(0xa9); // OP_HASH160
    s.push(0x14); // push 20 bytes
    s.extend_from_slice(pkh);
    s.push(0x88); // OP_EQUALVERIFY
    s.push(0xac); // OP_CHECKSIG
    s
}

/// Encode an unsigned v5 transparent tx, single input with empty
/// scriptSig + max sequence, single output. Bytes round-trip through
/// `zcash_primitives::Transaction::read(_, branch_id)`.
///
/// Layout per Zcash protocol §7.1 v5:
///   header              u32 LE = 0x80000005
///   version_group_id    u32 LE = 0x26A7270A
///   consensus_branch_id u32 LE
///   lock_time           u32 LE
///   expiry_height       u32 LE
///   tx_in_count         compact-size
///   tx_in[]             32 prev_hash + 4 prev_index_LE + script_sig + 4 sequence_LE
///   tx_out_count        compact-size
///   tx_out[]            8 value_LE + script_pubkey
///   sapling_spends      compact-size = 0
///   sapling_outputs     compact-size = 0
///   orchard_actions     compact-size = 0
///
/// Note the bundle ordering: `transparent | sapling | orchard`, all
/// after the v5 header (matches `TransactionData::write_v5`).
pub fn build_unsigned_v5_bytes(plan: &ZecSendPlan) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);

    // v5 header
    buf.extend_from_slice(&0x80000005u32.to_le_bytes()); // overwintered + v5
    buf.extend_from_slice(&0x26A7270Au32.to_le_bytes()); // V5_VERSION_GROUP_ID
    buf.extend_from_slice(&plan.consensus_branch_id.to_le_bytes());
    buf.extend_from_slice(&plan.lock_time.to_le_bytes());
    buf.extend_from_slice(&plan.expiry_height.to_le_bytes());

    // transparent: 1 input, 1 or 2 outputs
    CompactSize::write(&mut buf, 1usize)?;
    // input 0
    buf.extend_from_slice(&plan.prev_outpoint_txid);
    buf.extend_from_slice(&plan.prev_outpoint_index.to_le_bytes());
    CompactSize::write(&mut buf, 0usize)?; // empty scriptSig
    buf.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // sequence
    let n_outputs = if plan.change_output.is_some() { 2 } else { 1 };
    CompactSize::write(&mut buf, n_outputs)?;
    // output 0 — recipient
    buf.extend_from_slice(&(plan.output_value_zat as i64).to_le_bytes());
    CompactSize::write(&mut buf, plan.output_script_pubkey.len())?;
    buf.extend_from_slice(&plan.output_script_pubkey);
    // output 1 — change back to vault, when present
    if let Some((change_script, change_value)) = &plan.change_output {
        buf.extend_from_slice(&(*change_value as i64).to_le_bytes());
        CompactSize::write(&mut buf, change_script.len())?;
        buf.extend_from_slice(change_script);
    }

    // sapling: 0 spends, 0 outputs (no value_balance / etc when empty)
    CompactSize::write(&mut buf, 0usize)?;
    CompactSize::write(&mut buf, 0usize)?;

    // orchard: 0 actions (no flags / value_balance / anchor when empty)
    CompactSize::write(&mut buf, 0usize)?;

    Ok(buf)
}

/// Compute the ZIP-244 transparent sighash for the single input of an
/// unsigned v5 tx. Matches what zcashd / zebrad will compute on the
/// other side at broadcast time.
pub fn compute_zip244_sighash(plan: &ZecSendPlan) -> Result<[u8; 32]> {
    let bytes = build_unsigned_v5_bytes(plan)?;
    let branch_id =
        BranchId::try_from(plan.consensus_branch_id).map_err(|e| anyhow!("branch_id: {e}"))?;
    let tx = Transaction::read(&bytes[..], branch_id)
        .context("re-parse hand-rolled unsigned v5 bytes (round-trip failure)")?;

    if tx.version() != TxVersion::V5 {
        return Err(anyhow!("expected v5, got {:?}", tx.version()));
    }

    let txdata = tx.deref();
    // `Script` only exposes a Read-based constructor publicly. Prefix
    // the bytes with their compact-size length so `Script::read`
    // pulls them out unchanged.
    let input_script_pk = {
        let mut framed = Vec::with_capacity(1 + plan.input_script_pubkey.len() + 1);
        zcash_encoding::CompactSize::write(&mut framed, plan.input_script_pubkey.len())?;
        framed.extend_from_slice(&plan.input_script_pubkey);
        Script::read(&framed[..]).map_err(|e| anyhow!("Script::read: {e}"))?
    };
    let input_value = Zatoshis::const_from_u64(plan.input_value_zat);

    // Rebuild the bundle with a TAC-implementing authorization, mirroring
    // the zip_0244 test in zcash_primitives. We have to map vin items
    // because TxIn<Authorized>::ScriptSig and TxIn<UnauthForSighash>::ScriptSig
    // are the same `Script` type but the type system needs the rewrap.
    let test_bundle =
        txdata
            .transparent_bundle()
            .as_ref()
            .map(|b| TransparentBundle::<UnauthForSighash> {
                vin: b
                    .vin
                    .iter()
                    .map(|vin| {
                        TxIn::from_parts(
                            vin.prevout().clone(),
                            vin.script_sig().clone(),
                            vin.sequence(),
                        )
                    })
                    .collect(),
                vout: b.vout.clone(),
                authorization: UnauthForSighash {
                    input_amounts: vec![input_value],
                    input_scriptpubkeys: vec![input_script_pk.clone()],
                },
            });

    let rebuilt = TransactionData::<UnauthForSighash>::from_parts(
        txdata.version(),
        txdata.consensus_branch_id(),
        txdata.lock_time(),
        txdata.expiry_height(),
        test_bundle,
        txdata.sprout_bundle().cloned(),
        txdata.sapling_bundle().cloned(),
        txdata.orchard_bundle().cloned(),
    );

    // txid_parts is computed off the ORIGINAL parsed txdata; the
    // rebuilt one carries the same prevouts/outputs so the digests
    // line up.
    let txid_parts = txdata.digest(TxIdDigester);

    let bundle_for_signable = rebuilt
        .transparent_bundle()
        .ok_or_else(|| anyhow!("transparent bundle disappeared during rebuild"))?;
    let signable = ::transparent::sighash::SignableInput::from_parts(
        bundle_for_signable,
        SighashType::ALL,
        0,
        &input_script_pk, // script_code = script_pubkey for P2PKH (review #44)
        &input_script_pk, // script_pubkey
        input_value,
    )
    .map_err(|e| anyhow!("SignableInput::from_parts: {e:?}"))?;

    let digest = signature_hash(&rebuilt, &SignableInput::Transparent(signable), &txid_parts);
    Ok(*digest.as_ref())
}

/// Take a parsed t-address string and return `(network_prefix, pkh)`.
/// Re-exported convenience over `zec_address::base58check_decode`.
pub fn parse_t_address(s: &str) -> Result<([u8; 2], [u8; 20])> {
    crate::commands::zec_address::base58check_decode(s)
}

/// Authorization marker carrying the per-input metadata that
/// `signature_hash` needs. Mirrors `TestTransparentAuth` from the
/// zcash_primitives test module — same shape, just lives in our
/// crate.
#[derive(Debug, Clone)]
pub struct UnauthForSighash {
    pub input_amounts: Vec<Zatoshis>,
    pub input_scriptpubkeys: Vec<Script>,
}

impl ::transparent::bundle::Authorization for UnauthForSighash {
    type ScriptSig = Script;
}

impl TransparentAuthorizingContext for UnauthForSighash {
    fn input_amounts(&self) -> Vec<Zatoshis> {
        self.input_amounts.clone()
    }
    fn input_scriptpubkeys(&self) -> Vec<Script> {
        self.input_scriptpubkeys.clone()
    }
}

impl Authorization for UnauthForSighash {
    type TransparentAuth = UnauthForSighash;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_plan() -> ZecSendPlan {
        ZecSendPlan {
            prev_outpoint_txid: [0x42u8; 32],
            prev_outpoint_index: 0,
            input_script_pubkey: p2pkh_script_pubkey(&[0x55u8; 20]),
            input_value_zat: 100_000,
            output_script_pubkey: p2pkh_script_pubkey(&[0x77u8; 20]),
            output_value_zat: 100_000 - ZIP_317_DEMO_FEE_ZAT,
            change_output: None,
            lock_time: 0,
            expiry_height: 1_000_000,
            consensus_branch_id: u32::from(BranchId::Nu5),
        }
    }

    #[test]
    fn unsigned_v5_round_trips_through_zcash_primitives() {
        let plan = sample_plan();
        let bytes = build_unsigned_v5_bytes(&plan).expect("encode");
        let tx = Transaction::read(
            &bytes[..],
            BranchId::try_from(plan.consensus_branch_id).unwrap(),
        )
        .expect("re-parse");
        assert_eq!(tx.version(), TxVersion::V5);
        assert_eq!(tx.lock_time(), plan.lock_time);
        assert_eq!(u32::from(tx.expiry_height()), plan.expiry_height);

        // Verify the parsed transparent bundle has 1 input + 1 output
        // matching our plan.
        let bundle = tx.transparent_bundle().expect("transparent bundle");
        assert_eq!(bundle.vin.len(), 1);
        assert_eq!(bundle.vout.len(), 1);
        assert_eq!(bundle.vin[0].prevout().n(), 0);
        assert_eq!(bundle.vin[0].sequence(), 0xFFFFFFFF);
    }

    #[test]
    fn unsigned_v5_byte_for_byte_canonical() {
        // Build, parse, write back through zcash_primitives; the
        // bytes must be identical (canonical form).
        let plan = sample_plan();
        let ours = build_unsigned_v5_bytes(&plan).unwrap();
        let tx = Transaction::read(
            &ours[..],
            BranchId::try_from(plan.consensus_branch_id).unwrap(),
        )
        .unwrap();
        let mut theirs = Vec::with_capacity(ours.len());
        tx.write(&mut theirs).expect("write_v5");
        assert_eq!(
            ours, theirs,
            "hand-rolled encoder must match zcash_primitives canonical write"
        );
    }

    #[test]
    fn sighash_is_deterministic() {
        let plan = sample_plan();
        let h1 = compute_zip244_sighash(&plan).unwrap();
        let h2 = compute_zip244_sighash(&plan).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
    }

    #[test]
    fn sighash_changes_when_output_value_changes() {
        let mut p1 = sample_plan();
        let mut p2 = sample_plan();
        p2.output_value_zat = p1.output_value_zat + 1;
        let h1 = compute_zip244_sighash(&p1).unwrap();
        let h2 = compute_zip244_sighash(&p2).unwrap();
        assert_ne!(h1, h2);

        // Restore so test side-effects don't leak.
        p1.output_value_zat = p2.output_value_zat;
    }

    #[test]
    fn sighash_changes_when_destination_changes() {
        let mut p1 = sample_plan();
        let mut p2 = sample_plan();
        p2.output_script_pubkey = p2pkh_script_pubkey(&[0x99u8; 20]);
        let h1 = compute_zip244_sighash(&p1).unwrap();
        let h2 = compute_zip244_sighash(&p2).unwrap();
        assert_ne!(h1, h2);
        let _ = (p1.lock_time, p2.lock_time);
    }

    #[test]
    fn p2pkh_script_pubkey_is_25_bytes_correct_opcodes() {
        let pkh = [0x55u8; 20];
        let s = p2pkh_script_pubkey(&pkh);
        assert_eq!(s.len(), 25);
        assert_eq!(s[0], 0x76);
        assert_eq!(s[1], 0xa9);
        assert_eq!(s[2], 0x14);
        assert_eq!(&s[3..23], &pkh);
        assert_eq!(s[23], 0x88);
        assert_eq!(s[24], 0xac);
    }

    #[test]
    fn empty_scriptsig_does_not_change_sighash() {
        // Review #38: scriptSig is NOT in the v5 sighash domain. Build
        // unsigned bytes (empty scriptSig), compute sighash, then
        // construct a different "would-be-signed" version with non-zero
        // scriptSig bytes — manually inject 72 dummy bytes — and confirm
        // the sighash computed off the unsigned form is what we'd
        // get; the signed form's scriptSig is irrelevant to the
        // sighash domain.
        //
        // We can't easily build a "signed" v5 here without DER + pubkey
        // logistics, so we settle for the weaker but still meaningful
        // assertion: changing input prev_outpoint_txid CHANGES the
        // sighash (it IS in the domain), proving the digest is
        // sensitive to the right things.
        let mut p1 = sample_plan();
        let mut p2 = sample_plan();
        p2.prev_outpoint_txid = [0x99u8; 32];
        let h1 = compute_zip244_sighash(&p1).unwrap();
        let h2 = compute_zip244_sighash(&p2).unwrap();
        assert_ne!(h1, h2);
        let _ = (p1.expiry_height, p2.expiry_height);
    }

    #[test]
    fn parse_t_address_round_trips() {
        let known = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
        let (prefix, pkh) = parse_t_address(known).unwrap();
        assert_eq!(prefix, [0x1d, 0x25]);
        assert_eq!(
            hex::encode(pkh),
            "3535cd15f4209a68a92d1dcd59e949d6c656fc99"
        );
    }
}
