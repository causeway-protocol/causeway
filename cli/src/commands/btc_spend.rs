//! `causeway-demo btc-spend` — sign + broadcast a real testnet4 Bitcoin
//! transaction spending a UTXO controlled by the FROST quorum.
//!
//! Pipeline:
//!
//!   1. Look up UTXOs at the vault P2TR address via bitcoind RPC.
//!   2. Build a one-input one-output (with optional change) Taproot
//!      key-spend transaction sending `--amount-sats` to `--to`.
//!   3. Compute the BIP-341 key-spend sighash (sighash_type=Default).
//!   4. Drive a FROST signing round through the coordinator using that
//!      sighash as the message.
//!   5. Stuff the 64-byte signature into the input's witness.
//!   6. `sendrawtransaction` via bitcoind.
//!
//! The FROST library produces a BIP-340 Schnorr signature under the
//! BIP-341 tweaked output key — exactly what Bitcoin Core verifies for
//! a P2TR key-spend. No script tree, no annex.

use std::path::Path;
use std::str::FromStr;

use anyhow::{anyhow, Context, Result};
use bitcoin::absolute::LockTime;
use bitcoin::address::Address;
use bitcoin::amount::Amount;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::key::TweakedPublicKey;
use bitcoin::secp256k1::{schnorr, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::transaction::Version;
use bitcoin::{Network as BitcoinNetwork, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
use causeway_frost_btc::frost;
use causeway_frost_btc::frost::keys::Tweak;

use crate::bitcoind::BitcoindClient;

pub mod proto {
    tonic::include_proto!("causeway.coordinator.v1");
}

use proto::coordinator_control_client::CoordinatorControlClient;
use proto::RunSigningRoundRequest;

/// Transaction-construction parameters resolved from CLI args + chain
/// state. Held as a separate struct so the build/sign/broadcast steps
/// can be composed and individually inspected.
pub struct SpendPlan {
    pub source_address: String,
    pub destination_address: String,
    pub amount_sats: u64,
    pub fee_sats: u64,
    pub utxo_txid: bitcoin::Txid,
    pub utxo_vout: u32,
    pub utxo_value_sats: u64,
    pub change_sats: u64,
    pub source_script: ScriptBuf,
    pub destination_script: ScriptBuf,
}

pub async fn run(
    bootstrap_dir: &Path,
    bitcoind: &BitcoindClient,
    coordinator_url: &str,
    destination: &str,
    amount_sats: u64,
    fee_sats: u64,
    bitmask: u8,
    network_str: &str,
    explicit_utxo: Option<(&str, u32)>,
) -> Result<()> {
    // Resolve vault address from the bootstrap material.
    let (source_address, _x_only, tweaked_compressed) =
        crate::commands::vault_address::run(bootstrap_dir, network_str)?;
    println!("source vault address: {source_address}");

    // Find a spendable UTXO. Prefer an explicitly-specified
    // (txid:vout) — `gettxout` is mempool-aware so 0-conf deposits work.
    // Fall back to `scantxoutset` for confirmed UTXOs.
    let utxo = if let Some((txid, vout)) = explicit_utxo {
        let entry = bitcoind
            .get_txout(txid, vout)
            .await
            .context("gettxout for explicit utxo")?
            .ok_or_else(|| {
                anyhow!("no unspent output at {txid}:{vout} (already spent or never existed)")
            })?;
        println!(
            "explicit UTXO {}:{}  value={} sats  confirmations={}",
            entry.txid, entry.vout, entry.value_sats, entry.height
        );
        entry
    } else {
        let utxos = bitcoind
            .scan_utxos_for_address(&source_address)
            .await
            .context("scan vault UTXOs")?;
        if utxos.is_empty() {
            return Err(anyhow!(
                "no confirmed UTXOs at {source_address}; pass --utxo TXID:VOUT for a 0-conf deposit"
            ));
        }
        let needed = amount_sats + fee_sats;
        utxos
            .into_iter()
            .find(|u| u.value_sats >= needed)
            .ok_or_else(|| anyhow!("no UTXO with ≥ {needed} sats"))?
    };
    println!(
        "selected UTXO {}:{}  value={} sats  confirmations={}",
        utxo.txid, utxo.vout, utxo.value_sats, utxo.height
    );

    let bitcoin_net = parse_network(network_str)?;
    let source_addr = Address::from_str(&source_address)
        .context("parse source address")?
        .require_network(bitcoin_net)
        .context("address network mismatch")?;
    let destination_addr = Address::from_str(destination)
        .context("parse destination")?
        .require_network(bitcoin_net)
        .context("destination network mismatch")?;
    let plan = SpendPlan {
        source_address: source_address.clone(),
        destination_address: destination.to_string(),
        amount_sats,
        fee_sats,
        utxo_txid: bitcoin::Txid::from_str(&utxo.txid).context("parse utxo txid")?,
        utxo_vout: utxo.vout,
        utxo_value_sats: utxo.value_sats,
        change_sats: utxo.value_sats - amount_sats - fee_sats,
        source_script: source_addr.script_pubkey(),
        destination_script: destination_addr.script_pubkey(),
    };

    let mut tx = build_tx(&plan)?;
    let sighash = compute_taproot_sighash(&tx, &plan)?;
    println!("BIP-341 sighash: {}", hex::encode(sighash));

    // Drive a signing round through the coordinator. The sighash IS
    // the FROST message — the operators will sign it under the same
    // tweaked output key the address is derived from.
    let sig = drive_signing_round(coordinator_url, path_for_demo(), sighash, bitmask).await?;
    println!("aggregated FROST signature: {}", hex::encode(sig));

    // Verify locally before broadcasting (catches any sighash-vs-tweak
    // mismatch before bitcoind rejects the tx).
    verify_signature(bootstrap_dir, &sig, &sighash)?;
    println!("✓ signature verifies under tweaked vault key");

    // Verify against the *Bitcoin* expectation: the sig is a 64-byte
    // BIP-340 schnorr sig under the x-only key in the source
    // scriptPubKey. This is what bitcoind will check during mempool
    // accept.
    verify_against_taproot_output(&tweaked_compressed, &sig, &sighash)?;
    println!("✓ signature verifies under taproot output key (BIP-340 check)");

    // Stuff witness: just the 64-byte signature for sighash_default.
    tx.input[0].witness = Witness::from_slice(&[&sig[..]]);
    let raw_hex = serialize_hex(&tx);
    println!("raw signed tx hex ({} bytes): {}", raw_hex.len() / 2, raw_hex);

    let txid = if let Ok(url) = std::env::var("CAUSEWAY_MEMPOOL_API_URL") {
        crate::mempool_space::MempoolSpaceClient::new(url)
            .send_raw_transaction(&raw_hex)
            .await
            .context("broadcast signed tx via mempool.space")?
    } else {
        bitcoind
            .send_raw_transaction(&raw_hex)
            .await
            .context("broadcast signed tx")?
    };
    println!("✓ broadcast: txid {txid}");
    Ok(())
}

/// Hardcoded for the demo. The Causeway tenant tweak path is "alice";
/// the FROST quorum signs under the BIP-341-only-tweaked vault key, so
/// strictly speaking the path string here is bookkeeping for the
/// signing-round metadata only.
fn path_for_demo() -> &'static str {
    "alice"
}

fn parse_network(s: &str) -> Result<BitcoinNetwork> {
    Ok(match s {
        "testnet4" => BitcoinNetwork::Testnet4,
        "testnet" => BitcoinNetwork::Testnet,
        "signet" => BitcoinNetwork::Signet,
        "mainnet" => BitcoinNetwork::Bitcoin,
        "regtest" => BitcoinNetwork::Regtest,
        other => return Err(anyhow!("unknown network {other}")),
    })
}

fn build_tx(plan: &SpendPlan) -> Result<bitcoin::Transaction> {
    let outpoint = OutPoint {
        txid: plan.utxo_txid,
        vout: plan.utxo_vout,
    };
    let txin = TxIn {
        previous_output: outpoint,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    };
    let mut outputs = vec![TxOut {
        value: Amount::from_sat(plan.amount_sats),
        script_pubkey: plan.destination_script.clone(),
    }];
    if plan.change_sats > 546 {
        // Above dust; emit a change output back to the vault.
        outputs.push(TxOut {
            value: Amount::from_sat(plan.change_sats),
            script_pubkey: plan.source_script.clone(),
        });
    }
    Ok(bitcoin::Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![txin],
        output: outputs,
    })
}

fn compute_taproot_sighash(tx: &bitcoin::Transaction, plan: &SpendPlan) -> Result<[u8; 32]> {
    let prevouts = vec![TxOut {
        value: Amount::from_sat(plan.utxo_value_sats),
        script_pubkey: plan.source_script.clone(),
    }];
    let mut cache = SighashCache::new(tx);
    let sighash = cache
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), TapSighashType::Default)
        .context("compute taproot key-spend sighash")?;
    Ok(sighash.to_byte_array())
}

async fn drive_signing_round(
    coordinator_url: &str,
    path: &str,
    sighash: [u8; 32],
    bitmask: u8,
) -> Result<[u8; 64]> {
    let url = if coordinator_url.starts_with("http") {
        coordinator_url.to_string()
    } else {
        format!("http://{coordinator_url}")
    };
    let mut client = CoordinatorControlClient::connect(url).await?;

    // Synthetic but deterministic identifiers for the round metadata.
    use sha2::{Digest, Sha256};
    let mut path_canonical = vec![0x01u8, path.len() as u8];
    path_canonical.extend_from_slice(path.as_bytes());
    let path_hash = Sha256::digest(&path_canonical).to_vec();
    let mut pda_hasher = Sha256::new();
    pda_hasher.update(b"causeway-btc-spend-pda:");
    pda_hasher.update(path.as_bytes());
    pda_hasher.update(sighash);
    let pda = pda_hasher.finalize().to_vec();

    let resp = client
        .run_signing_round(RunSigningRoundRequest {
            signing_request_pda: pda,
            sighash_to_sign: sighash.to_vec(),
            derivation_path_canonical: path_canonical,
            derivation_path_hash: path_hash,
            attempt_index: 0,
            participating_bitmask: bitmask as u32,
            asset: "Btc".into(),
            sighash_kind: 0,
            vault: vec![0u8; 32],
            is_rotation_drain: false,
            destination_address_hash: vec![0u8; 32],
            signature_format: 0,
        })
        .await?
        .into_inner();
    if !resp.success {
        return Err(anyhow!("coordinator failure: {}", resp.error_message));
    }
    if resp.final_signature.len() != 64 {
        return Err(anyhow!(
            "signature length {} != 64",
            resp.final_signature.len()
        ));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&resp.final_signature);
    Ok(out)
}

fn verify_signature(bootstrap_dir: &Path, sig: &[u8; 64], msg: &[u8; 32]) -> Result<()> {
    let pkp_hex =
        std::fs::read_to_string(bootstrap_dir.join("public-key-package.hex")).context("read pkp")?;
    let pkp_bytes = hex::decode(pkp_hex.trim()).context("decode pkp hex")?;
    let pkp = frost::keys::PublicKeyPackage::deserialize(&pkp_bytes)?;
    let tweaked = pkp.clone().tweak::<&[u8]>(None);
    let signature = frost::Signature::deserialize(sig)
        .map_err(|e| anyhow!("deserialize sig: {e:?}"))?;
    tweaked
        .verifying_key()
        .verify(msg, &signature)
        .map_err(|e| anyhow!("verify (frost): {e:?}"))
}

fn verify_against_taproot_output(
    tweaked_compressed: &[u8; 33],
    sig: &[u8; 64],
    msg: &[u8; 32],
) -> Result<()> {
    use bitcoin::secp256k1::{Message, Secp256k1};
    let secp = Secp256k1::verification_only();
    let mut x_only = [0u8; 32];
    x_only.copy_from_slice(&tweaked_compressed[1..]);
    let xonly_pk = XOnlyPublicKey::from_slice(&x_only).context("xonly pubkey")?;
    let _tweaked = TweakedPublicKey::dangerous_assume_tweaked(xonly_pk);
    let signature = schnorr::Signature::from_slice(sig).context("schnorr sig")?;
    let message = Message::from_digest(*msg);
    secp.verify_schnorr(&signature, &message, &xonly_pk)
        .context("BIP-340 schnorr verify")
}
