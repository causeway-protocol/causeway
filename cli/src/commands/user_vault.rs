//! Per-user vault commands for the perfect demo.
//!
//! - `open-vault`: derive the per-user BTC address, no on-chain action.
//!   Each user's address is unique because the Causeway tenant tweak
//!   binds the derivation key to `[user.pubkey]`.
//! - `initiate-send`: submit `tenant_demo::initiate_btc_send` Solana
//!   tx as the user. The tenant program enforces that the user's
//!   pubkey IS the derivation path, so a third party signing the tx
//!   cannot spend from someone else's vault.

use std::path::Path;
use std::str::FromStr;

use anyhow::{anyhow, Context, Result};
use bitcoin::address::Address;
use bitcoin::amount::Amount;
use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::transaction::Version;
use bitcoin::{Network as BitcoinNetwork, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
use bitcoin::absolute::LockTime;
use causeway_derive::{btc as derive_btc, path as derive_path, Network};
use causeway_frost_btc::frost;
use causeway_frost_btc::frost::keys::Tweak;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signer::Signer;

use crate::bitcoind::BitcoindClient;
use crate::solana_tx::{
    build_initiate_btc_send_ix, causeway_program_id, derivation_path_hash, find_vault,
    load_keypair_from_file, submit_tx, tenant_demo_program_id, InitiateBtcSendArgs,
};

/// Compressed-pubkey + tenant context needed to derive the per-user
/// BTC address.
fn vault_pubkey_compressed(bootstrap_dir: &Path) -> Result<[u8; 33]> {
    let pkp_hex_path = bootstrap_dir.join("public-key-package.hex");
    let pkp_hex = std::fs::read_to_string(&pkp_hex_path)
        .with_context(|| format!("read {}", pkp_hex_path.display()))?;
    let pkp_bytes = hex::decode(pkp_hex.trim()).context("decode pkp hex")?;
    let pkp = frost::keys::PublicKeyPackage::deserialize(&pkp_bytes)?;
    let vk_bytes = pkp
        .verifying_key()
        .serialize()
        .context("serialize verifying key")?;
    if vk_bytes.len() != 33 {
        anyhow::bail!("expected 33-byte compressed pubkey, got {}", vk_bytes.len());
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&vk_bytes);
    Ok(out)
}

/// Derive the per-user vault BTC address.
pub fn derive_user_address(
    bootstrap_dir: &Path,
    user_pubkey: &Pubkey,
    network_str: &str,
) -> Result<(String, [u8; 32], [u8; 33])> {
    let vault_pubkey = vault_pubkey_compressed(bootstrap_dir)?;
    let tenant_id = tenant_demo_program_id()?.to_bytes();

    let user_bytes: [u8; 32] = user_pubkey.to_bytes();
    let canonical = derive_path::canonicalize_path(&[&user_bytes])
        .map_err(|e| anyhow!("canonicalize path: {e}"))?;

    let net = match network_str {
        "testnet4" | "testnet" | "signet" => Network::Testnet4,
        "mainnet" => Network::Mainnet,
        other => anyhow::bail!("unsupported network {other}"),
    };
    let address = derive_btc::derive_btc_address(&vault_pubkey, &tenant_id, &canonical, net)
        .map_err(|e| anyhow!("derive address: {e}"))?;

    // Also produce the x-only key + tweaked compressed for callers.
    let internal = causeway_frost_btc::tweak::apply_causeway_tweak(
        &vault_pubkey,
        /* AssetId::Btc */ 0,
        &tenant_id,
        canonical.as_slice(),
    )
    .map_err(|e| anyhow!("apply causeway tweak: {e}"))?;
    let q = causeway_frost_btc::tweak::apply_tap_tweak(&internal)
        .map_err(|e| anyhow!("apply tap tweak: {e}"))?;
    let mut x_only = [0u8; 32];
    x_only.copy_from_slice(&q[1..]);
    Ok((address, x_only, q))
}

pub fn open_vault(bootstrap_dir: &Path, user_keypair_path: &Path, network: &str) -> Result<()> {
    use crate::ui;
    let user = load_keypair_from_file(user_keypair_path)?;
    let (address, x_only, q) = derive_user_address(bootstrap_dir, &user.pubkey(), network)?;

    let explorer_addr = match network {
        "testnet4" => format!("https://mempool.space/testnet4/address/{}", address),
        "testnet" => format!("https://mempool.space/testnet/address/{}", address),
        "mainnet" => format!("https://mempool.space/address/{}", address),
        _ => String::new(),
    };

    ui::banner("Open Vault");
    ui::step("user pubkey:", &ui::cyan(&user.pubkey().to_string()));
    ui::step("network:", network);
    ui::step("vault address:", &ui::bold(&ui::green(&address)));
    println!();
    ui::step("x-only output key:", &hex::encode(x_only));
    ui::step("tweaked compressed:", &hex::encode(q));
    if !explorer_addr.is_empty() {
        println!();
        ui::step("explorer:", &ui::dim(&explorer_addr));
    }
    println!();
    Ok(())
}

/// Submit `initiate_btc_send` to the tenant-demo program. Selecting an
/// explicit UTXO via `--utxo TXID:VOUT` because mempool-only deposits
/// don't show up in `scantxoutset`.
#[allow(clippy::too_many_arguments)]
pub async fn initiate_send(
    bootstrap_dir: &Path,
    bitcoind: &BitcoindClient,
    rpc_url: &str,
    user_keypair_path: &Path,
    fee_payer_keypair_path: &Path,
    destination: &str,
    amount_sats: u64,
    fee_sats: u64,
    explicit_utxo: (&str, u32),
    deadline_slots: u64,
    network_str: &str,
    target_user_pubkey: Option<Pubkey>,
) -> Result<()> {
    use crate::ui;

    let user = load_keypair_from_file(user_keypair_path)?;
    let fee_payer = load_keypair_from_file(fee_payer_keypair_path)?;

    // The path encodes whose vault we're trying to spend from. Normally
    // it's the user's own pubkey; for the negative-test case we let
    // a caller spoof it to demonstrate the on-chain rejection.
    let path_pubkey = target_user_pubkey.unwrap_or_else(|| user.pubkey());
    let (vault_address, _x_only, _q) =
        derive_user_address(bootstrap_dir, &path_pubkey, network_str)?;

    ui::banner("Initiate BTC Send");
    if path_pubkey != user.pubkey() {
        ui::warn(&format!(
            "{} signing for {}'s vault — Solana program WILL reject (negative-test)",
            ui::yellow(&user.pubkey().to_string()),
            ui::yellow(&path_pubkey.to_string()),
        ));
        println!();
    }
    ui::step("signer pubkey:", &ui::cyan(&user.pubkey().to_string()));
    ui::step("vault path pubkey:", &ui::cyan(&path_pubkey.to_string()));
    ui::step("vault address:", &ui::bold(&vault_address));

    let bitcoin_net = parse_network(network_str)?;
    let source_addr = Address::from_str(&vault_address)
        .context("parse vault address")?
        .require_network(bitcoin_net)
        .context("address network mismatch")?;
    let destination_addr = Address::from_str(destination)
        .context("parse destination")?
        .require_network(bitcoin_net)
        .context("destination network mismatch")?;

    let utxo = bitcoind
        .get_txout(explicit_utxo.0, explicit_utxo.1)
        .await
        .context("gettxout")?
        .ok_or_else(|| {
            anyhow!(
                "no unspent output at {}:{} (already spent or never existed)",
                explicit_utxo.0,
                explicit_utxo.1
            )
        })?;
    ui::step(
        "utxo:",
        &format!(
            "{}:{}  value={} sats  conf={}",
            ui::dim(&utxo.txid),
            utxo.vout,
            utxo.value_sats,
            utxo.height
        ),
    );
    ui::step("destination:", destination);
    ui::step("amount:", &format!("{} sats", amount_sats));
    ui::step("fee:", &format!("{} sats", fee_sats));
    if utxo.value_sats < amount_sats + fee_sats {
        anyhow::bail!(
            "utxo value {} < amount {} + fee {}",
            utxo.value_sats,
            amount_sats,
            fee_sats
        );
    }

    // Build BTC tx + sighash.
    let outpoint = OutPoint {
        txid: bitcoin::Txid::from_str(&utxo.txid).context("parse txid")?,
        vout: utxo.vout,
    };
    let txin = TxIn {
        previous_output: outpoint,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    };
    let mut outputs = vec![TxOut {
        value: Amount::from_sat(amount_sats),
        script_pubkey: destination_addr.script_pubkey(),
    }];
    let change_sats = utxo.value_sats - amount_sats - fee_sats;
    if change_sats > 546 {
        outputs.push(TxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: source_addr.script_pubkey(),
        });
    }
    let tx = bitcoin::Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![txin],
        output: outputs,
    };
    let prevouts = vec![TxOut {
        value: Amount::from_sat(utxo.value_sats),
        script_pubkey: source_addr.script_pubkey(),
    }];
    let mut cache = SighashCache::new(&tx);
    let sighash = cache
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), TapSighashType::Default)
        .context("compute sighash")?
        .to_byte_array();
    println!();
    ui::step("BIP-341 sighash:", &hex::encode(sighash));

    // Persist the unsigned tx + sighash to bootstrap_dir for the
    // matching `complete-and-broadcast` step. Keyed on request_id.
    //
    // Mix in nanos-since-epoch so retrying the same `(utxo, dest,
    // amount)` tuple produces a distinct request_id PDA — without
    // this, Anchor's `init` constraint trips with
    // "Address ... already in use" on every replay.
    let mut request_id = [0u8; 32];
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"causeway-demo-request-id:");
    hasher.update(user.pubkey().as_ref());
    hasher.update(sighash);
    hasher.update(amount_sats.to_le_bytes());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(nanos.to_le_bytes());
    request_id.copy_from_slice(&hasher.finalize());

    let pending_dir = bootstrap_dir.join("pending");
    std::fs::create_dir_all(&pending_dir)?;
    let pending_path = pending_dir.join(format!("{}.json", hex::encode(request_id)));
    let pending = PendingRequest {
        request_id_hex: hex::encode(request_id),
        user_pubkey: user.pubkey().to_string(),
        vault_address: vault_address.clone(),
        destination: destination.to_string(),
        amount_sats,
        sighash_hex: hex::encode(sighash),
        unsigned_tx_hex: bitcoin::consensus::encode::serialize_hex(&tx),
        utxo_txid: utxo.txid.clone(),
        utxo_vout: utxo.vout,
        utxo_value_sats: utxo.value_sats,
    };
    std::fs::write(&pending_path, serde_json::to_string_pretty(&pending)?)?;
    ui::step("request_id:", &hex::encode(request_id));
    ui::step("pending tx saved:", &ui::dim(&pending_path.display().to_string()));

    // Compose the on-chain instruction.
    let path_pubkey_bytes: [u8; 32] = path_pubkey.to_bytes();
    let path_segments = vec![path_pubkey_bytes.to_vec()];
    let path_hash = derivation_path_hash(&[&path_pubkey_bytes]);
    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let (vault_pda, _) = find_vault(&causeway_id, /* AssetId::Btc */ 0, /* epoch */ 1);

    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    let current_slot = blocking_rpc.get_slot().context("get slot")?;
    let deadline_slot = current_slot + deadline_slots;

    let args = InitiateBtcSendArgs {
        request_id,
        derivation_path_hash: path_hash,
        derivation_path: path_segments,
        sighash_to_sign: sighash,
        deadline_slot,
    };
    let ix = build_initiate_btc_send_ix(&causeway_id, &tenant_id, &user.pubkey(), &vault_pda, &args);

    println!();
    println!("  {} submitting initiate_btc_send to Solana...", ui::dim("→"));
    let sig = submit_tx(&blocking_rpc, &fee_payer, &[ix], &[&user])?;
    let sig_str = sig.to_string();
    ui::ok(&format!("{} {}", ui::bold("initiate_btc_send accepted"), ui::dim("(on Solana)")));
    ui::step("signature:", &ui::green(&sig_str));
    ui::step(
        "explorer:",
        &ui::dim(&ui::solana_tx_link(&sig_str, rpc_url)),
    );
    println!();
    println!(
        "  {} run: {} {}",
        ui::dim("next"),
        ui::bold("causeway-demo complete-and-broadcast"),
        ui::dim(&format!(
            "--request-id {} --user-pubkey {}",
            hex::encode(request_id),
            user.pubkey()
        )),
    );
    println!();
    Ok(())
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct PendingRequest {
    pub request_id_hex: String,
    pub user_pubkey: String,
    pub vault_address: String,
    pub destination: String,
    pub amount_sats: u64,
    pub sighash_hex: String,
    pub unsigned_tx_hex: String,
    pub utxo_txid: String,
    pub utxo_vout: u32,
    pub utxo_value_sats: u64,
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
