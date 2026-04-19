//! `causeway-demo complete-and-broadcast` — finish a pending signing
//! request: drive the FROST round through the coordinator, stuff the
//! aggregated signature into the BTC tx witness, broadcast via
//! bitcoind.
//!
//! Companion to `initiate-send`: the user submits the on-chain
//! `initiate_btc_send` Solana tx (which creates the SigningRequest
//! PDA), then runs this command to actually move BTC. In the
//! autonomous-coordinator design this step is performed by the
//! coordinator daemon; for demo B we keep it CLI-driven.

use std::path::Path;
use std::str::FromStr;

use anyhow::{anyhow, Context, Result};
use bitcoin::consensus::encode::{deserialize as btc_deserialize, serialize_hex};
use bitcoin::{Transaction, Witness};
use causeway_frost_btc::frost;
use causeway_frost_btc::frost::keys::Tweak;

use crate::bitcoind::BitcoindClient;
use crate::commands::user_vault::PendingRequest;

pub mod proto {
    tonic::include_proto!("causeway.coordinator.v1");
}

use proto::coordinator_control_client::CoordinatorControlClient;
use proto::RunSigningRoundRequest;

#[allow(clippy::too_many_arguments)]
pub async fn run(
    bootstrap_dir: &Path,
    bitcoind: &BitcoindClient,
    coordinator_url: &str,
    request_id_hex: &str,
    bitmask: u8,
    user_pubkey_bs58: &str,
) -> Result<()> {
    let pending_path = bootstrap_dir
        .join("pending")
        .join(format!("{}.json", request_id_hex));
    use crate::ui;
    let raw = std::fs::read_to_string(&pending_path)
        .with_context(|| format!("read {}", pending_path.display()))?;
    let pending: PendingRequest = serde_json::from_str(&raw).context("parse pending JSON")?;
    ui::banner("Complete & Broadcast");
    ui::step("user:", &ui::cyan(&pending.user_pubkey));
    ui::step("vault address:", &ui::bold(&pending.vault_address));
    ui::step("destination:", &pending.destination);
    ui::step("amount:", &format!("{} sats", pending.amount_sats));
    ui::step("request_id:", &ui::dim(request_id_hex));

    if pending.user_pubkey != user_pubkey_bs58 {
        return Err(anyhow!(
            "pending request is for {}, not {}",
            pending.user_pubkey,
            user_pubkey_bs58
        ));
    }

    let sighash_bytes = hex::decode(&pending.sighash_hex).context("decode sighash")?;
    if sighash_bytes.len() != 32 {
        return Err(anyhow!("bad sighash length"));
    }

    // Drive the FROST round through the coordinator. The coordinator
    // applies the Causeway tweak using its env-configured tenant id;
    // the path we send must be canonical([user_pubkey]) so operators
    // recompute the matching tweak.
    let user_pk: solana_sdk::pubkey::Pubkey = user_pubkey_bs58
        .parse()
        .context("parse user_pubkey_bs58")?;
    let user_bytes = user_pk.to_bytes();
    let mut path_canonical = Vec::with_capacity(2 + 32);
    path_canonical.push(0x01u8);
    path_canonical.push(32u8);
    path_canonical.extend_from_slice(&user_bytes);

    use sha2::{Digest, Sha256};
    let path_hash = {
        let mut h = Sha256::new();
        h.update(&path_canonical);
        let out = h.finalize();
        let mut a = [0u8; 32];
        a.copy_from_slice(&out);
        a
    };
    // PDA used in the round_id metadata. We pass the *signing_request*
    // PDA the on-chain `request_signing` created — so the coordinator
    // round_id matches the one the on-chain request will consume.
    // Recover that PDA from request_id + vault + tenant_authority.
    // For demo B we just use a deterministic placeholder; the round_id
    // doesn't affect signature validity.
    let mut pda_hasher = Sha256::new();
    pda_hasher.update(b"causeway-pending-pda:");
    pda_hasher.update(request_id_hex.as_bytes());
    let pda = pda_hasher.finalize().to_vec();

    let url = if coordinator_url.starts_with("http") {
        coordinator_url.to_string()
    } else {
        format!("http://{coordinator_url}")
    };
    let mut client = CoordinatorControlClient::connect(url.clone())
        .await
        .with_context(|| format!("connect coordinator at {url}"))?;

    let req = RunSigningRoundRequest {
        signing_request_pda: pda,
        sighash_to_sign: sighash_bytes.clone(),
        derivation_path_canonical: path_canonical.clone(),
        derivation_path_hash: path_hash.to_vec(),
        attempt_index: 0,
        participating_bitmask: bitmask as u32,
        asset: "Btc".into(),
        sighash_kind: 0,
    };
    println!();
    println!("  {} driving 5-of-7 FROST signing round via {}", ui::dim("→"), url);
    let resp = client
        .run_signing_round(req)
        .await
        .context("RunSigningRound RPC")?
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
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&resp.final_signature);
    ui::ok(&format!(
        "FROST 5-of-7 produced 64-byte BIP-340 sig {}",
        ui::dim("(across 5 docker containers)")
    ));
    ui::step("signature:", &ui::green(&hex::encode(sig)));
    if !resp.attestations.is_empty() {
        ui::step(
            "attestations:",
            &format!("{} operator I4 sigs collected", resp.attestations.len()),
        );
    }

    // Verify against the per-user tweaked output key.
    let mut sighash_arr = [0u8; 32];
    sighash_arr.copy_from_slice(&sighash_bytes);
    verify_under_tweaked(bootstrap_dir, &user_bytes, &sig, &sighash_arr)?;
    ui::ok("signature verifies under per-user tweaked Taproot output key");

    // Stuff the witness and broadcast.
    let unsigned_bytes = hex::decode(&pending.unsigned_tx_hex).context("decode unsigned tx hex")?;
    let mut tx: Transaction =
        btc_deserialize(&unsigned_bytes).context("deserialize unsigned tx")?;
    tx.input[0].witness = Witness::from_slice(&[&sig[..]]);
    let signed_hex = serialize_hex(&tx);
    ui::step("signed tx size:", &format!("{} bytes", signed_hex.len() / 2));

    println!();
    println!("  {} broadcasting via bitcoind...", ui::dim("→"));
    let txid = bitcoind
        .send_raw_transaction(&signed_hex)
        .await
        .context("broadcast")?;
    ui::ok(&format!("{} {}", ui::bold("broadcast accepted"), ui::dim("(on testnet4)")));
    ui::step("txid:", &ui::green(&txid));
    ui::step("explorer:", &ui::dim(&ui::btc_tx_link(&txid, "testnet4")));
    println!();
    Ok(())
}

fn verify_under_tweaked(
    bootstrap_dir: &Path,
    user_pubkey_bytes: &[u8; 32],
    sig: &[u8; 64],
    msg: &[u8; 32],
) -> Result<()> {
    let pkp_hex =
        std::fs::read_to_string(bootstrap_dir.join("public-key-package.hex")).context("read pkp")?;
    let pkp_bytes = hex::decode(pkp_hex.trim()).context("decode pkp hex")?;
    let pkp = frost::keys::PublicKeyPackage::deserialize(&pkp_bytes)?;

    // Reproduce the on-coordinator tweaks: Causeway tweak from
    // (asset=Btc, tenant=tenant-demo program id, path=[user_pubkey]),
    // then BIP-341 TapTweak (merkle_root=None).
    let tenant_id_bs58 = "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR";
    let tenant_pk: solana_sdk::pubkey::Pubkey = tenant_id_bs58.parse()?;
    let tenant_bytes: [u8; 32] = tenant_pk.to_bytes();
    let mut path_canonical = Vec::with_capacity(2 + 32);
    path_canonical.push(0x01u8);
    path_canonical.push(32u8);
    path_canonical.extend_from_slice(user_pubkey_bytes);
    let t_c = causeway_frost_btc::tweak::compute_causeway_tweak(
        0,
        &tenant_bytes,
        &path_canonical,
    );
    let causeway_tweaked =
        causeway_frost_btc::causeway_tweak::apply_to_public_key_package(&pkp, &t_c)
            .map_err(|e| anyhow!("apply causeway tweak: {e}"))?;
    let final_pkp = causeway_tweaked.tweak::<&[u8]>(None);

    let signature = frost::Signature::deserialize(sig)
        .map_err(|e| anyhow!("deserialize sig: {e:?}"))?;
    final_pkp
        .verifying_key()
        .verify(msg, &signature)
        .map_err(|e| anyhow!("verify failed: {e:?}"))
}
