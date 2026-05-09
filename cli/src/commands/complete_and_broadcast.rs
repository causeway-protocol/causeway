//! Two complementary commands:
//!
//!   `causeway-demo complete` — drive the FROST round through the
//!   coordinator, then submit `complete_signing` on Solana. Stops
//!   there: the aggregated 64-byte signature now lives in the
//!   `SigningRequest` account (`completed_signature`) and anyone
//!   watching the chain can pick it up.
//!
//!   `causeway-demo complete-and-broadcast` — same as `complete`, but
//!   also assembles the BTC tx witness and broadcasts via bitcoind.
//!
//! Splitting them mirrors how the spec frames the lifecycle: the
//! Solana audit trail is the protocol's source of truth; the BTC
//! broadcast is a side-effect anyone can perform once the chain holds
//! a valid signature.

use std::path::Path;
use std::str::FromStr;

use anyhow::{anyhow, Context, Result};
use bitcoin::consensus::encode::{deserialize as btc_deserialize, serialize_hex};
use bitcoin::{Transaction, Witness};
use causeway_frost_btc::frost;
use causeway_frost_btc::frost::keys::Tweak;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signer::Signer;

use crate::bitcoind::BitcoindClient;
use crate::commands::user_vault::PendingRequest;
use crate::solana_tx::{
    build_complete_signing_ix, build_ed25519_verify_ix, causeway_program_id,
    compute_payload_hash, compute_round_id, find_signing_request, find_tenant_authority,
    find_vault, load_keypair_from_file, submit_tx, tenant_demo_program_id,
    CompleteSigningArgs, SignatureFormatBorsh,
};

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
    rpc_url: &str,
    payer_path: &Path,
    request_id_hex: &str,
    bitmask: u8,
    user_pubkey_bs58: &str,
    broadcast: bool,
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
    // Derive the on-chain Solana PDAs we'll bind into the I4 payload
    // and the `complete_signing` instruction. The signing_request PDA
    // is the same one the tenant program created during initiate-send,
    // so the round_id we hand operators matches the on-chain ix's
    // expected round_id.
    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let request_id_bytes = hex::decode(request_id_hex).context("decode request_id hex")?;
    if request_id_bytes.len() != 32 {
        return Err(anyhow!("request_id must be 32 bytes"));
    }
    let mut request_id = [0u8; 32];
    request_id.copy_from_slice(&request_id_bytes);
    let (vault_pda, _) = find_vault(&causeway_id, /* AssetId::Btc */ 0, /* epoch */ 1);
    let (tenant_authority, _) =
        find_tenant_authority(&tenant_id, /* AssetId::Btc */ 0, &path_hash);
    let (signing_request_pda, _) = find_signing_request(
        &causeway_id,
        &vault_pda,
        &tenant_authority,
        &path_hash,
        &request_id,
    );
    let pda = signing_request_pda.to_bytes().to_vec();

    let url = if coordinator_url.starts_with("http") {
        coordinator_url.to_string()
    } else {
        format!("http://{coordinator_url}")
    };
    let mut client = CoordinatorControlClient::connect(url.clone())
        .await
        .with_context(|| format!("connect coordinator at {url}"))?;

    let req = RunSigningRoundRequest {
        signing_request_pda: pda.clone(),
        sighash_to_sign: sighash_bytes.clone(),
        derivation_path_canonical: path_canonical.clone(),
        derivation_path_hash: path_hash.to_vec(),
        attempt_index: 0,
        participating_bitmask: bitmask as u32,
        asset: "Btc".into(),
        sighash_kind: 0,
        vault: vault_pda.to_bytes().to_vec(),
        is_rotation_drain: false,
        destination_address_hash: vec![0u8; 32],
        signature_format: 0,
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

    // ---- Phase: submit complete_signing on Solana --------------------
    //
    // Builds:
    //   ix_n-5..ix_n-1 = 5 Ed25519Program verify ixs, ascending operator
    //                    index, message = canonical I4 payload_hash.
    //   ix_n           = causeway::complete_signing(args)
    //
    // The on-chain handler walks the instructions sysvar at positions
    // n-k_sig..n-1 and binds each Ed25519 sig's pubkey to
    // vault.operator_set[selected[j]].
    println!();
    println!("  {} submitting complete_signing on Solana...", ui::dim("→"));

    let participating = bitmask_to_bools(bitmask);
    let mut signature_blob = [0u8; 80];
    signature_blob[..64].copy_from_slice(&sig);
    let signature_len = 64u8;

    // Reconstruct the canonical I4 payload_hash that operators signed
    // and bake it into each Ed25519 message. Must match the on-chain
    // recomputation byte-for-byte.
    let mut tenant_bytes = [0u8; 32];
    tenant_bytes.copy_from_slice(&tenant_id.to_bytes());
    let mut request_pda_arr = [0u8; 32];
    request_pda_arr.copy_from_slice(&pda);
    let round_id_arr = compute_round_id(
        &request_pda_arr,
        0, // attempt_index
        &participating,
        &sighash_arr,
        &path_hash,
    );
    let payload_hash = compute_payload_hash(
        &request_pda_arr,
        &vault_pda.to_bytes(),
        &tenant_bytes,
        &path_hash,
        0,             // sighash_kind: BtcTaprootKeySpend
        &sighash_arr,
        0,             // signature_format: Schnorr64
        0,             // attempt_index
        &participating,
        &round_id_arr,
        false,         // is_rotation_drain
        &[0u8; 32],    // destination_address_hash
        &signature_blob[..signature_len as usize],
    );
    ui::step("I4 payload_hash:", &ui::dim(&hex::encode(payload_hash)));

    // Sort attestations by participant_index ascending so the on-chain
    // walk sees them in the same order operator_set[selected[..]] is
    // walked.
    let mut sorted = resp.attestations.clone();
    sorted.sort_by_key(|a| a.participant_index);

    let mut ed25519_ixs = Vec::with_capacity(5);
    for entry in &sorted {
        // Operator index in the [0..=6] bitmask space is participant
        // index - 1 (FROST identifiers are 1-based).
        let op_idx = entry.participant_index.saturating_sub(1) as usize;
        if op_idx >= 7 {
            return Err(anyhow!(
                "operator participant_index {} out of range",
                entry.participant_index
            ));
        }
        if entry.ed25519_signature.len() != 64 {
            return Err(anyhow!("attestation length != 64"));
        }
        if entry.identity_pubkey.len() != 32 {
            return Err(anyhow!("identity_pubkey length != 32"));
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&entry.ed25519_signature);
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&entry.identity_pubkey);
        ed25519_ixs.push(build_ed25519_verify_ix(&pk_arr, &sig_arr, &payload_hash));
    }
    if ed25519_ixs.len() != 5 {
        return Err(anyhow!(
            "expected 5 attestations for 5-of-7, got {}",
            ed25519_ixs.len()
        ));
    }

    let cs_args = CompleteSigningArgs {
        participating_operators: participating,
        attempt_index: 0,
        round_id: round_id_arr,
        signature_format: SignatureFormatBorsh::Schnorr64,
        signature_blob,
        signature_len,
    };
    let cs_ix = build_complete_signing_ix(
        &causeway_id,
        &Pubkey::new_from_array(request_pda_arr),
        &vault_pda,
        &cs_args,
    );

    // Stitch together: 5 Ed25519 ixs followed by complete_signing.
    let mut all_ixs = ed25519_ixs;
    all_ixs.push(cs_ix);

    let payer = load_keypair_from_file(payer_path)?;
    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    let cs_sig = submit_tx(&blocking_rpc, &payer, &all_ixs, &[])?;
    let cs_sig_str = cs_sig.to_string();
    ui::ok(&format!(
        "{} {}",
        ui::bold("complete_signing accepted"),
        ui::dim("(Solana audit trail closed)")
    ));
    ui::step("signature:", &ui::green(&cs_sig_str));
    ui::step(
        "explorer:",
        &ui::dim(&ui::solana_tx_link(&cs_sig_str, rpc_url)),
    );

    if !broadcast {
        println!();
        ui::ok(&format!(
            "{} {}",
            ui::bold("done — signature now lives on Solana"),
            ui::dim("(read SigningRequest.completed_signature)")
        ));
        ui::step("signing_request:", &ui::cyan(&Pubkey::new_from_array(request_pda_arr).to_string()));
        println!();
        println!(
            "  {} run: {} {}",
            ui::dim("next"),
            ui::bold("causeway-demo broadcast"),
            ui::dim(&format!("--request-id {} --user-pubkey {}", request_id_hex, user_pubkey_bs58)),
        );
        println!();
        return Ok(());
    }

    // Stuff the witness and broadcast.
    let unsigned_bytes = hex::decode(&pending.unsigned_tx_hex).context("decode unsigned tx hex")?;
    let mut tx: Transaction =
        btc_deserialize(&unsigned_bytes).context("deserialize unsigned tx")?;
    tx.input[0].witness = Witness::from_slice(&[&sig[..]]);
    let signed_hex = serialize_hex(&tx);
    ui::step("signed tx size:", &format!("{} bytes", signed_hex.len() / 2));

    println!();
    let mempool_url = std::env::var("CAUSEWAY_MEMPOOL_API_URL").ok();
    let txid = if let Some(url) = mempool_url {
        println!("  {} broadcasting via mempool.space ({})...", ui::dim("→"), url);
        let client = crate::mempool_space::MempoolSpaceClient::new(url);
        client
            .send_raw_transaction(&signed_hex)
            .await
            .context("broadcast")?
    } else {
        println!("  {} broadcasting via bitcoind...", ui::dim("→"));
        bitcoind
            .send_raw_transaction(&signed_hex)
            .await
            .context("broadcast")?
    };
    let network_label = std::env::var("CAUSEWAY_BTC_NETWORK").unwrap_or_else(|_| "testnet4".into());
    ui::ok(&format!("{} {}", ui::bold("broadcast accepted"), ui::dim(&format!("(on {network_label})"))));
    ui::step("txid:", &ui::green(&txid));
    ui::step("explorer:", &ui::dim(&ui::btc_tx_link(&txid, &network_label)));
    println!();
    Ok(())
}

fn bitmask_to_bools(byte: u8) -> [bool; 7] {
    let mut out = [false; 7];
    for i in 0..7 {
        out[i] = (byte & (1 << i)) != 0;
    }
    out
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
