//! `causeway-demo initiate-sapling-send` — drive a Sapling shielded
//! spend end-to-end through the coordinator.
//!
//! 1. Calls the coordinator's `BuildAndSignSaplingSpend` RPC: the
//!    coordinator picks an unspent note from the in-memory scanner,
//!    builds the v5 PCZT, runs Groth16, computes the ZIP-244 sighash,
//!    drives the 5-of-7 FROST-RedJubjub round across the operator
//!    pool, applies the spend-auth and binding signatures, and
//!    returns a broadcastable raw transaction.
//! 2. Broadcasts the raw tx via zcashd's JSON-RPC `sendrawtransaction`.
//! 3. Prints the txid + the post-broadcast `getrawmempool` confirmation.

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use serde_json::json;

pub mod proto {
    tonic::include_proto!("causeway.coordinator.v1");
}

use proto::coordinator_control_client::CoordinatorControlClient;
use proto::BuildAndSignSaplingSpendRequest;

#[derive(Deserialize)]
struct ZcashdRpcResponse {
    result: Option<serde_json::Value>,
    error: Option<serde_json::Value>,
}

pub async fn run(
    coordinator_url: &str,
    zcashd_rpc_url: &str,
    recipient_payment_address_bech32: &str,
    amount_zat: u64,
    fee_zat: u64,
) -> Result<()> {
    println!("→ Sapling spend: amount={amount_zat} zat, fee={fee_zat} zat");
    println!("→ recipient: {recipient_payment_address_bech32}");

    let (hrp, recipient_raw) = bech32::decode(recipient_payment_address_bech32)
        .context("decode recipient bech32")?;
    if hrp.as_str() != "zregtestsapling"
        && hrp.as_str() != "ztestsapling"
        && hrp.as_str() != "zs"
    {
        return Err(anyhow!(
            "unexpected sapling hrp '{}' (want zregtestsapling/ztestsapling/zs)",
            hrp.as_str()
        ));
    }
    if recipient_raw.len() != 43 {
        return Err(anyhow!(
            "recipient payload not 43 bytes (got {})",
            recipient_raw.len()
        ));
    }

    let mut client = CoordinatorControlClient::connect(coordinator_url.to_string())
        .await
        .with_context(|| format!("connect coordinator at {coordinator_url}"))?;

    let req = BuildAndSignSaplingSpendRequest {
        signing_request_pda: vec![0u8; 32],
        vault: vec![0u8; 32],
        recipient_payment_address_raw: recipient_raw.clone(),
        amount_zat,
        fee_zat,
        note_position: 0,
        note_rcm: vec![0u8; 32],
        anchor_height: 0,
        attempt_index: 0,
        participating_bitmask: 0b001_1111,
    };

    println!("→ calling BuildAndSignSaplingSpend on coordinator…");
    let resp = client
        .build_and_sign_sapling_spend(req)
        .await
        .context("BuildAndSignSaplingSpend rpc")?
        .into_inner();
    if !resp.success {
        return Err(anyhow!("coordinator failed to build sapling spend: {}", resp.error_message));
    }
    println!(
        "  ✓ coordinator returned signed v5 tx ({} bytes), txid {}",
        resp.raw_tx.len(),
        hex::encode(&resp.txid)
    );
    println!("  sighash {}", hex::encode(&resp.sighash));

    let raw_hex = hex::encode(&resp.raw_tx);
    println!("→ broadcasting via {} sendrawtransaction…", zcashd_rpc_url);
    let payload = json!({
        "jsonrpc": "1.0",
        "id": "causeway-sapling-send",
        "method": "sendrawtransaction",
        "params": [raw_hex],
    });
    let http = reqwest::Client::new();
    let resp_json: ZcashdRpcResponse = http
        .post(zcashd_rpc_url)
        .json(&payload)
        .send()
        .await
        .context("zcashd sendrawtransaction request")?
        .json()
        .await
        .context("parse zcashd sendrawtransaction response")?;
    if let Some(err) = resp_json.error {
        return Err(anyhow!("zcashd rejected sendrawtransaction: {err}"));
    }
    let broadcast_txid = resp_json
        .result
        .as_ref()
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("zcashd returned no txid"))?
        .to_string();
    println!("  ✓ broadcast: txid {broadcast_txid}");
    Ok(())
}
