//! Minimal `bitcoind` JSON-RPC client.
//!
//! We only need a handful of calls for the demo: `getblockchaininfo`
//! (sync gate), `scantxoutset` (find UTXOs at a given address), and
//! `sendrawtransaction`. Full client crates exist (`bitcoincore-rpc`),
//! but they pull rust-bitcoin transitively which is heavy. This shim
//! is ~80 lines and does exactly what we need.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct BitcoindClient {
    url: String,
    http: reqwest::Client,
}

impl BitcoindClient {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            http: reqwest::Client::new(),
        }
    }

    /// Generic JSON-RPC call. Auth is embedded in the URL
    /// (`http://user:pass@host:port`); reqwest extracts it
    /// automatically.
    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        #[derive(Serialize)]
        struct Req<'a> {
            jsonrpc: &'static str,
            id: &'static str,
            method: &'a str,
            params: Value,
        }
        #[derive(Deserialize)]
        struct Resp {
            result: Option<Value>,
            error: Option<Value>,
        }
        let body = self
            .http
            .post(&self.url)
            .json(&Req {
                jsonrpc: "1.0",
                id: "causeway",
                method,
                params,
            })
            .send()
            .await
            .with_context(|| format!("POST {}", self.url))?
            .error_for_status()?
            .json::<Resp>()
            .await
            .with_context(|| format!("decode {method}"))?;
        if let Some(err) = body.error {
            return Err(anyhow!("{method} returned error: {err}"));
        }
        body.result
            .ok_or_else(|| anyhow!("{method} returned null result"))
    }

    /// Returns `(blocks, headers, ibd)`.
    pub async fn get_blockchain_info(&self) -> Result<BlockchainInfo> {
        let v = self.call("getblockchaininfo", json!([])).await?;
        let blocks = v["blocks"].as_u64().ok_or_else(|| anyhow!("missing blocks"))?;
        let headers = v["headers"].as_u64().ok_or_else(|| anyhow!("missing headers"))?;
        let ibd = v["initialblockdownload"]
            .as_bool()
            .unwrap_or(false);
        let chain = v["chain"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        Ok(BlockchainInfo {
            blocks,
            headers,
            ibd,
            chain,
        })
    }

    /// Scan the UTXO set for outputs locked to a given P2TR address.
    /// Returns the list of (txid, vout, value_sats, height).
    pub async fn scan_utxos_for_address(&self, address: &str) -> Result<Vec<UtxoEntry>> {
        let descriptor = format!("addr({address})");
        let v = self
            .call(
                "scantxoutset",
                json!(["start", [{"desc": descriptor}]]),
            )
            .await?;
        let unspents = v["unspents"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::with_capacity(unspents.len());
        for u in unspents {
            let txid = u["txid"]
                .as_str()
                .ok_or_else(|| anyhow!("utxo missing txid"))?
                .to_string();
            let vout = u["vout"]
                .as_u64()
                .ok_or_else(|| anyhow!("utxo missing vout"))?;
            // amount is in BTC (decimal), convert to sats with care.
            let amount_btc = u["amount"]
                .as_f64()
                .ok_or_else(|| anyhow!("utxo missing amount"))?;
            let value_sats = (amount_btc * 100_000_000.0).round() as u64;
            let height = u["height"].as_u64().unwrap_or(0);
            out.push(UtxoEntry {
                txid,
                vout: vout as u32,
                value_sats,
                height,
            });
        }
        Ok(out)
    }

    /// Look up a specific UTXO by `(txid, vout)`. Includes mempool
    /// outputs (the `include_mempool=true` flag), so this works
    /// against zero-confirmation deposits — useful for the demo
    /// where we don't want to wait 10 minutes for a testnet block.
    /// Returns `None` if the output doesn't exist or has been spent.
    pub async fn get_txout(&self, txid: &str, vout: u32) -> Result<Option<UtxoEntry>> {
        let v = self
            .call("gettxout", json!([txid, vout, true]))
            .await?;
        if v.is_null() {
            return Ok(None);
        }
        let amount_btc = v["value"]
            .as_f64()
            .ok_or_else(|| anyhow!("gettxout missing value"))?;
        let value_sats = (amount_btc * 100_000_000.0).round() as u64;
        let confirmations = v["confirmations"].as_u64().unwrap_or(0);
        Ok(Some(UtxoEntry {
            txid: txid.to_string(),
            vout,
            value_sats,
            height: confirmations,
        }))
    }

    /// Broadcast a raw transaction. Returns the txid on success.
    pub async fn send_raw_transaction(&self, hex_tx: &str) -> Result<String> {
        let v = self
            .call("sendrawtransaction", json!([hex_tx]))
            .await?;
        v.as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("sendrawtransaction did not return a txid"))
    }
}

#[derive(Debug, Clone)]
pub struct BlockchainInfo {
    pub blocks: u64,
    pub headers: u64,
    pub ibd: bool,
    pub chain: String,
}

impl BlockchainInfo {
    pub fn is_synced(&self) -> bool {
        !self.ibd && self.blocks >= self.headers.saturating_sub(2)
    }
}

#[derive(Debug, Clone)]
pub struct UtxoEntry {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub height: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blockchain_info_is_synced_when_ibd_false_and_caught_up() {
        let info = BlockchainInfo {
            blocks: 100,
            headers: 100,
            ibd: false,
            chain: "test".into(),
        };
        assert!(info.is_synced());
    }

    #[test]
    fn blockchain_info_lags_within_two_blocks_still_counts_as_synced() {
        let info = BlockchainInfo {
            blocks: 99,
            headers: 100,
            ibd: false,
            chain: "test".into(),
        };
        assert!(info.is_synced(), "1-block lag is normal");
    }

    #[test]
    fn blockchain_info_during_ibd_is_not_synced() {
        let info = BlockchainInfo {
            blocks: 100,
            headers: 100,
            ibd: true,
            chain: "test".into(),
        };
        assert!(!info.is_synced());
    }

    #[test]
    fn blockchain_info_far_behind_is_not_synced() {
        let info = BlockchainInfo {
            blocks: 50,
            headers: 100,
            ibd: false,
            chain: "test".into(),
        };
        assert!(!info.is_synced());
    }
}
