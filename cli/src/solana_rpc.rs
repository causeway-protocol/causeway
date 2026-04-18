//! Minimal Solana JSON-RPC shim.
//!
//! For the CLI we mostly need: `getHealth` (sync gate), `getSlot`
//! (deadline computation), `getAccountInfo` (poll request status), and
//! `requestAirdrop` (in dev). Full transaction submission lives in the
//! coordinator's main.rs once it's wired up; the demo CLI submits via
//! the coordinator rather than directly.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct SolanaRpc {
    url: String,
    http: reqwest::Client,
}

impl SolanaRpc {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            http: reqwest::Client::new(),
        }
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        #[derive(Serialize)]
        struct Req<'a> {
            jsonrpc: &'static str,
            id: u32,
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
                jsonrpc: "2.0",
                id: 1,
                method,
                params,
            })
            .send()
            .await
            .with_context(|| format!("POST {}", self.url))?
            .error_for_status()?
            .json::<Resp>()
            .await?;
        if let Some(err) = body.error {
            return Err(anyhow!("{method} returned error: {err}"));
        }
        body.result
            .ok_or_else(|| anyhow!("{method} returned null result"))
    }

    /// Health probe — used as a sync gate before issuing other calls.
    pub async fn get_health(&self) -> Result<()> {
        let v = self.call("getHealth", json!([])).await?;
        let s = v.as_str().unwrap_or_default();
        if s == "ok" {
            Ok(())
        } else {
            Err(anyhow!("solana-validator returned unexpected health: {s:?}"))
        }
    }

    pub async fn get_slot(&self) -> Result<u64> {
        let v = self.call("getSlot", json!([])).await?;
        v.as_u64()
            .ok_or_else(|| anyhow!("getSlot returned non-numeric"))
    }

    /// Returns the base64-encoded account data, or None if the account
    /// doesn't exist. Caller decodes per the account's schema.
    pub async fn get_account_data_base64(&self, pubkey: &str) -> Result<Option<String>> {
        let v = self
            .call(
                "getAccountInfo",
                json!([pubkey, {"encoding": "base64"}]),
            )
            .await?;
        let value = &v["value"];
        if value.is_null() {
            return Ok(None);
        }
        let arr = value["data"]
            .as_array()
            .ok_or_else(|| anyhow!("getAccountInfo data not array"))?;
        let b64 = arr
            .first()
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("getAccountInfo data[0] not string"))?
            .to_string();
        Ok(Some(b64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_url_round_trips_through_constructor() {
        let rpc = SolanaRpc::new("http://localhost:8899");
        assert_eq!(rpc.url, "http://localhost:8899");
    }
}
