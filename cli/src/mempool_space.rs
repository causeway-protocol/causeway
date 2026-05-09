//! mempool.space REST client.
//!
//! Mirrors the surface of `BitcoindClient` so the CLI can swap one
//! for the other based on env config. Useful when there's no local
//! `bitcoind` to talk to — mempool.space exposes a public mainnet
//! and testnet API at https://mempool.space/api/ (and per-chain
//! subdomains for testnet4 / signet).
//!
//! Endpoints used:
//!   GET  /blocks/tip/height                — chain tip
//!   GET  /address/:addr/utxo               — list UTXOs
//!   GET  /tx/:txid                         — fetch tx (find output value + spent flag)
//!   GET  /tx/:txid/outspend/:vout          — is this specific output spent?
//!   POST /tx                               — broadcast raw hex
//!
//! No auth. Rate limits apply (`mempool.space` is generous for read,
//! tighter for POST). For production use a self-hosted mempool
//! instance or Esplora.
//!
//! Same `UtxoEntry` and `BlockchainInfo` types so call sites are
//! interchangeable with `BitcoindClient`.

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;

use crate::bitcoind::{BlockchainInfo, UtxoEntry};

#[derive(Debug, Clone)]
pub struct MempoolSpaceClient {
    /// Base URL ending in `/api` (no trailing slash). Examples:
    ///   "https://mempool.space/api"             — mainnet
    ///   "https://mempool.space/testnet4/api"    — testnet4
    base_url: String,
    http: reqwest::Client,
}

impl MempoolSpaceClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        let mut url = base_url.into();
        if url.ends_with('/') {
            url.pop();
        }
        Self { base_url: url, http: reqwest::Client::new() }
    }

    /// Build a request URL by appending `path` (which should start with `/`).
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// `getblockchaininfo`-shaped result. mempool.space exposes only the
    /// current tip height; headers / IBD aren't surfaced. We treat
    /// `blocks == headers` and `ibd = false` because by definition the
    /// API serves only confirmed tip data.
    pub async fn get_blockchain_info(&self) -> Result<BlockchainInfo> {
        let tip: u64 = self
            .http
            .get(self.url("/blocks/tip/height"))
            .send()
            .await
            .context("mempool.space /blocks/tip/height")?
            .error_for_status()?
            .text()
            .await
            .context("read tip body")?
            .trim()
            .parse()
            .context("parse tip height")?;
        Ok(BlockchainInfo {
            blocks: tip,
            headers: tip,
            ibd: false,
            // We can't tell mainnet from testnet from the response;
            // surface what the caller asked for via the base URL.
            chain: chain_from_url(&self.base_url),
        })
    }

    /// List unspent outputs at an address.
    pub async fn scan_utxos_for_address(&self, address: &str) -> Result<Vec<UtxoEntry>> {
        #[derive(Deserialize)]
        struct U {
            txid: String,
            vout: u32,
            value: u64,
            status: UStatus,
        }
        #[derive(Deserialize)]
        struct UStatus {
            block_height: Option<u64>,
        }
        let list: Vec<U> = self
            .http
            .get(self.url(&format!("/address/{address}/utxo")))
            .send()
            .await
            .with_context(|| format!("GET /address/{address}/utxo"))?
            .error_for_status()?
            .json()
            .await
            .context("decode utxo list")?;
        Ok(list
            .into_iter()
            .map(|u| UtxoEntry {
                txid: u.txid,
                vout: u.vout,
                value_sats: u.value,
                height: u.status.block_height.unwrap_or(0),
            })
            .collect())
    }

    /// Look up a specific UTXO by `(txid, vout)`. Returns `None` if the
    /// output doesn't exist or has been spent — mirrors bitcoind's
    /// `gettxout` semantics.
    pub async fn get_txout(&self, txid: &str, vout: u32) -> Result<Option<UtxoEntry>> {
        // First: is this output already spent?
        #[derive(Deserialize)]
        struct Outspend {
            spent: bool,
        }
        let spent: Outspend = self
            .http
            .get(self.url(&format!("/tx/{txid}/outspend/{vout}")))
            .send()
            .await
            .context("GET /tx/.../outspend/...")?
            .error_for_status()?
            .json()
            .await
            .context("decode outspend")?;
        if spent.spent {
            return Ok(None);
        }
        // Then fetch the tx to read the output value.
        #[derive(Deserialize)]
        struct Tx {
            vout: Vec<TxOut>,
            status: TxStatus,
        }
        #[derive(Deserialize)]
        struct TxOut {
            value: u64,
        }
        #[derive(Deserialize)]
        struct TxStatus {
            block_height: Option<u64>,
        }
        let tx: Tx = self
            .http
            .get(self.url(&format!("/tx/{txid}")))
            .send()
            .await
            .with_context(|| format!("GET /tx/{txid}"))?
            .error_for_status()?
            .json()
            .await
            .context("decode tx")?;
        let out = tx
            .vout
            .get(vout as usize)
            .ok_or_else(|| anyhow!("vout {vout} out of range"))?;
        Ok(Some(UtxoEntry {
            txid: txid.to_string(),
            vout,
            value_sats: out.value,
            height: tx.status.block_height.unwrap_or(0),
        }))
    }

    /// Broadcast a raw transaction. Returns the txid on success.
    pub async fn send_raw_transaction(&self, hex_tx: &str) -> Result<String> {
        let resp = self
            .http
            .post(self.url("/tx"))
            .header("Content-Type", "text/plain")
            .body(hex_tx.to_string())
            .send()
            .await
            .context("POST /tx")?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow!(
                "mempool.space POST /tx failed: HTTP {}: {}",
                status,
                body
            ));
        }
        Ok(body.trim().to_string())
    }
}

fn chain_from_url(url: &str) -> String {
    if url.contains("/testnet4/") {
        "test4".into()
    } else if url.contains("/testnet/") {
        "test".into()
    } else if url.contains("/signet/") {
        "signet".into()
    } else {
        "main".into()
    }
}

/// Either client. Constructed once at command entry from env config;
/// the per-call match dispatches to the right implementation. Both
/// arms return the same `UtxoEntry` / `BlockchainInfo` types so call
/// sites don't care.
#[derive(Debug, Clone)]
pub enum BtcRpcClient {
    Bitcoind(crate::bitcoind::BitcoindClient),
    Mempool(MempoolSpaceClient),
}

impl BtcRpcClient {
    pub async fn get_blockchain_info(&self) -> Result<BlockchainInfo> {
        match self {
            BtcRpcClient::Bitcoind(c) => c.get_blockchain_info().await,
            BtcRpcClient::Mempool(c) => c.get_blockchain_info().await,
        }
    }

    pub async fn scan_utxos_for_address(&self, address: &str) -> Result<Vec<UtxoEntry>> {
        match self {
            BtcRpcClient::Bitcoind(c) => c.scan_utxos_for_address(address).await,
            BtcRpcClient::Mempool(c) => c.scan_utxos_for_address(address).await,
        }
    }

    pub async fn get_txout(&self, txid: &str, vout: u32) -> Result<Option<UtxoEntry>> {
        match self {
            BtcRpcClient::Bitcoind(c) => c.get_txout(txid, vout).await,
            BtcRpcClient::Mempool(c) => c.get_txout(txid, vout).await,
        }
    }

    pub async fn send_raw_transaction(&self, hex_tx: &str) -> Result<String> {
        match self {
            BtcRpcClient::Bitcoind(c) => c.send_raw_transaction(hex_tx).await,
            BtcRpcClient::Mempool(c) => c.send_raw_transaction(hex_tx).await,
        }
    }
}

/// Pick the right backend from env config. Falls back to bitcoind for
/// backwards compatibility with the existing demo path.
///   CAUSEWAY_BTC_BACKEND=mempool   → MempoolSpaceClient
///                       =bitcoind  → BitcoindClient (default)
/// Endpoint URLs come from CAUSEWAY_BITCOIND_RPC (bitcoind) or
/// CAUSEWAY_MEMPOOL_API_URL (mempool.space).
pub fn from_env_or_default(
    bitcoind_url: &str,
    mempool_url: Option<&str>,
) -> BtcRpcClient {
    let backend = std::env::var("CAUSEWAY_BTC_BACKEND").unwrap_or_else(|_| "bitcoind".into());
    match backend.as_str() {
        "mempool" => BtcRpcClient::Mempool(MempoolSpaceClient::new(
            mempool_url.unwrap_or("https://mempool.space/api"),
        )),
        _ => BtcRpcClient::Bitcoind(crate::bitcoind::BitcoindClient::new(bitcoind_url)),
    }
}
