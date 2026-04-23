//! Thin wrapper around alloy's HTTP provider for ETH RPC calls.
//!
//! Centralises URL parsing and provider construction so the
//! initiate / broadcast paths don't duplicate boilerplate. Read-only
//! operations only — local signing happens via the threshold quorum,
//! not here.

use alloy::primitives::{Address, B256};
use alloy::providers::{Provider, ProviderBuilder, RootProvider};
use alloy::rpc::types::eth::TransactionReceipt;
use alloy::transports::http::{Client as HttpClient, Http};
use anyhow::{Context, Result};

pub struct EthRpc {
    pub provider: RootProvider<Http<HttpClient>>,
}

impl EthRpc {
    pub fn new(url: &str) -> Result<Self> {
        let parsed = url.parse().with_context(|| format!("parse {url}"))?;
        let provider = ProviderBuilder::new().on_http(parsed);
        Ok(Self { provider })
    }

    pub async fn chain_id(&self) -> Result<u64> {
        Ok(self.provider.get_chain_id().await?)
    }

    pub async fn nonce(&self, addr: Address) -> Result<u64> {
        Ok(self.provider.get_transaction_count(addr).await?)
    }

    pub async fn balance(&self, addr: Address) -> Result<alloy::primitives::U256> {
        Ok(self.provider.get_balance(addr).await?)
    }

    /// Submit a raw RLP-encoded signed tx. Returns the tx hash.
    pub async fn send_raw(&self, raw_hex: &str) -> Result<B256> {
        let bytes = hex::decode(raw_hex.trim_start_matches("0x")).context("decode raw hex")?;
        let pending = self
            .provider
            .send_raw_transaction(&bytes)
            .await
            .context("send_raw_transaction")?;
        Ok(*pending.tx_hash())
    }

    /// Wait for a receipt — useful for end-to-end test scripts.
    pub async fn wait_receipt(&self, tx_hash: B256) -> Result<Option<TransactionReceipt>> {
        // Simple poll loop; alloy's PendingTransactionBuilder offers a
        // built-in `with_confirmations` but we keep the dep surface
        // minimal here.
        for _ in 0..30 {
            if let Some(r) = self.provider.get_transaction_receipt(tx_hash).await? {
                return Ok(Some(r));
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        Ok(None)
    }
}
