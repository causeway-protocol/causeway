//! lightwalletd compact-block subscription client.
//!
//! Wraps `CompactTxStreamerClient::get_block_range` with a resume
//! checkpoint pattern (validated by spike H against live regtest):
//! on disconnect, restart from `last_seen_height + 1`.

use anyhow::{Context, Result};
use tonic::transport::Channel;

pub mod pb {
    tonic::include_proto!("cash.z.wallet.sdk.rpc");
}

use pb::compact_tx_streamer_client::CompactTxStreamerClient;
use pb::{BlockId, BlockRange, ChainSpec};

pub struct LwdClient {
    pub inner: CompactTxStreamerClient<Channel>,
    /// Address used at connect time; remembered so reconnects after a
    /// disconnect resume from `last_seen_height + 1` against the same
    /// endpoint. Spike H validated this resume pattern against live
    /// regtest.
    pub addr: String,
}

impl LwdClient {
    pub async fn connect(addr: &str) -> Result<Self> {
        let inner = CompactTxStreamerClient::connect(addr.to_string())
            .await
            .with_context(|| format!("connect lwd at {addr}"))?;
        Ok(Self { inner, addr: addr.to_string() })
    }

    /// Reconnect + resume from `last_seen_height + 1` so a mid-stream
    /// disconnect doesn't trigger a full chain rescan.
    pub async fn reconnect_and_resume(
        &mut self,
        last_seen_height: u64,
        end_inclusive: u64,
    ) -> Result<tonic::Streaming<pb::CompactBlock>> {
        let new = CompactTxStreamerClient::connect(self.addr.clone())
            .await
            .with_context(|| format!("reconnect lwd at {}", self.addr))?;
        self.inner = new;
        self.block_range(last_seen_height + 1, end_inclusive).await
    }

    pub async fn current_tip(&mut self) -> Result<u64> {
        let resp = self
            .inner
            .get_latest_block(ChainSpec {})
            .await
            .context("get_latest_block")?;
        Ok(resp.into_inner().height)
    }

    /// Stream compact blocks `[start, end_inclusive]`. The caller pulls
    /// from the returned `Streaming` and persists `last_seen_height`
    /// after each successfully processed block. On disconnect, call
    /// `block_range` again with `start = last_seen + 1`.
    pub async fn block_range(
        &mut self,
        start: u64,
        end_inclusive: u64,
    ) -> Result<tonic::Streaming<pb::CompactBlock>> {
        let req = BlockRange {
            start: Some(BlockId { height: start, hash: vec![] }),
            end: Some(BlockId { height: end_inclusive, hash: vec![] }),
            pool_types: vec![],
        };
        let stream = self
            .inner
            .get_block_range(req)
            .await
            .context("get_block_range")?
            .into_inner();
        Ok(stream)
    }

    /// Fetch the serialized Sapling note-commitment tree state at
    /// `height`. The returned hex string is the format produced by
    /// `zcashd`'s `z_gettreestate`, decodable via
    /// `zcash_primitives::merkle_tree::read_commitment_tree`.
    /// Required to bootstrap a scanner that starts mid-chain — without
    /// it, our local merkle tree begins empty and its root never
    /// matches the network's anchor, so spends are rejected with
    /// "missing inputs".
    pub async fn get_sapling_tree_state(
        &mut self,
        height: u64,
    ) -> Result<String> {
        let resp = self
            .inner
            .get_tree_state(BlockId { height, hash: vec![] })
            .await
            .with_context(|| format!("get_tree_state at height {height}"))?;
        Ok(resp.into_inner().sapling_tree)
    }

    /// Fetch the serialized Orchard note-commitment tree state at
    /// `height`. Same `z_gettreestate`-style return as
    /// `get_sapling_tree_state` but for the Orchard pool — required
    /// to bootstrap an Orchard scanner that starts mid-chain.
    pub async fn get_orchard_tree_state(&mut self, height: u64) -> Result<String> {
        let resp = self
            .inner
            .get_tree_state(BlockId { height, hash: vec![] })
            .await
            .with_context(|| format!("get_tree_state at height {height}"))?;
        Ok(resp.into_inner().orchard_tree)
    }

    pub async fn send_transaction(&mut self, raw_tx: Vec<u8>) -> Result<i32> {
        let resp = self
            .inner
            .send_transaction(pb::RawTransaction {
                data: raw_tx,
                height: 0,
            })
            .await
            .context("send_transaction")?;
        Ok(resp.into_inner().error_code)
    }
}
