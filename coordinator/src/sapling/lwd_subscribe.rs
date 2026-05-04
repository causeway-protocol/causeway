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
}

impl LwdClient {
    pub async fn connect(addr: &str) -> Result<Self> {
        let inner = CompactTxStreamerClient::connect(addr.to_string())
            .await
            .with_context(|| format!("connect lwd at {addr}"))?;
        Ok(Self { inner })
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
