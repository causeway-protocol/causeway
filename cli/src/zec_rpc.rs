//! Lightwalletd gRPC client for the Zcash side of the M1.2 demo.
//!
//! Why lightwalletd vs zebra/zcashd RPC: a fresh testnet sync from
//! genesis takes hours-to-days on a developer laptop. Pointing the
//! demo at ECC-aligned community lightwalletd endpoints
//! (`testnet.zec.rocks:9067`, `zec.rocks:9067`) sidesteps that
//! entirely — these servers are pre-synced and accept v5 transparent
//! txs via `SendTransaction`.
//!
//! What we use:
//!   * `GetLightdInfo` — chain tip height + active consensus_branch_id
//!     (so the unsigned-tx encoder can stamp the right branch_id and
//!     `expiry_height = blockHeight + 40` for ~1h of mempool slack)
//!   * `GetAddressUtxos` — find a UTXO at the vault's t-address
//!   * `GetTransaction` — wait for inclusion of our broadcast tx
//!   * `SendTransaction` — broadcast the signed v5 bytes
//!
//! All RPCs run over TLS (port 9067). Native-roots cert chain is
//! sufficient — these endpoints front via let's-encrypt-style certs.

use anyhow::{anyhow, Context, Result};
use std::time::Duration;
use tonic::transport::{Channel, ClientTlsConfig};

pub mod proto {
    tonic::include_proto!("cash.z.wallet.sdk.rpc");
}

use proto::compact_tx_streamer_client::CompactTxStreamerClient;
use proto::{
    Address, AddressList, ChainSpec, Empty, GetAddressUtxosArg, GetAddressUtxosReplyList,
    LightdInfo, RawTransaction, SendResponse, TxFilter,
};

/// One UTXO found at a transparent address. We carry just what we
/// need to construct the next spending tx; lightwalletd's reply has a
/// few extra fields we don't read.
#[derive(Debug, Clone)]
pub struct Utxo {
    pub txid: [u8; 32],
    pub vout_index: u32,
    pub script_pubkey: Vec<u8>,
    pub value_zat: u64,
    pub height: u64,
}

pub struct LightwalletdClient {
    inner: CompactTxStreamerClient<Channel>,
}

impl LightwalletdClient {
    /// Connect to a lightwalletd endpoint.
    ///
    /// `url` may be `host:port` (TLS assumed when port == 9067), a
    /// full `https://...` URL, or `http://...` for local plaintext.
    pub async fn connect(url: &str) -> Result<Self> {
        let (uri, use_tls) = if url.starts_with("https://") {
            (url.to_string(), true)
        } else if url.starts_with("http://") {
            (url.to_string(), false)
        } else if url.ends_with(":9067") || url.contains(":443") {
            (format!("https://{url}"), true)
        } else {
            (format!("http://{url}"), false)
        };

        let endpoint = Channel::from_shared(uri.clone())
            .with_context(|| format!("parse lightwalletd uri {uri}"))?
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30));
        let endpoint = if use_tls {
            endpoint
                .tls_config(ClientTlsConfig::new().with_native_roots())
                .with_context(|| "configure TLS for lightwalletd")?
        } else {
            endpoint
        };
        let channel = endpoint
            .connect()
            .await
            .with_context(|| format!("connect lightwalletd at {uri}"))?;
        Ok(Self {
            inner: CompactTxStreamerClient::new(channel),
        })
    }

    /// `GetLightdInfo` — returns chain name, tip height, and active
    /// consensus_branch_id (hex-encoded u32 string).
    pub async fn lightd_info(&mut self) -> Result<LightdInfo> {
        let resp = self
            .inner
            .get_lightd_info(Empty {})
            .await
            .context("GetLightdInfo")?;
        Ok(resp.into_inner())
    }

    /// Convenience: parse `LightdInfo.consensusBranchId` (string) into
    /// a u32. The proto stores the branch id as a hex string —
    /// `"c2d6d0b4"` for Nu5, etc.
    pub fn parse_branch_id(info: &LightdInfo) -> Result<u32> {
        let raw = info.consensus_branch_id.trim();
        let stripped = raw.trim_start_matches("0x");
        u32::from_str_radix(stripped, 16)
            .with_context(|| format!("parse consensusBranchId hex '{raw}'"))
    }

    /// Latest block height according to the lightwalletd backend.
    pub async fn latest_block_height(&mut self) -> Result<u64> {
        let resp = self
            .inner
            .get_latest_block(ChainSpec {})
            .await
            .context("GetLatestBlock")?;
        Ok(resp.into_inner().height)
    }

    /// Find UTXOs at a list of t-addresses. Returns the first up-to
    /// `max_entries` for each address, starting at `start_height`
    /// (use 0 for "all").
    pub async fn get_address_utxos(
        &mut self,
        addresses: &[String],
        start_height: u64,
        max_entries: u32,
    ) -> Result<Vec<Utxo>> {
        let req = GetAddressUtxosArg {
            addresses: addresses.to_vec(),
            start_height,
            max_entries,
        };
        let reply: GetAddressUtxosReplyList = self
            .inner
            .get_address_utxos(req)
            .await
            .context("GetAddressUtxos")?
            .into_inner();
        let mut out = Vec::with_capacity(reply.address_utxos.len());
        for u in reply.address_utxos {
            if u.txid.len() != 32 {
                return Err(anyhow!(
                    "lightwalletd returned txid of {} bytes",
                    u.txid.len()
                ));
            }
            let mut txid = [0u8; 32];
            txid.copy_from_slice(&u.txid);
            if u.value_zat < 0 {
                return Err(anyhow!("negative value_zat {}", u.value_zat));
            }
            out.push(Utxo {
                txid,
                vout_index: u.index as u32,
                script_pubkey: u.script,
                value_zat: u.value_zat as u64,
                height: u.height,
            });
        }
        Ok(out)
    }

    /// Total balance at a transparent address. Useful for UI
    /// pre-flight check before initiating a send.
    pub async fn taddress_balance(&mut self, addresses: &[String]) -> Result<u64> {
        let req = AddressList {
            addresses: addresses.to_vec(),
        };
        let reply = self
            .inner
            .get_taddress_balance(req)
            .await
            .context("GetTaddressBalance")?
            .into_inner();
        if reply.value_zat < 0 {
            return Err(anyhow!("negative balance: {}", reply.value_zat));
        }
        Ok(reply.value_zat as u64)
    }

    /// Submit signed v5 bytes to the network. Maps non-zero
    /// `errorCode` into an Err with the server's message.
    pub async fn send_transaction(&mut self, tx_bytes: &[u8]) -> Result<()> {
        let req = RawTransaction {
            data: tx_bytes.to_vec(),
            height: 0,
        };
        let resp: SendResponse = self
            .inner
            .send_transaction(req)
            .await
            .context("SendTransaction")?
            .into_inner();
        if resp.error_code != 0 {
            return Err(anyhow!(
                "lightwalletd rejected tx (errorCode={}): {}",
                resp.error_code,
                resp.error_message
            ));
        }
        Ok(())
    }

    /// Fetch a tx by hash. Returns the raw bytes + the block height.
    /// `height == 0` means the tx is in the mempool but not yet mined.
    pub async fn get_transaction(&mut self, txid: &[u8; 32]) -> Result<(Vec<u8>, u64)> {
        let req = TxFilter {
            block: None,
            index: 0,
            hash: txid.to_vec(),
        };
        let resp = self
            .inner
            .get_transaction(req)
            .await
            .context("GetTransaction")?
            .into_inner();
        Ok((resp.data, resp.height))
    }

    /// Poll `GetTransaction` until the tx is mined into a block.
    /// Returns the inclusion block height.
    pub async fn wait_for_inclusion(
        &mut self,
        txid: &[u8; 32],
        timeout: Duration,
    ) -> Result<u64> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let (_, height) = self.get_transaction(txid).await?;
            if height != 0 && height != 0xFFFFFFFFFFFFFFFF {
                return Ok(height);
            }
            if std::time::Instant::now() >= deadline {
                return Err(anyhow!(
                    "timed out waiting for tx 0x{} to confirm",
                    hex::encode(txid)
                ));
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    /// Convenience: wrap a single t-address into the gRPC `Address`
    /// shape. Used by stream-based RPCs we don't currently call but
    /// kept for symmetry with the proto.
    #[allow(dead_code)]
    pub fn one_address(addr: String) -> Address {
        Address { address: addr }
    }
}

/// Resolve a `--network` flag value to a lightwalletd endpoint URL.
/// Mirrors the resolver in `config::resolve_eth_rpc_url`.
///
///   `testnet` → `https://testnet.zec.rocks:443` (override via
///                `CAUSEWAY_LIGHTWALLETD_TESTNET_URL`)
///   `mainnet` → `https://zec.rocks:443` (override via
///                `CAUSEWAY_LIGHTWALLETD_MAINNET_URL`)
///   anything starting with http:// or https:// is passed through
///   unmodified.
///
/// Note on port choice: `zec.rocks` exposes :9067 for direct gRPC and
/// :443 for HTTPS-fronted gRPC. As of M1.2 the :9067 port was
/// rejecting tonic's h2 handshake (likely h2c-only or non-standard
/// config); :443 works clean. Override env vars exist for when
/// individual operators run their own lightwalletd on :9067.
pub fn resolve_lightwalletd_url(network: &str) -> Result<String> {
    match network {
        "" | "testnet" => Ok(std::env::var("CAUSEWAY_LIGHTWALLETD_TESTNET_URL")
            .unwrap_or_else(|_| "https://testnet.zec.rocks:443".into())),
        "mainnet" => Ok(std::env::var("CAUSEWAY_LIGHTWALLETD_MAINNET_URL")
            .unwrap_or_else(|_| "https://zec.rocks:443".into())),
        // Local regtest stack: zcashd + lightwalletd brought up via
        // `docker compose up zcashd lightwalletd`. lightwalletd is
        // bound to host port 9067 and runs `--no-tls-very-insecure`.
        "regtest" | "local" => Ok(std::env::var("CAUSEWAY_LIGHTWALLETD_REGTEST_URL")
            .unwrap_or_else(|_| "http://localhost:9067".into())),
        url if url.starts_with("http://") || url.starts_with("https://") => Ok(url.to_string()),
        url if url.contains(':') => Ok(url.to_string()),
        other => Err(anyhow!(
            "unknown --network value '{other}'; expected testnet|mainnet|regtest|<host:port>|<http(s) url>"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::LightdInfo as L;

    #[test]
    fn parse_branch_id_handles_known_hex_values() {
        let mut info = L::default();
        info.consensus_branch_id = "c2d6d0b4".into(); // Nu5
        assert_eq!(LightwalletdClient::parse_branch_id(&info).unwrap(), 0xc2d6_d0b4);

        info.consensus_branch_id = "0xc2d6d0b4".into();
        assert_eq!(LightwalletdClient::parse_branch_id(&info).unwrap(), 0xc2d6_d0b4);
    }

    #[test]
    fn resolver_produces_expected_endpoints() {
        std::env::remove_var("CAUSEWAY_LIGHTWALLETD_TESTNET_URL");
        std::env::remove_var("CAUSEWAY_LIGHTWALLETD_MAINNET_URL");
        std::env::remove_var("CAUSEWAY_LIGHTWALLETD_REGTEST_URL");
        assert_eq!(
            resolve_lightwalletd_url("testnet").unwrap(),
            "https://testnet.zec.rocks:443"
        );
        assert_eq!(
            resolve_lightwalletd_url("mainnet").unwrap(),
            "https://zec.rocks:443"
        );
        assert_eq!(
            resolve_lightwalletd_url("regtest").unwrap(),
            "http://localhost:9067"
        );
        assert_eq!(
            resolve_lightwalletd_url("local").unwrap(),
            "http://localhost:9067"
        );
        assert!(resolve_lightwalletd_url("garbage").is_err());

        // Override env var should win.
        std::env::set_var("CAUSEWAY_LIGHTWALLETD_TESTNET_URL", "my.lwd:9067");
        assert_eq!(
            resolve_lightwalletd_url("testnet").unwrap(),
            "my.lwd:9067"
        );
        std::env::remove_var("CAUSEWAY_LIGHTWALLETD_TESTNET_URL");
    }

    #[test]
    fn resolver_passes_through_literal_urls() {
        assert_eq!(
            resolve_lightwalletd_url("http://localhost:9067").unwrap(),
            "http://localhost:9067"
        );
        assert_eq!(
            resolve_lightwalletd_url("https://my.lwd.example:9067").unwrap(),
            "https://my.lwd.example:9067"
        );
    }
}
