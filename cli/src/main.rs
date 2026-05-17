//! `causeway-demo` — single-binary driver for the local Causeway stack.
//!
//! Subcommands shape the demo flow:
//!
//! ```text
//! causeway-demo init-protocol      # one-shot: stamp ProtocolConfig PDA
//! causeway-demo dkg                # run the 5-of-7 FROST DKG
//! causeway-demo init-vault --epoch 1
//! causeway-demo derive-address     # print the tb1p… address for `(vault, tenant, alice)`
//! causeway-demo fund-status        # poll bitcoind for the address's UTXOs
//! causeway-demo send <to> --amount-sats 50000
//! causeway-demo watch              # tail SigningRequest events
//! ```
//!
//! Live RPC wiring lives behind the `Config` struct populated from
//! environment variables (see `.env.example`).

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing_subscriber::{fmt, EnvFilter};

mod bitcoind;
mod commands;
mod config;
mod eth_rpc;
mod mempool_space;
mod solana_rpc;
mod solana_tx;
mod ui;
mod zec_rpc;

#[derive(Parser, Debug)]
#[command(name = "causeway-demo", version, about = "Causeway end-to-end demo driver")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// One-shot: create the ProtocolConfig PDA and stamp the three
    /// authority pubkeys. Run once after `docker-compose up`.
    InitProtocol {
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
    },
    /// Drive the 5-of-7 FROST DKG ceremony across the running operator
    /// containers. Writes share files into each operator's volume.
    Dkg,
    /// Initialise a vault for `--epoch`. Defaults to epoch 1.
    InitVault {
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
    },
    /// Print the derived `tb1p…` address for the demo path.
    DeriveAddress {
        #[arg(long, default_value = "alice")]
        path: String,
    },
    /// Poll bitcoind for UTXOs at the derived address. Blocks until
    /// at least one confirmed UTXO is observed.
    FundStatus {
        #[arg(long, default_value = "alice")]
        path: String,
    },
    /// Initiate a BTC send from the derived address to `<to>`.
    Send {
        to: String,
        #[arg(long, default_value_t = 50_000)]
        amount_sats: u64,
        #[arg(long, default_value = "alice")]
        path: String,
    },
    /// Tail SigningRequest lifecycle events from the Causeway program.
    Watch,
    /// Run DKG + write per-operator share files + identities for the
    /// 7-of-7 demo stack. Idempotent for identities (existing keys are
    /// retained); shares are overwritten every run.
    BootstrapOperators {
        #[arg(long, default_value = "Btc")]
        asset: String,
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        #[arg(long, default_value = "./bootstrap")]
        output_dir: std::path::PathBuf,
    },
    /// Run cait-sith ETH DKG + write per-operator ECDSA share files
    /// and secp256k1 identity files for the 5-of-7 demo stack.
    /// Idempotent for identities; shares are overwritten every run.
    BootstrapOperatorsEth {
        #[arg(long, default_value = "Eth")]
        asset: String,
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        #[arg(long, default_value = "./bootstrap")]
        output_dir: std::path::PathBuf,
    },
    /// Run cait-sith ZEC-T DKG + write per-operator ECDSA share files
    /// and secp256k1 identity files. Same shape as the ETH bootstrap;
    /// distinct files (`zec-shares/`, `zec-identities/`) so ZEC keys
    /// rotate independently.
    BootstrapOperatorsZec {
        #[arg(long, default_value = "ZecT")]
        asset: String,
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        #[arg(long, default_value = "./bootstrap")]
        output_dir: std::path::PathBuf,
    },
    /// Run trusted-dealer FROST-RedJubjub keygen + derive vault FVK and
    /// payment address. Writes per-operator share files, the coordinator
    /// PublicKeyPackage hex/json, and the vault FVK json with bech32
    /// zaddr.
    BootstrapOperatorsSapling {
        #[arg(long, default_value = "./bootstrap")]
        output_dir: std::path::PathBuf,
        /// `regtest` (default) | `testnet` | `mainnet`. Controls the
        /// bech32 hrp (zregtestsapling / ztestsapling / zs) and the
        /// `network` field in the generated FVK json.
        #[arg(long, default_value = "regtest")]
        network: String,
    },
    /// Generate per-operator FROST-RedPallas shares for an Orchard
    /// vault, anchored to a FullViewingKey derived from the FROST
    /// group public key via the `(ak, nk, rivk)` rejection-sampling
    /// pattern. Writes shares + pkp + vault FVK json.
    BootstrapOperatorsOrchard {
        #[arg(long, default_value = "./bootstrap")]
        output_dir: std::path::PathBuf,
        /// `regtest` (default) | `testnet` | `mainnet`. Controls the
        /// bech32m hrp (uorchard{reg,test,main}) and the `network`
        /// field in the generated FVK json.
        #[arg(long, default_value = "regtest")]
        network: String,
    },
    /// Print the per-user Orchard payment address derived from the
    /// vault FVK + the per-(tenant, user) diversifier. Reads
    /// `<bootstrap_dir>/orchard-vault-fvk.json` and
    /// `tenant-program-id.bs58` (or `CAUSEWAY_TENANT_PROGRAM_ID_BS58`).
    OpenVaultOrchard {
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "regtest")]
        network: String,
        #[arg(long)]
        user_pubkey: String,
    },
    /// Drive a signing round through the coordinator and print the
    /// resulting BIP-340 signature. Requires the coordinator daemon to
    /// be reachable at `--coordinator`.
    CoordinateSign {
        #[arg(long, default_value = "alice")]
        path: String,
        /// 7-bit bitmask, low bit = operator-0. Default 0b0011111 picks
        /// operators 0..=4.
        #[arg(long, default_value_t = 0b0011111u8)]
        bitmask: u8,
        #[arg(long)]
        sighash: Option<String>,
        #[arg(long, default_value = "localhost:50090")]
        coordinator: String,
        /// When set, verify the returned signature against the
        /// BIP-341 tweaked vault key from this bootstrap dir.
        #[arg(long)]
        verify_bootstrap_dir: Option<std::path::PathBuf>,
    },
    /// Print the testnet4 P2TR address controlled by the FROST quorum
    /// (key-spend Taproot output of the DKG verifying key).
    VaultAddress {
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "testnet4")]
        network: String,
    },
    /// Print the per-user ETH vault address (EIP-55 checksummed).
    /// Each Solana user gets a distinct address via the Causeway
    /// tenant tweak. No on-chain action.
    OpenVaultEth {
        #[arg(long)]
        user_keypair: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "anvil")]
        network: String,
    },
    /// Print the per-user transparent ZEC vault address
    /// (`tm…` testnet, `t1…` mainnet). Each Solana user gets a
    /// distinct address via the Causeway tenant tweak with asset
    /// byte = 0x02. No on-chain action.
    OpenVaultZec {
        #[arg(long)]
        user_keypair: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "testnet")]
        network: String,
    },
    /// Submit `initialize_vault` for an ETH vault (asset=Eth).
    /// Reads `bootstrap/roster-eth.json` and `public-key-eth.hex`.
    InitVaultEth {
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
    },
    /// Submit `initialize_vault` for a ZEC-T vault (asset=ZecT).
    /// Reads `bootstrap/roster-zec.json` and `public-key-zec.hex`.
    InitVaultZec {
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
    },
    /// Submit `initialize_vault` for a Sapling vault (asset=Sapling).
    /// Reads `bootstrap/roster.json` for the operator identity set and
    /// `bootstrap/sapling-public-key-package.hex` for the FROST-RedJubjub
    /// group public key.
    InitVaultSapling {
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
    },
    /// Submit `initialize_vault` for an Orchard vault (asset=Orchard).
    /// Reads `bootstrap/roster.json` for the operator identity set and
    /// `bootstrap/orchard-public-key-package.hex` for the FROST-RedPallas
    /// group public key.
    InitVaultOrchard {
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
    },
    /// Read the on-chain SigningRequest, decode `EcdsaRecoverable65`,
    /// attach to the unsigned EIP-1559 tx from `eth-pending/`, and
    /// broadcast via anvil/Sepolia.
    BroadcastEth {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        user_pubkey: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        /// `anvil` (default), `sepolia`, `mainnet`, or any literal
        /// `http(s)://` URL. Sepolia/mainnet read
        /// `CAUSEWAY_{SEPOLIA,MAINNET}_RPC_URL` if set.
        #[arg(long, default_value = "anvil")]
        network: String,
    },
    /// Read the on-chain SigningRequest, decode `EcdsaDer`, inject
    /// the aggregate signature + vault pubkey into the unsigned v5
    /// transparent tx's scriptSig, and broadcast via lightwalletd.
    BroadcastZec {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        user_pubkey: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        /// `testnet` (default), `mainnet`, `host:port`, or literal URL.
        #[arg(long, default_value = "testnet")]
        network: String,
    },
    /// `complete-zec` followed immediately by `broadcast-zec` —
    /// same flow, shorter to type.
    CompleteAndBroadcastZec {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        user_pubkey: String,
        #[arg(long, default_value_t = 0b0011111u8)]
        bitmask: u8,
        #[arg(long, default_value = "localhost:50090")]
        coordinator: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
        #[arg(long, default_value = "testnet")]
        network: String,
    },
    /// Drive 5-of-7 threshold ECDSA via the coordinator and submit
    /// `complete_signing` (ETH audit trail) on Solana. Stops there;
    /// `broadcast-eth` reads the on-chain sig and ships to anvil.
    CompleteEth {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        user_pubkey: String,
        #[arg(long, default_value_t = 0b0011111u8)]
        bitmask: u8,
        #[arg(long, default_value = "localhost:50090")]
        coordinator: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
    },
    /// Drive 5-of-7 threshold ECDSA via the coordinator and submit
    /// `complete_signing` (ZEC-T audit trail) on Solana. The aggregate
    /// signature is stored on-chain as DER (EcdsaDer = 1 in the
    /// SignatureFormat enum); `broadcast-zec` reads it back, injects
    /// into scriptSig, and ships to lightwalletd.
    CompleteZec {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        user_pubkey: String,
        #[arg(long, default_value_t = 0b0011111u8)]
        bitmask: u8,
        #[arg(long, default_value = "localhost:50090")]
        coordinator: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
    },
    /// `complete-eth` followed immediately by `broadcast-eth` —
    /// same flow, shorter to type.
    CompleteAndBroadcastEth {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        user_pubkey: String,
        #[arg(long, default_value_t = 0b0011111u8)]
        bitmask: u8,
        #[arg(long, default_value = "localhost:50090")]
        coordinator: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
        /// `anvil` (default), `sepolia`, `mainnet`, or literal URL.
        #[arg(long, default_value = "anvil")]
        network: String,
    },
    /// Submit `tenant_demo::initiate_eth_send` as the user. Builds
    /// the EIP-1559 tx, computes the keccak256 sighash, persists
    /// pending state for `complete-eth`, and submits the on-chain
    /// initiation. Tenant program enforces user-pubkey binding.
    InitiateEthSend {
        #[arg(long)]
        user_keypair: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        fee_payer: std::path::PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount_wei: String,
        #[arg(long, default_value_t = 4500)]
        deadline_slots: u64,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        /// Negative-test escape hatch — same as BTC's flag.
        #[arg(long)]
        spoof_path_pubkey: Option<String>,
        /// `anvil` (default), `sepolia`, `mainnet`, or literal URL.
        #[arg(long, default_value = "anvil")]
        network: String,
    },
    /// Submit `tenant_demo::initiate_zec_send` as the user. Builds an
    /// unsigned v5 transparent tx, picks a UTXO at the vault address
    /// via lightwalletd, computes the ZIP-244 sighash, persists
    /// pending state for `complete-zec`, and submits the on-chain
    /// initiation. Tenant program enforces user-pubkey binding.
    InitiateZecSend {
        #[arg(long)]
        user_keypair: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        fee_payer: std::path::PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount_zat: u64,
        #[arg(long, default_value_t = 4500)]
        deadline_slots: u64,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        /// Negative-test escape hatch — mirror of BTC/ETH `--spoof-path-pubkey`.
        #[arg(long)]
        spoof_path_pubkey: Option<String>,
        /// `testnet` (default), `mainnet`, or `host:port` / literal URL.
        #[arg(long, default_value = "testnet")]
        network: String,
    },
    /// End-to-end Sapling shielded spend through the coordinator.
    /// Coordinator picks an unspent vault note, builds the v5 PCZT,
    /// runs Groth16, drives the FROST round, and returns a raw v5 tx;
    /// the CLI broadcasts it via zcashd `sendrawtransaction`.
    InitiateSaplingSend {
        /// Coordinator gRPC URL, e.g. http://localhost:50090.
        #[arg(long, default_value = "http://localhost:50090")]
        coordinator: String,
        /// zcashd JSON-RPC URL, e.g. http://user:pass@localhost:18232.
        #[arg(long, default_value = "http://causeway:causeway_dev@localhost:18232")]
        zcashd_rpc_url: String,
        /// Recipient bech32 sapling address (zregtestsapling1... /
        /// ztestsapling1... / zs1...).
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount_zat: u64,
        #[arg(long, default_value_t = 15_000)]
        fee_zat: u64,
    },
    /// Sapling shielded spend with full Solana audit trail. Phase 1
    /// of the three-phase flow: coordinator prepares the PCZT,
    /// returns the sighash + session_id; CLI submits
    /// `tenant_demo::initiate_sapling_send(sighash)` on-chain and
    /// persists the pending state to disk for `complete-sapling-send-onchain`.
    InitiateSaplingSendOnchain {
        #[arg(long)]
        user_keypair: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        fee_payer: std::path::PathBuf,
        #[arg(long, default_value = "http://localhost:50090")]
        coordinator: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount_zat: u64,
        #[arg(long, default_value_t = 15_000)]
        fee_zat: u64,
        #[arg(long, default_value_t = 4500)]
        deadline_slots: u64,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
    },
    /// Sapling shielded spend with full Solana audit trail. Phase 2-4:
    /// loads pending state for `--request-id`, calls coordinator's
    /// RunSaplingSigningRound (FROST + apply signatures + freeze),
    /// submits `causeway::complete_signing` on-chain, then broadcasts
    /// the raw v5 tx via zcashd `sendrawtransaction`.
    CompleteSaplingSendOnchain {
        #[arg(long)]
        request_id: String,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        fee_payer: std::path::PathBuf,
        #[arg(long, default_value = "http://localhost:50090")]
        coordinator: String,
        #[arg(long, default_value = "http://causeway:causeway_dev@localhost:18232")]
        zcashd_rpc_url: String,
        #[arg(long, default_value_t = 0b001_1111u8)]
        bitmask: u8,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value_t = true)]
        broadcast: bool,
    },
    /// Print the per-user BTC vault address. Each user gets a distinct
    /// address keyed on their Solana pubkey via the Causeway tenant
    /// tweak. No on-chain action.
    OpenVault {
        #[arg(long)]
        user_keypair: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "testnet4")]
        network: String,
    },
    /// Submit `tenant_demo::initiate_btc_send` as the user. The on-chain
    /// program enforces that derivation_path == [user.pubkey], so this
    /// rejects when the wrong wallet tries to spend from someone
    /// else's vault.
    InitiateSend {
        #[arg(long)]
        user_keypair: std::path::PathBuf,
        /// Pays the Solana tx fee. Often the validator-payer keypair
        /// in the demo (so the user doesn't need devnet SOL).
        #[arg(long, default_value = "./bootstrap/payer.json")]
        fee_payer: std::path::PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount_sats: u64,
        #[arg(long, default_value_t = 1000)]
        fee_sats: u64,
        /// `<txid>:<vout>` of the funding UTXO at the user's address.
        #[arg(long)]
        utxo: String,
        #[arg(long, default_value_t = 4500)]
        deadline_slots: u64,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "testnet4")]
        network: String,
        /// Negative-test escape hatch: spoof the on-chain path to a
        /// different user's pubkey. The tenant program will reject
        /// because the signer doesn't match.
        #[arg(long)]
        spoof_path_pubkey: Option<String>,
    },
    /// Drive FROST + submit `complete_signing` on Solana. Stops there:
    /// the aggregated signature now lives in the SigningRequest
    /// account on chain, and a separate `broadcast` invocation can
    /// finalize the BTC tx.
    Complete {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        user_pubkey: String,
        #[arg(long, default_value_t = 0b0011111u8)]
        bitmask: u8,
        #[arg(long, default_value = "localhost:50090")]
        coordinator: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
    },
    /// `complete` followed immediately by BTC broadcast — same flow,
    /// shorter to type.
    CompleteAndBroadcast {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        user_pubkey: String,
        #[arg(long, default_value_t = 0b0011111u8)]
        bitmask: u8,
        #[arg(long, default_value = "localhost:50090")]
        coordinator: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        /// Pays the on-chain `complete_signing` Solana fee.
        #[arg(long, default_value = "./bootstrap/payer.json")]
        payer: std::path::PathBuf,
    },
    /// Read the on-chain `SigningRequest` account, decode its
    /// completed signature, assemble the BTC tx witness, broadcast.
    /// Pure side-effect on top of the already-on-chain audit trail.
    Broadcast {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        user_pubkey: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
    },
    /// Spend a UTXO at the vault address: build tx, get FROST signature
    /// from the coordinator, broadcast via bitcoind.
    BtcSpend {
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount_sats: u64,
        #[arg(long, default_value_t = 1000)]
        fee_sats: u64,
        #[arg(long, default_value_t = 0b0011111u8)]
        bitmask: u8,
        #[arg(long, default_value = "localhost:50090")]
        coordinator: String,
        #[arg(long, default_value = "./bootstrap")]
        bootstrap_dir: std::path::PathBuf,
        #[arg(long, default_value = "testnet4")]
        network: String,
        /// Explicit UTXO to spend in `<txid>:<vout>` form. When set we
        /// use `gettxout include_mempool=true` so 0-confirmation
        /// deposits are spendable too (RBF / chained-mempool spend).
        #[arg(long)]
        utxo: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_target(false)
        .compact()
        .init();

    let cli = Cli::parse();
    let cfg = config::Config::from_env()?;
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "causeway-demo");
    tracing::info!(
        solana = %cfg.solana_rpc_url,
        bitcoind = %cfg.bitcoind_rpc_url,
        "configuration loaded"
    );

    match cli.command {
        Cmd::InitProtocol { payer } => {
            let rpc = solana_rpc::SolanaRpc::new(&cfg.solana_rpc_url);
            commands::init_protocol::run(&rpc, &payer, &cfg.solana_rpc_url).await?;
        }
        Cmd::Dkg => {
            let output = std::path::PathBuf::from("./dkg-output");
            let result = commands::dkg::run("Btc", 1, &output)?;
            println!("DKG complete:");
            println!("  participants: {}", result.n_op);
            println!("  verifying_key: {}", result.verifying_key_hex);
            println!("  transcript_hash: {}", result.transcript_hash);
            println!("  commitments_hash: {}", result.commitments_hash);
            println!("  transcript path: {}", result.transcript_path);
        }
        Cmd::InitVault { epoch, payer, bootstrap_dir } => {
            let rpc = solana_rpc::SolanaRpc::new(&cfg.solana_rpc_url);
            commands::init_vault::run(&rpc, &cfg.solana_rpc_url, &payer, &bootstrap_dir, epoch)
                .await?;
        }
        Cmd::DeriveAddress { path } => {
            let address = commands::derive_address::run(&path)?;
            println!("{address}");
        }
        Cmd::FundStatus { path } => {
            let address = commands::derive_address::run(&path)?;
            println!("Funding address: {address}");
            let client = bitcoind::BitcoindClient::new(&cfg.bitcoind_rpc_url);
            let utxos = commands::fund_status::watch_until_funded(
                &client,
                &address,
                commands::fund_status::POLL_INTERVAL,
            )
            .await?;
            for u in &utxos {
                println!(
                    "  {}:{}  {} sats  height={}",
                    u.txid, u.vout, u.value_sats, u.height
                );
            }
        }
        Cmd::Send { to, amount_sats, path } => {
            let from = commands::derive_address::run(&path)?;
            let client = bitcoind::BitcoindClient::new(&cfg.bitcoind_rpc_url);
            let plan = commands::send::plan(&client, &from, &to, amount_sats).await?;
            commands::send::render_plan(&plan);
        }
        Cmd::Watch => {
            let rpc = solana_rpc::SolanaRpc::new(&cfg.solana_rpc_url);
            commands::watch::run(&rpc).await?;
        }
        Cmd::BootstrapOperators { asset, epoch, output_dir } => {
            commands::bootstrap_operators::run(&asset, epoch, 5, 7, &output_dir)?;
        }
        Cmd::BootstrapOperatorsEth { asset, epoch, output_dir } => {
            commands::bootstrap_operators_eth::run(&asset, epoch, &output_dir)?;
        }
        Cmd::BootstrapOperatorsZec { asset, epoch, output_dir } => {
            commands::bootstrap_operators_zec::run(&asset, epoch, &output_dir)?;
        }
        Cmd::BootstrapOperatorsSapling { output_dir, network } => {
            commands::bootstrap_operators_sapling::run(&output_dir, &network)?;
        }
        Cmd::BootstrapOperatorsOrchard { output_dir, network } => {
            commands::bootstrap_operators_orchard::run(&output_dir, &network)?;
        }
        Cmd::OpenVaultOrchard { bootstrap_dir, network, user_pubkey } => {
            commands::open_vault_orchard::run(&bootstrap_dir, &network, &user_pubkey)?;
        }
        Cmd::CoordinateSign { path, bitmask, sighash, coordinator, verify_bootstrap_dir } => {
            commands::coordinate_sign::run(
                &coordinator,
                &path,
                sighash.as_deref(),
                bitmask,
                verify_bootstrap_dir.as_deref(),
            )
            .await?;
        }
        Cmd::VaultAddress { bootstrap_dir, network } => {
            let (address, x_only, tweaked_compressed) =
                commands::vault_address::run(&bootstrap_dir, &network)?;
            println!("vault P2TR address ({}): {}", network, address);
            println!("  x-only output key:        {}", hex::encode(x_only));
            println!("  tweaked compressed pubkey: {}", hex::encode(tweaked_compressed));
        }
        Cmd::OpenVault { user_keypair, bootstrap_dir, network } => {
            commands::user_vault::open_vault(&bootstrap_dir, &user_keypair, &network)?;
        }
        Cmd::OpenVaultEth { user_keypair, bootstrap_dir, network } => {
            commands::open_vault_eth::run(&bootstrap_dir, &user_keypair, &network)?;
        }
        Cmd::OpenVaultZec { user_keypair, bootstrap_dir, network } => {
            commands::open_vault_zec::run(&bootstrap_dir, &user_keypair, &network)?;
        }
        Cmd::InitVaultEth { epoch, payer, bootstrap_dir } => {
            let rpc = solana_rpc::SolanaRpc::new(&cfg.solana_rpc_url);
            commands::init_vault_eth::run(&rpc, &cfg.solana_rpc_url, &payer, &bootstrap_dir, epoch)
                .await?;
        }
        Cmd::InitVaultZec { epoch, payer, bootstrap_dir } => {
            let rpc = solana_rpc::SolanaRpc::new(&cfg.solana_rpc_url);
            commands::init_vault_zec::run(&rpc, &cfg.solana_rpc_url, &payer, &bootstrap_dir, epoch)
                .await?;
        }
        Cmd::InitVaultSapling { epoch, payer, bootstrap_dir } => {
            let rpc = solana_rpc::SolanaRpc::new(&cfg.solana_rpc_url);
            commands::init_vault_sapling::run(
                &rpc,
                &cfg.solana_rpc_url,
                &payer,
                &bootstrap_dir,
                epoch,
            )
            .await?;
        }
        Cmd::InitVaultOrchard { epoch, payer, bootstrap_dir } => {
            let rpc = solana_rpc::SolanaRpc::new(&cfg.solana_rpc_url);
            commands::init_vault_orchard::run(
                &rpc,
                &cfg.solana_rpc_url,
                &payer,
                &bootstrap_dir,
                epoch,
            )
            .await?;
        }
        Cmd::BroadcastEth {
            request_id,
            user_pubkey,
            bootstrap_dir,
            network,
        } => {
            let eth_url = config::resolve_eth_rpc_url(&network, &cfg.eth_rpc_url);
            commands::broadcast_eth::run(
                &bootstrap_dir,
                &eth_url,
                &cfg.solana_rpc_url,
                &request_id,
                &user_pubkey,
            )
            .await?;
        }
        Cmd::BroadcastZec {
            request_id,
            user_pubkey,
            bootstrap_dir,
            network,
        } => {
            let lwd_url = zec_rpc::resolve_lightwalletd_url(&network)?;
            commands::broadcast_zec::run(
                &bootstrap_dir,
                &lwd_url,
                &cfg.solana_rpc_url,
                &request_id,
                &user_pubkey,
            )
            .await?;
        }
        Cmd::CompleteAndBroadcastZec {
            request_id,
            user_pubkey,
            bitmask,
            coordinator,
            bootstrap_dir,
            payer,
            network,
        } => {
            commands::complete_zec::run(
                &bootstrap_dir,
                &coordinator,
                &cfg.solana_rpc_url,
                &payer,
                &request_id,
                bitmask,
                &user_pubkey,
            )
            .await?;
            let lwd_url = zec_rpc::resolve_lightwalletd_url(&network)?;
            commands::broadcast_zec::run(
                &bootstrap_dir,
                &lwd_url,
                &cfg.solana_rpc_url,
                &request_id,
                &user_pubkey,
            )
            .await?;
        }
        Cmd::CompleteEth {
            request_id,
            user_pubkey,
            bitmask,
            coordinator,
            bootstrap_dir,
            payer,
        } => {
            commands::complete_eth::run(
                &bootstrap_dir,
                &coordinator,
                &cfg.solana_rpc_url,
                &payer,
                &request_id,
                bitmask,
                &user_pubkey,
            )
            .await?;
        }
        Cmd::CompleteZec {
            request_id,
            user_pubkey,
            bitmask,
            coordinator,
            bootstrap_dir,
            payer,
        } => {
            commands::complete_zec::run(
                &bootstrap_dir,
                &coordinator,
                &cfg.solana_rpc_url,
                &payer,
                &request_id,
                bitmask,
                &user_pubkey,
            )
            .await?;
        }
        Cmd::CompleteAndBroadcastEth {
            request_id,
            user_pubkey,
            bitmask,
            coordinator,
            bootstrap_dir,
            payer,
            network,
        } => {
            let eth_url = config::resolve_eth_rpc_url(&network, &cfg.eth_rpc_url);
            commands::complete_eth::run(
                &bootstrap_dir,
                &coordinator,
                &cfg.solana_rpc_url,
                &payer,
                &request_id,
                bitmask,
                &user_pubkey,
            )
            .await?;
            commands::broadcast_eth::run(
                &bootstrap_dir,
                &eth_url,
                &cfg.solana_rpc_url,
                &request_id,
                &user_pubkey,
            )
            .await?;
        }
        Cmd::InitiateEthSend {
            user_keypair,
            fee_payer,
            to,
            amount_wei,
            deadline_slots,
            bootstrap_dir,
            spoof_path_pubkey,
            network,
        } => {
            let eth_url = config::resolve_eth_rpc_url(&network, &cfg.eth_rpc_url);
            let target = spoof_path_pubkey
                .as_deref()
                .map(|s| s.parse::<solana_sdk::pubkey::Pubkey>())
                .transpose()
                .context("parse --spoof-path-pubkey")?;
            let amount = alloy::primitives::U256::from_str_radix(&amount_wei, 10)
                .context("parse --amount-wei")?;
            commands::initiate_eth_send::run(
                &bootstrap_dir,
                &eth_url,
                &cfg.solana_rpc_url,
                &user_keypair,
                &fee_payer,
                &to,
                amount,
                deadline_slots,
                target,
            )
            .await?;
        }
        Cmd::InitiateZecSend {
            user_keypair,
            fee_payer,
            to,
            amount_zat,
            deadline_slots,
            bootstrap_dir,
            spoof_path_pubkey,
            network,
        } => {
            let lwd_url = zec_rpc::resolve_lightwalletd_url(&network)?;
            let target = spoof_path_pubkey
                .as_deref()
                .map(|s| s.parse::<solana_sdk::pubkey::Pubkey>())
                .transpose()
                .context("parse --spoof-path-pubkey")?;
            commands::initiate_zec_send::run(
                &bootstrap_dir,
                &lwd_url,
                &network,
                &cfg.solana_rpc_url,
                &user_keypair,
                &fee_payer,
                &to,
                amount_zat,
                deadline_slots,
                target,
            )
            .await?;
        }
        Cmd::InitiateSaplingSend {
            coordinator,
            zcashd_rpc_url,
            to,
            amount_zat,
            fee_zat,
        } => {
            commands::initiate_sapling_send::run(
                &coordinator,
                &zcashd_rpc_url,
                &to,
                amount_zat,
                fee_zat,
            )
            .await?;
        }
        Cmd::InitiateSaplingSendOnchain {
            user_keypair,
            fee_payer,
            coordinator,
            to,
            amount_zat,
            fee_zat,
            deadline_slots,
            bootstrap_dir,
        } => {
            commands::initiate_sapling_send_onchain::run(
                &bootstrap_dir,
                &coordinator,
                &cfg.solana_rpc_url,
                &user_keypair,
                &fee_payer,
                &to,
                amount_zat,
                fee_zat,
                deadline_slots,
            )
            .await?;
        }
        Cmd::CompleteSaplingSendOnchain {
            request_id,
            fee_payer,
            coordinator,
            zcashd_rpc_url,
            bitmask,
            bootstrap_dir,
            broadcast,
        } => {
            commands::complete_sapling_send_onchain::run(
                &bootstrap_dir,
                &coordinator,
                &cfg.solana_rpc_url,
                &zcashd_rpc_url,
                &fee_payer,
                &request_id,
                bitmask,
                broadcast,
            )
            .await?;
        }
        Cmd::InitiateSend {
            user_keypair,
            fee_payer,
            to,
            amount_sats,
            fee_sats,
            utxo,
            deadline_slots,
            bootstrap_dir,
            network,
            spoof_path_pubkey,
        } => {
            let client = bitcoind::BitcoindClient::new(&cfg.bitcoind_rpc_url);
            let (txid, vout) = utxo
                .rsplit_once(':')
                .ok_or_else(|| anyhow::anyhow!("--utxo must be <txid>:<vout>"))?;
            let v: u32 = vout.parse().context("parse vout")?;
            let target = spoof_path_pubkey
                .as_deref()
                .map(|s| s.parse::<solana_sdk::pubkey::Pubkey>())
                .transpose()
                .context("parse --spoof-path-pubkey")?;
            commands::user_vault::initiate_send(
                &bootstrap_dir,
                &client,
                &cfg.solana_rpc_url,
                &user_keypair,
                &fee_payer,
                &to,
                amount_sats,
                fee_sats,
                (txid, v),
                deadline_slots,
                &network,
                target,
            )
            .await?;
        }
        Cmd::Complete {
            request_id,
            user_pubkey,
            bitmask,
            coordinator,
            bootstrap_dir,
            payer,
        } => {
            let client = bitcoind::BitcoindClient::new(&cfg.bitcoind_rpc_url);
            commands::complete_and_broadcast::run(
                &bootstrap_dir,
                &client,
                &coordinator,
                &cfg.solana_rpc_url,
                &payer,
                &request_id,
                bitmask,
                &user_pubkey,
                false,
            )
            .await?;
        }
        Cmd::CompleteAndBroadcast {
            request_id,
            user_pubkey,
            bitmask,
            coordinator,
            bootstrap_dir,
            payer,
        } => {
            let client = bitcoind::BitcoindClient::new(&cfg.bitcoind_rpc_url);
            commands::complete_and_broadcast::run(
                &bootstrap_dir,
                &client,
                &coordinator,
                &cfg.solana_rpc_url,
                &payer,
                &request_id,
                bitmask,
                &user_pubkey,
                true,
            )
            .await?;
        }
        Cmd::Broadcast {
            request_id,
            user_pubkey,
            bootstrap_dir,
        } => {
            let client = bitcoind::BitcoindClient::new(&cfg.bitcoind_rpc_url);
            commands::broadcast::run(
                &bootstrap_dir,
                &client,
                &cfg.solana_rpc_url,
                &request_id,
                &user_pubkey,
            )
            .await?;
        }
        Cmd::BtcSpend {
            to,
            amount_sats,
            fee_sats,
            bitmask,
            coordinator,
            bootstrap_dir,
            network,
            utxo,
        } => {
            let client = bitcoind::BitcoindClient::new(&cfg.bitcoind_rpc_url);
            let parsed = utxo
                .as_deref()
                .map(|s| {
                    let (txid, vout) = s
                        .rsplit_once(':')
                        .ok_or_else(|| anyhow::anyhow!("--utxo must be <txid>:<vout>"))?;
                    let v: u32 = vout.parse().context("parse vout")?;
                    Ok::<(String, u32), anyhow::Error>((txid.to_string(), v))
                })
                .transpose()?;
            let utxo_ref = parsed.as_ref().map(|(t, v)| (t.as_str(), *v));
            commands::btc_spend::run(
                &bootstrap_dir,
                &client,
                &coordinator,
                &to,
                amount_sats,
                fee_sats,
                bitmask,
                &network,
                utxo_ref,
            )
            .await?;
        }
    }

    Ok(())
}
