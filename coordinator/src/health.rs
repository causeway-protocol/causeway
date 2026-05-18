//! Coordinator `/health` endpoint + background poller.
//!
//! Plain HTTP — bound on a separate port from the gRPC server so
//! EasyPanel / k8s / Cloudflare can use a vanilla HTTP probe without
//! speaking gRPC-Web. The gRPC server stays on `CAUSEWAY_COORDINATOR_BIND`
//! (default 50090); health binds to `CAUSEWAY_HEALTH_BIND` (default
//! 50091).
//!
//! Response shape (HTTP 200 if `ready: true`, 503 otherwise):
//!
//! ```json
//! {
//!   "ready": true,
//!   "components": {
//!     "postgres": { "ready": true },
//!     "btc":      { "ready": true, "group_pubkey_loaded": true },
//!     "eth":      { "ready": true, "vault_pubkey_loaded": true },
//!     "sapling":  { "ready": true, "groth16_loaded": true, "scanner_tip": 3346012, "lwd_reachable": true },
//!     "orchard":  { "ready": true, "halo2_loaded": true, "scanner_tip": 1247, "lwd_reachable": true, "branch_id": "nu6_1" },
//!     "operators":{ "ready": true, "reachable": 7, "total": 7, "threshold": 5 }
//!   },
//!   "started_at": "2026-05-18T11:42:13Z",
//!   "uptime_seconds": 87,
//!   "version": "0.1.0"
//! }
//! ```
//!
//! Concurrency model: the poller updates an `Arc<RwLock<Snapshot>>`
//! every `POLL_INTERVAL_SECS`. `/health` reads the snapshot — no
//! fan-out per request, no DoS amplification. An operator that goes
//! down is reflected within one poll interval (10s).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use serde::Serialize;
use sqlx::PgPool;
use tokio::sync::RwLock;

use crate::orchard::state::OrchardRuntimeState;
use crate::sapling::state::SaplingRuntimeState;

const POLL_INTERVAL_SECS: u64 = 10;
const OPERATOR_PROBE_TIMEOUT_MS: u64 = 2000;
const LWD_PROBE_TIMEOUT_MS: u64 = 2000;
const PG_PROBE_TIMEOUT_MS: u64 = 1000;
const M1_THRESHOLD: u32 = 5;
const M1_OPERATORS: u32 = 7;

#[derive(Clone, Default, Serialize)]
pub struct PostgresStatus {
    pub ready: bool,
}

#[derive(Clone, Default, Serialize)]
pub struct BtcStatus {
    pub ready: bool,
    pub group_pubkey_loaded: bool,
}

#[derive(Clone, Default, Serialize)]
pub struct EthStatus {
    pub ready: bool,
    pub vault_pubkey_loaded: bool,
}

#[derive(Clone, Default, Serialize)]
pub struct SaplingStatus {
    pub ready: bool,
    pub groth16_loaded: bool,
    pub scanner_tip: u64,
    pub lwd_reachable: bool,
}

#[derive(Clone, Default, Serialize)]
pub struct OrchardStatus {
    pub ready: bool,
    pub halo2_loaded: bool,
    pub scanner_tip: u64,
    pub lwd_reachable: bool,
    pub branch_id: String,
}

#[derive(Clone, Default, Serialize)]
pub struct OperatorsStatus {
    pub ready: bool,
    pub reachable: u32,
    pub total: u32,
    pub threshold: u32,
}

#[derive(Clone, Default, Serialize)]
pub struct Components {
    pub postgres: PostgresStatus,
    pub btc: BtcStatus,
    pub eth: EthStatus,
    pub sapling: SaplingStatus,
    pub orchard: OrchardStatus,
    pub operators: OperatorsStatus,
}

#[derive(Clone, Serialize)]
pub struct Snapshot {
    pub ready: bool,
    pub components: Components,
    pub started_at: String,
    pub uptime_seconds: u64,
    pub version: &'static str,
}

impl Snapshot {
    fn new_booting(started_at: String) -> Self {
        Self {
            ready: false,
            components: Components::default(),
            started_at,
            uptime_seconds: 0,
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}

pub type SharedSnapshot = Arc<RwLock<Snapshot>>;

/// Inputs the poller reads each tick to refresh the snapshot. Holds
/// optional handles to whatever subsystems were successfully
/// initialised at boot.
pub struct HealthInputs {
    pub operator_endpoints: [String; 7],
    /// Postgres pool, if the coordinator was started with a DB.
    pub pg_pool: Option<PgPool>,
    /// BTC FROST group is mandatory; coordinator won't start without it.
    /// Captured as a bool here (loaded at boot).
    pub btc_group_pubkey_loaded: bool,
    /// ETH vault pubkey (Causeway-tweaked). Optional — boots BTC-only
    /// when absent.
    pub eth_vault_pubkey_loaded: bool,
    pub sapling_runtime: Option<Arc<SaplingRuntimeState>>,
    pub orchard_runtime: Option<Arc<OrchardRuntimeState>>,
    /// "nu6" | "nu6_1" — whatever the orchard runtime was configured
    /// against. Static for the lifetime of the process.
    pub orchard_branch_id: String,
}

/// Spawn the background poller + the axum HTTP server.
///
/// Returns when the HTTP server exits. The poller runs forever and is
/// dropped when the process exits; it doesn't need explicit shutdown
/// wiring for v1.
pub async fn serve(addr: SocketAddr, inputs: HealthInputs) -> Result<()> {
    let started_at = Instant::now();
    // Compute the RFC3339 start timestamp once. The snapshot reuses it
    // for every tick; drift-free vs. recomputing `now - elapsed` per
    // tick.
    let started_at_rfc3339 = chrono::Utc::now().to_rfc3339();
    let snapshot: SharedSnapshot = Arc::new(RwLock::new(Snapshot::new_booting(
        started_at_rfc3339.clone(),
    )));

    // Background poller. Owns its own clone of `inputs` (via Arc fields)
    // and the snapshot writer.
    let inputs = Arc::new(inputs);
    {
        let snapshot = snapshot.clone();
        let inputs = inputs.clone();
        let started_at_str = started_at_rfc3339.clone();
        tokio::spawn(async move {
            run_poll_loop(snapshot, inputs, started_at, started_at_str).await;
        });
    }

    let app = Router::new()
        .route("/health", get(health_handler))
        .with_state(snapshot);

    tracing::info!(%addr, "coordinator health HTTP listening");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind health http {addr}"))?;
    axum::serve(listener, app)
        .await
        .context("axum health server")?;
    Ok(())
}

async fn health_handler(State(snap): State<SharedSnapshot>) -> impl IntoResponse {
    let snap = snap.read().await.clone();
    let code = if snap.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(snap))
}

async fn run_poll_loop(
    snapshot: SharedSnapshot,
    inputs: Arc<HealthInputs>,
    started_at: Instant,
    started_at_rfc3339: String,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(POLL_INTERVAL_SECS));
    // First tick fires immediately so /health doesn't sit at ready=false
    // for 10s after boot.
    loop {
        tick.tick().await;
        let new_snap =
            build_snapshot(&inputs, started_at, started_at_rfc3339.clone()).await;
        *snapshot.write().await = new_snap;
    }
}

async fn build_snapshot(
    inputs: &HealthInputs,
    started_at: Instant,
    started_at_rfc3339: String,
) -> Snapshot {
    let postgres = probe_postgres(&inputs.pg_pool).await;
    let btc = BtcStatus {
        ready: inputs.btc_group_pubkey_loaded,
        group_pubkey_loaded: inputs.btc_group_pubkey_loaded,
    };
    let eth = EthStatus {
        ready: inputs.eth_vault_pubkey_loaded,
        vault_pubkey_loaded: inputs.eth_vault_pubkey_loaded,
    };
    let sapling = probe_sapling(inputs.sapling_runtime.as_deref()).await;
    let orchard = probe_orchard(
        inputs.orchard_runtime.as_deref(),
        &inputs.orchard_branch_id,
    )
    .await;
    let operators = probe_operators(&inputs.operator_endpoints).await;

    // Required for `ready: true`: postgres, btc, operators-at-threshold.
    // sapling / orchard / eth are optional — a coordinator that wasn't
    // booted with them ready-flips fine, but if the runtime IS loaded
    // it must be healthy (scanner reachable, etc).
    let ready = postgres.ready
        && btc.ready
        && operators.ready
        && sapling_ok_or_disabled(inputs.sapling_runtime.as_deref(), &sapling)
        && orchard_ok_or_disabled(inputs.orchard_runtime.as_deref(), &orchard)
        && eth_ok_or_disabled(inputs.eth_vault_pubkey_loaded, &eth);

    let components = Components {
        postgres,
        btc,
        eth,
        sapling,
        orchard,
        operators,
    };

    Snapshot {
        ready,
        components,
        started_at: started_at_rfc3339,
        uptime_seconds: started_at.elapsed().as_secs(),
        version: env!("CARGO_PKG_VERSION"),
    }
}

fn sapling_ok_or_disabled(runtime: Option<&SaplingRuntimeState>, status: &SaplingStatus) -> bool {
    runtime.is_none() || status.ready
}

fn orchard_ok_or_disabled(runtime: Option<&OrchardRuntimeState>, status: &OrchardStatus) -> bool {
    runtime.is_none() || status.ready
}

fn eth_ok_or_disabled(loaded: bool, status: &EthStatus) -> bool {
    !loaded || status.ready
}

async fn probe_postgres(pool: &Option<PgPool>) -> PostgresStatus {
    let Some(pool) = pool else {
        // Coordinator started without a DB — postgres is "not applicable".
        // For the demo cluster we always run with postgres, but the
        // optional shape mirrors the rest of the coordinator's wiring.
        return PostgresStatus { ready: true };
    };
    let probe = sqlx::query("SELECT 1").fetch_one(pool);
    let ok = tokio::time::timeout(Duration::from_millis(PG_PROBE_TIMEOUT_MS), probe)
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
    PostgresStatus { ready: ok }
}

async fn probe_sapling(runtime: Option<&SaplingRuntimeState>) -> SaplingStatus {
    let Some(rt) = runtime else {
        return SaplingStatus::default();
    };
    // If the runtime loaded, Groth16 is by definition built (state.rs
    // panics otherwise). Report it as such.
    let scanner_tip = rt.scanner.state.read().await.last_seen_height;
    let lwd_reachable = probe_lwd(&rt.lwd_url).await;
    SaplingStatus {
        ready: lwd_reachable,
        groth16_loaded: true,
        scanner_tip,
        lwd_reachable,
    }
}

async fn probe_orchard(
    runtime: Option<&OrchardRuntimeState>,
    branch_id: &str,
) -> OrchardStatus {
    let Some(rt) = runtime else {
        return OrchardStatus::default();
    };
    let scanner_tip = rt.scanner.tip_height().await;
    let lwd_reachable = probe_lwd(&rt.lwd_url).await;
    OrchardStatus {
        ready: lwd_reachable,
        halo2_loaded: true,
        scanner_tip,
        lwd_reachable,
        branch_id: branch_id.to_string(),
    }
}

async fn probe_lwd(url: &str) -> bool {
    // Cheap TCP-level reachability probe. We don't speak the lwd gRPC
    // protocol from inside the poller — too much surface area; just
    // confirm the address resolves and accepts a connection.
    use tokio::net::TcpStream;
    let host_port = match parse_host_port(url) {
        Some(hp) => hp,
        None => return false,
    };
    let probe = TcpStream::connect(&host_port);
    tokio::time::timeout(Duration::from_millis(LWD_PROBE_TIMEOUT_MS), probe)
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

/// Strip scheme + path from a URL, return `host:port`. Defaults port
/// 443 for https, 80 for http, leaves explicit ports alone.
fn parse_host_port(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        return None;
    }
    if host_port.contains(':') {
        return Some(host_port.to_string());
    }
    let default_port = match scheme {
        "https" | "grpcs" => 443,
        "http" | "grpc" => 80,
        _ => return None,
    };
    Some(format!("{host_port}:{default_port}"))
}

async fn probe_operators(endpoints: &[String; 7]) -> OperatorsStatus {
    let mut reachable = 0u32;
    let probes = endpoints.iter().map(|ep| {
        let url = if ep.starts_with("http") {
            ep.clone()
        } else {
            format!("http://{ep}")
        };
        async move {
            let host_port = match parse_host_port(&url) {
                Some(hp) => hp,
                None => return false,
            };
            let connect = tokio::net::TcpStream::connect(&host_port);
            tokio::time::timeout(
                Duration::from_millis(OPERATOR_PROBE_TIMEOUT_MS),
                connect,
            )
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false)
        }
    });
    let results = futures::future::join_all(probes).await;
    for ok in results {
        if ok {
            reachable += 1;
        }
    }
    OperatorsStatus {
        ready: reachable >= M1_THRESHOLD,
        reachable,
        total: M1_OPERATORS,
        threshold: M1_THRESHOLD,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_host_port_handles_common_shapes() {
        assert_eq!(
            parse_host_port("http://lightwalletd:9067"),
            Some("lightwalletd:9067".to_string())
        );
        assert_eq!(
            parse_host_port("https://zec.rocks:443"),
            Some("zec.rocks:443".to_string())
        );
        assert_eq!(
            parse_host_port("https://example.com"),
            Some("example.com:443".to_string())
        );
        assert_eq!(
            parse_host_port("http://example.com/path"),
            Some("example.com:80".to_string())
        );
        assert_eq!(parse_host_port("not a url"), None);
        assert_eq!(parse_host_port(""), None);
    }

    #[test]
    fn ok_or_disabled_helpers_let_optional_components_pass() {
        // Sapling/orchard/eth not loaded → status.default() (ready=false),
        // but ok_or_disabled returns true because the runtime is None.
        assert!(sapling_ok_or_disabled(None, &SaplingStatus::default()));
        assert!(orchard_ok_or_disabled(None, &OrchardStatus::default()));
        assert!(eth_ok_or_disabled(false, &EthStatus::default()));
    }

    #[test]
    fn snapshot_serialises_with_stable_field_names() {
        // Wire-format guarantee: clients (EasyPanel probes, dashboards)
        // depend on these field names.
        let snap = Snapshot {
            ready: true,
            components: Components::default(),
            started_at: "2026-01-01T00:00:00Z".into(),
            uptime_seconds: 42,
            version: "0.1.0",
        };
        let json = serde_json::to_string(&snap).unwrap();
        for key in [
            "\"ready\"",
            "\"components\"",
            "\"postgres\"",
            "\"btc\"",
            "\"eth\"",
            "\"sapling\"",
            "\"orchard\"",
            "\"operators\"",
            "\"started_at\"",
            "\"uptime_seconds\"",
            "\"version\"",
            "\"scanner_tip\"",
            "\"groth16_loaded\"",
            "\"halo2_loaded\"",
            "\"branch_id\"",
            "\"reachable\"",
            "\"threshold\"",
        ] {
            assert!(json.contains(key), "missing {key} in {json}");
        }
    }
}
