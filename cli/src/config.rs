//! Environment-driven runtime configuration.
//!
//! Reads from process env (populated via `.env` for development) so a
//! freshly-cloned repo can `cp .env.example .env && cargo run -p
//! causeway-demo …` and have everything pointed at the local compose
//! stack.

use anyhow::Result;

#[derive(Debug, Clone)]
pub struct Config {
    pub solana_rpc_url: String,
    pub solana_ws_url: String,
    pub bitcoind_rpc_url: String,
    pub operator_endpoints: Vec<String>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let solana_rpc_url = std::env::var("CAUSEWAY_SOLANA_RPC_URL")
            .unwrap_or_else(|_| "http://localhost:8899".to_string());
        let solana_ws_url = std::env::var("CAUSEWAY_SOLANA_WS_URL")
            .unwrap_or_else(|_| "ws://localhost:8900".to_string());
        let bitcoind_rpc_url = std::env::var("CAUSEWAY_BITCOIND_RPC")
            .unwrap_or_else(|_| {
                "http://causeway:causeway_dev@localhost:48332".to_string()
            });
        let operator_endpoints_raw = std::env::var("CAUSEWAY_OPERATOR_ENDPOINTS")
            .unwrap_or_else(|_| {
                (50051..=50057)
                    .map(|p| format!("localhost:{p}"))
                    .collect::<Vec<_>>()
                    .join(",")
            });
        let operator_endpoints: Vec<String> = operator_endpoints_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if operator_endpoints.len() != 7 {
            anyhow::bail!(
                "CAUSEWAY_OPERATOR_ENDPOINTS must list 7 endpoints, got {}",
                operator_endpoints.len()
            );
        }

        Ok(Config {
            solana_rpc_url,
            solana_ws_url,
            bitcoind_rpc_url,
            operator_endpoints,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_resolve_to_localhost_compose_ports() {
        // Tests that don't pre-set env vars get the localhost defaults.
        // We unset the relevant env vars first to make the test
        // robust under any developer's shell.
        for k in [
            "CAUSEWAY_SOLANA_RPC_URL",
            "CAUSEWAY_SOLANA_WS_URL",
            "CAUSEWAY_BITCOIND_RPC",
            "CAUSEWAY_OPERATOR_ENDPOINTS",
        ] {
            std::env::remove_var(k);
        }
        let cfg = Config::from_env().expect("default config");
        assert_eq!(cfg.solana_rpc_url, "http://localhost:8899");
        assert_eq!(cfg.solana_ws_url, "ws://localhost:8900");
        assert_eq!(cfg.operator_endpoints.len(), 7);
        assert_eq!(cfg.operator_endpoints[0], "localhost:50051");
        assert_eq!(cfg.operator_endpoints[6], "localhost:50057");
    }

    #[test]
    fn rejects_wrong_endpoint_count() {
        std::env::set_var(
            "CAUSEWAY_OPERATOR_ENDPOINTS",
            "localhost:50051,localhost:50052",
        );
        let err = Config::from_env().unwrap_err();
        assert!(err.to_string().contains("must list 7 endpoints"));
        std::env::remove_var("CAUSEWAY_OPERATOR_ENDPOINTS");
    }
}
