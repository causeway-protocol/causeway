//! CLI subcommand handlers. Each module owns one subcommand's runtime
//! logic; `main.rs` matches on `Cmd` and dispatches.

pub mod bootstrap_operators;
pub mod bootstrap_operators_eth;
pub mod bootstrap_operators_sapling;
pub mod bootstrap_operators_zec;
pub mod broadcast;
pub mod broadcast_eth;
pub mod broadcast_zec;
pub mod complete_eth;
pub mod complete_zec;
pub mod eth_address;
pub mod eth_tx;
pub mod init_vault_eth;
pub mod init_vault_zec;
pub mod initiate_eth_send;
pub mod initiate_zec_send;
pub mod open_vault_eth;
pub mod open_vault_zec;
pub mod zec_address;
pub mod zec_tx;
pub mod btc_spend;
pub mod complete_and_broadcast;
pub mod coordinate_sign;
pub mod derive_address;
pub mod dkg;
pub mod fund_status;
pub mod init_protocol;
pub mod init_vault;
pub mod send;
pub mod user_vault;
pub mod vault_address;
pub mod watch;
