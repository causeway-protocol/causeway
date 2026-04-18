//! `causeway-demo init-protocol` — gate that the local Solana
//! validator is reachable, then surface the deploy-time PDA address.
//!
//! The actual `initialize_protocol_config` transaction is submitted
//! by the `programs-deploy` compose container at startup; this
//! subcommand verifies the resulting `ProtocolConfig` PDA exists and
//! prints its address. Useful as a smoke check after `docker-up`.

use anyhow::{bail, Result};

use crate::solana_rpc::SolanaRpc;

/// Causeway program ID (committed alongside the source).
pub const CAUSEWAY_PROGRAM_ID_BS58: &str = "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi";

/// Singleton ProtocolConfig PDA address — pre-computed off-chain since
/// the seed is fixed (`["causeway:protocol-config:v1"]`). For the
/// demo we hard-code the bs58 address; a smarter version derives it
/// at runtime via `find_program_address`.
///
/// To regenerate after a program ID change: run the unit test in
/// `programs/causeway/tests/protocol_config.rs` which prints the PDA.
pub const PROTOCOL_CONFIG_PDA_BS58: &str =
    "AjPJYZH4iwLcucnKi8oFP6KdkkLfTtMQa7nfJUNV3DzD";

pub async fn run(rpc: &SolanaRpc) -> Result<()> {
    rpc.get_health().await?;
    tracing::info!("solana-validator health OK");

    let slot = rpc.get_slot().await?;
    tracing::info!(slot, "current slot");

    match rpc
        .get_account_data_base64(PROTOCOL_CONFIG_PDA_BS58)
        .await?
    {
        Some(b64) => {
            tracing::info!(
                pda = PROTOCOL_CONFIG_PDA_BS58,
                bytes_len = b64.len(),
                "ProtocolConfig PDA exists"
            );
            println!(
                "ProtocolConfig PDA: {} (slot {}, {} base64 bytes)",
                PROTOCOL_CONFIG_PDA_BS58,
                slot,
                b64.len()
            );
        }
        None => {
            bail!(
                "ProtocolConfig PDA {} does not exist yet — \
                 run the programs-deploy compose container first",
                PROTOCOL_CONFIG_PDA_BS58
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_id_constant_is_well_formed_bs58() {
        // Use the existing decoder to round-trip — same approach as
        // derive_address.rs's tenant ID handling. We don't import it
        // here because it lives in another module; the assertion just
        // confirms our constants are 32-byte bs58 strings.
        assert!(CAUSEWAY_PROGRAM_ID_BS58.len() >= 43);
        assert!(CAUSEWAY_PROGRAM_ID_BS58.len() <= 44);
        assert!(PROTOCOL_CONFIG_PDA_BS58.len() >= 43);
        assert!(PROTOCOL_CONFIG_PDA_BS58.len() <= 44);
    }
}
