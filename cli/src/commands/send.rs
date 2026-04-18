//! `causeway-demo send <to> --amount-sats N` — kick off a tenant
//! BTC send through the running compose stack.
//!
//! Flow (driven against `docker-compose up`):
//!   1. Resolve the funding address (same code as `derive-address`).
//!   2. Pick a UTXO from `bitcoind` `scantxoutset` at the address.
//!   3. Build the unsigned BTC transaction (P2TR key-spend, single
//!      input, 2 outputs: destination + change to a fresh path).
//!   4. Compute the BIP-341 sighash via `causeway-frost-btc::sighash`.
//!   5. Submit `request_signing` via the tenant-demo CPI flow.
//!   6. Watch for `RequestCompleted` event (handled by `watch`).
//!   7. Assemble the witness from the aggregated 64-byte Schnorr
//!      signature and broadcast via `bitcoind sendrawtransaction`.
//!
//! Steps 5 + 7 require the running coordinator + tenant-demo
//! deployment; this commit lands the planning + UTXO selection logic
//! that's testable without the live stack. The submission glue lands
//! once the Day 11 e2e harness wires it.

use anyhow::{Context, Result};

use crate::bitcoind::{BitcoindClient, UtxoEntry};

/// Pick a UTXO whose value is at least `amount_sats + estimated_fee`.
/// Greedy: the smallest UTXO that fits, to minimize change.
pub fn select_utxo(utxos: &[UtxoEntry], target_value: u64) -> Option<&UtxoEntry> {
    utxos
        .iter()
        .filter(|u| u.value_sats >= target_value)
        .min_by_key(|u| u.value_sats)
}

/// Conservative fee estimate for a 1-input 2-output P2TR transaction.
/// Witness adds 64 bytes (the 64-byte Schnorr sig + the witness item
/// length encoding); base tx is ~58 vbytes; total ≈ 110 vbytes after
/// segwit discount. At 10 sat/vB on testnet4 → ~1100 sats; we double
/// it for safety.
pub const ESTIMATED_FEE_SATS: u64 = 2_500;

#[derive(Debug, Clone)]
pub struct SendPlan {
    pub from_address: String,
    pub to_address: String,
    pub utxo: UtxoEntry,
    pub amount_sats: u64,
    pub change_sats: u64,
    pub fee_sats: u64,
}

pub async fn plan(
    client: &BitcoindClient,
    from_address: &str,
    to_address: &str,
    amount_sats: u64,
) -> Result<SendPlan> {
    let utxos = client
        .scan_utxos_for_address(from_address)
        .await
        .with_context(|| format!("scan UTXOs for {from_address}"))?;
    let target = amount_sats + ESTIMATED_FEE_SATS;
    let utxo = select_utxo(&utxos, target)
        .ok_or_else(|| anyhow::anyhow!(
            "no UTXO with at least {} sats (have {} UTXOs totalling {} sats)",
            target,
            utxos.len(),
            utxos.iter().map(|u| u.value_sats).sum::<u64>(),
        ))?
        .clone();
    let change = utxo.value_sats - amount_sats - ESTIMATED_FEE_SATS;
    Ok(SendPlan {
        from_address: from_address.to_string(),
        to_address: to_address.to_string(),
        utxo,
        amount_sats,
        change_sats: change,
        fee_sats: ESTIMATED_FEE_SATS,
    })
}

pub fn render_plan(plan: &SendPlan) {
    println!("Transfer plan:");
    println!("  from:        {}", plan.from_address);
    println!("  to:          {}", plan.to_address);
    println!("  amount:      {} sats", plan.amount_sats);
    println!("  change:      {} sats", plan.change_sats);
    println!("  fee:         {} sats", plan.fee_sats);
    println!(
        "  utxo:        {}:{} ({} sats)",
        plan.utxo.txid, plan.utxo.vout, plan.utxo.value_sats
    );
    println!();
    println!(
        "Submission requires the coordinator stack to be up. \
         The tenant-demo `initiate_btc_send` CPI flow lands once \
         the Day 11 e2e harness drives both halves end-to-end."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utxo(value_sats: u64) -> UtxoEntry {
        UtxoEntry {
            txid: format!("aa{value_sats:062}"),
            vout: 0,
            value_sats,
            height: 100,
        }
    }

    #[test]
    fn picks_smallest_utxo_that_fits() {
        let utxos = vec![utxo(10_000), utxo(100_000), utxo(50_000), utxo(500_000)];
        let target = 30_000;
        let picked = select_utxo(&utxos, target).unwrap();
        assert_eq!(picked.value_sats, 50_000);
    }

    #[test]
    fn returns_none_when_no_utxo_fits() {
        let utxos = vec![utxo(1000), utxo(2000)];
        assert!(select_utxo(&utxos, 5000).is_none());
    }

    #[test]
    fn uses_exactly_matching_utxo() {
        let utxos = vec![utxo(50_000)];
        let picked = select_utxo(&utxos, 50_000).unwrap();
        assert_eq!(picked.value_sats, 50_000);
    }

    #[test]
    fn fee_estimate_constant_is_reasonable_for_testnet4() {
        // Bound check: testnet4 mempool occasionally bumps; we want
        // headroom but not so much that demo runs feel wasteful.
        assert!(ESTIMATED_FEE_SATS >= 1_500);
        assert!(ESTIMATED_FEE_SATS <= 10_000);
    }
}
