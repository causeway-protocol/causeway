//! EIP-1559 ETH transaction construction + sighash computation.
//!
//! Used by `initiate-eth-send` to derive the message the threshold
//! quorum will sign, and by `broadcast-eth` to assemble the signed
//! transaction once the signature is on chain.

use anyhow::{anyhow, Context, Result};
use alloy::consensus::{SignableTransaction, TxEip1559};
use alloy::primitives::{Address, Bytes, ChainId, U256};
use alloy::rpc::types::TransactionRequest;
use serde::{Deserialize, Serialize};

/// Inputs the CLI gathers to construct an EIP-1559 send tx.
pub struct EthSendPlan {
    pub from: Address,
    pub to: Address,
    pub value_wei: U256,
    pub nonce: u64,
    pub chain_id: ChainId,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub gas_limit: u64,
}

/// Persisted alongside the on-chain SigningRequest so the
/// `broadcast-eth` step can read it back and assemble the signed tx
/// without recomputing the EIP-1559 fields. Keyed by request_id hex
/// in `bootstrap/eth-pending/<request_id>.json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct PendingEthRequest {
    pub request_id_hex: String,
    pub user_pubkey: String,
    pub vault_address_eip55: String,
    pub destination_eip55: String,
    pub amount_wei_dec: String,
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas_dec: String,
    pub max_priority_fee_per_gas_dec: String,
    pub sighash_hex: String,
    /// RLP-encoded EIP-1559 tx with empty signature. The
    /// `broadcast-eth` step parses, attaches the signature, re-RLPs,
    /// and submits.
    pub unsigned_rlp_hex: String,
}

/// Build the EIP-1559 transaction struct.
pub fn build_eip1559_tx(plan: &EthSendPlan) -> TxEip1559 {
    TxEip1559 {
        chain_id: plan.chain_id,
        nonce: plan.nonce,
        gas_limit: plan.gas_limit,
        max_fee_per_gas: plan.max_fee_per_gas,
        max_priority_fee_per_gas: plan.max_priority_fee_per_gas,
        to: alloy::primitives::TxKind::Call(plan.to),
        value: plan.value_wei,
        access_list: Default::default(),
        input: Bytes::new(),
    }
}

/// Compute the EIP-1559 signature hash. This is the keccak256 over
/// `0x02 || rlp([chain_id, nonce, max_priority_fee_per_gas,
/// max_fee_per_gas, gas_limit, to, value, data, access_list])` —
/// alloy's `signature_hash` does it for us.
pub fn compute_sighash(tx: &TxEip1559) -> [u8; 32] {
    let hash = tx.signature_hash();
    let bytes: [u8; 32] = hash.into();
    bytes
}

/// RLP-encode the unsigned tx — for persistence; we round-trip back
/// through alloy at broadcast time to attach the signature.
pub fn rlp_encode_unsigned(tx: &TxEip1559) -> Vec<u8> {
    let mut buf = Vec::new();
    tx.encode_for_signing(&mut buf);
    buf
}

/// Parse an alloy `Address` from `0x...` hex (with or without prefix
/// and EIP-55 casing). Convenience for CLI flag handling.
pub fn parse_address(s: &str) -> Result<Address> {
    let trimmed = s.trim_start_matches("0x");
    let bytes = hex::decode(trimmed).context("decode address hex")?;
    if bytes.len() != 20 {
        return Err(anyhow!("address must be 20 bytes, got {}", bytes.len()));
    }
    let mut arr = [0u8; 20];
    arr.copy_from_slice(&bytes);
    Ok(Address::from(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_address_round_trips() {
        let addr = parse_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").expect("parse");
        assert_eq!(
            hex::encode(addr.as_slice()),
            "70997970c51812dc3a010c7d01b50e0d17dc79c8"
        );
    }

    #[test]
    fn parse_address_rejects_short() {
        assert!(parse_address("0xdeadbeef").is_err());
    }

    #[test]
    fn eip1559_sighash_is_deterministic_and_rlp_starts_0x02() {
        let plan = EthSendPlan {
            from: Address::from([0u8; 20]),
            to: parse_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap(),
            value_wei: U256::from(1_000_000_000_000_000_000u128),
            nonce: 0,
            chain_id: 31337,
            max_fee_per_gas: 3_500_000_000,
            max_priority_fee_per_gas: 2_000_000_000,
            gas_limit: 21_000,
        };
        let tx = build_eip1559_tx(&plan);
        let h1 = compute_sighash(&tx);
        let tx2 = build_eip1559_tx(&plan);
        let h2 = compute_sighash(&tx2);
        assert_eq!(h1, h2, "sighash must be deterministic");
        assert_ne!(h1, [0u8; 32], "sighash must be nonzero");

        let rlp = rlp_encode_unsigned(&tx);
        assert_eq!(rlp[0], 0x02, "EIP-1559 type prefix expected at byte 0");
    }

    #[test]
    fn changing_nonce_changes_sighash() {
        let mut plan = EthSendPlan {
            from: Address::from([0u8; 20]),
            to: parse_address("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap(),
            value_wei: U256::from(1u128),
            nonce: 0,
            chain_id: 31337,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 21_000,
        };
        let h0 = compute_sighash(&build_eip1559_tx(&plan));
        plan.nonce = 1;
        let h1 = compute_sighash(&build_eip1559_tx(&plan));
        assert_ne!(h0, h1);
    }
}
