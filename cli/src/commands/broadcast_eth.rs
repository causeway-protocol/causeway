//! `causeway-demo broadcast-eth` — read the on-chain SigningRequest,
//! decode the EcdsaRecoverable65 blob, attach to the unsigned EIP-1559
//! tx, and broadcast via anvil.
//!
//! Pure side-effect on top of the already-on-chain audit trail —
//! anyone with chain access + the local pending file can do this.

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use alloy::consensus::{SignableTransaction, TxEip1559};
#[allow(deprecated)]
use alloy::primitives::Signature;
use alloy::primitives::U256;
use alloy::rlp::Decodable;
use borsh::BorshDeserialize;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;

use crate::commands::eth_tx::PendingEthRequest;
use crate::eth_rpc::EthRpc;
use crate::solana_tx::{
    causeway_program_id, derivation_path_hash, find_signing_request, find_tenant_authority,
    find_vault, tenant_demo_program_id,
};
use crate::ui;

#[derive(BorshDeserialize, Debug)]
struct CompletedSignatureRaw {
    pub signature_format: u8,
    pub signature_blob: [u8; 80],
    pub signature_len: u8,
    pub attempt_index: u8,
    pub round_id: [u8; 32],
    pub operator_attestations: [Option<[u8; 64]>; 7],
}

pub async fn run(
    bootstrap_dir: &Path,
    eth_rpc_url: &str,
    rpc_url: &str,
    request_id_hex: &str,
    user_pubkey_bs58: &str,
) -> Result<()> {
    let pending_path = bootstrap_dir
        .join("eth-pending")
        .join(format!("{}.json", request_id_hex));
    let raw = std::fs::read_to_string(&pending_path)
        .with_context(|| format!("read {}", pending_path.display()))?;
    let pending: PendingEthRequest = serde_json::from_str(&raw)?;

    ui::banner("Broadcast ETH (read from chain)");
    ui::step("user:", &ui::cyan(&pending.user_pubkey));
    ui::step("vault address:", &ui::bold(&pending.vault_address_eip55));
    ui::step("destination:", &pending.destination_eip55);
    ui::step("amount (wei):", &pending.amount_wei_dec);
    ui::step("request_id:", &ui::dim(request_id_hex));

    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let user_pk: Pubkey = user_pubkey_bs58.parse()?;
    let user_bytes = user_pk.to_bytes();
    let path_hash = derivation_path_hash(&[&user_bytes]);
    let request_id_bytes = hex::decode(request_id_hex)?;
    let mut request_id = [0u8; 32];
    request_id.copy_from_slice(&request_id_bytes);
    let (vault_pda, _) = find_vault(&causeway_id, /* AssetId::Eth */ 1, /* epoch */ 1);
    let (tenant_authority, _) = find_tenant_authority(&tenant_id, 1, &path_hash);
    let (signing_request_pda, _) = find_signing_request(
        &causeway_id,
        &vault_pda,
        &tenant_authority,
        &path_hash,
        &request_id,
    );

    println!();
    println!(
        "  {} reading SigningRequest from {}...",
        ui::dim("→"),
        ui::cyan(&signing_request_pda.to_string()),
    );

    let blocking_rpc =
        RpcClient::new_with_commitment(rpc_url.to_string(), CommitmentConfig::confirmed());
    let acc = blocking_rpc
        .get_account(&signing_request_pda)
        .with_context(|| format!("fetch {}", signing_request_pda))?;
    if acc.data.len() < 8 {
        return Err(anyhow!("SigningRequest account too small"));
    }
    let body = &acc.data[8..];
    let signature = parse_completed_signature(body)?
        .ok_or_else(|| anyhow!(
            "SigningRequest.completed_signature is None — run `complete-eth` first"
        ))?;
    if signature.signature_format != 2 {
        return Err(anyhow!(
            "expected SignatureFormat::EcdsaRecoverable65 (=2), got {}",
            signature.signature_format
        ));
    }
    if signature.signature_len != 65 {
        return Err(anyhow!(
            "expected 65-byte ETH sig, got signature_len={}",
            signature.signature_len
        ));
    }
    let r = &signature.signature_blob[0..32];
    let s = &signature.signature_blob[32..64];
    let v = signature.signature_blob[64];
    ui::ok("read 65-byte (r,s,v) from on-chain SigningRequest");
    ui::step("r:", &ui::dim(&hex::encode(r)));
    ui::step("s:", &ui::dim(&hex::encode(s)));
    ui::step("v:", &v.to_string());

    // Reconstruct the EIP-1559 tx from pending state.
    let unsigned_bytes = hex::decode(&pending.unsigned_rlp_hex)?;
    // alloy's `encode_for_signing` prepends 0x02; `decode` expects a
    // header without the type byte. Strip the 0x02 prefix.
    if unsigned_bytes.first().copied() != Some(0x02) {
        return Err(anyhow!("unsigned tx hex doesn't start with EIP-1559 prefix"));
    }
    let mut payload = &unsigned_bytes[1..];
    let tx = TxEip1559::decode(&mut payload).context("decode unsigned EIP-1559")?;

    // Sanity-check the sighash matches what we signed.
    let sighash = tx.signature_hash();
    let expected_sighash = hex::decode(&pending.sighash_hex)?;
    if sighash.as_slice() != expected_sighash.as_slice() {
        return Err(anyhow!(
            "decoded tx sighash mismatch with pending sighash — request file out of sync"
        ));
    }

    // Build the alloy Signature and attach to the tx.
    let r_uint = U256::from_be_slice(r);
    let s_uint = U256::from_be_slice(s);
    let parity = v != 0;
    // alloy 0.5 still wants `Signature` (the soon-to-be deprecated
    // alias) here because `SignableTransaction::into_signed` hasn't
    // moved to `PrimitiveSignature` yet. The deprecation is acked at
    // the import site; recheck on the next alloy bump.
    #[allow(deprecated)]
    let signature = Signature::from_rs_and_parity(r_uint, s_uint, parity)
        .map_err(|e| anyhow!("alloy Signature::from_rs_and_parity: {e}"))?;
    let signed = tx.into_signed(signature);

    // Wrap in TxEnvelope and emit the 2718 wire form (0x02 || rlp(...)).
    use alloy::consensus::TxEnvelope;
    use alloy::eips::eip2718::Encodable2718;
    let envelope: TxEnvelope = signed.into();
    let mut signed_bytes = Vec::with_capacity(256);
    envelope.encode_2718(&mut signed_bytes);
    let signed_hex = format!("0x{}", hex::encode(&signed_bytes));
    ui::step("signed tx size:", &format!("{} bytes", signed_bytes.len()));

    println!();
    println!("  {} broadcasting via anvil...", ui::dim("→"));
    let rpc = EthRpc::new(eth_rpc_url)?;
    let tx_hash = rpc.send_raw(&signed_hex).await?;
    let tx_hash_hex = format!("0x{}", hex::encode(tx_hash));
    ui::ok(&format!(
        "{} {}",
        ui::bold("broadcast accepted"),
        ui::dim("(on anvil)")
    ));
    ui::step("tx hash:", &ui::green(&tx_hash_hex));
    ui::step(
        "explorer:",
        &ui::dim(&ui::eth_tx_link(&tx_hash_hex, eth_rpc_url)),
    );
    ui::step(
        "from address:",
        &ui::dim(&ui::eth_address_link(&pending.vault_address_eip55, eth_rpc_url)),
    );
    ui::step(
        "to address:",
        &ui::dim(&ui::eth_address_link(&pending.destination_eip55, eth_rpc_url)),
    );

    // Move the pending file out of the active set so a second
    // `broadcast-eth` for the same request_id fails fast on
    // file-not-found rather than re-broadcasting the same tx.
    let broadcasted_dir = bootstrap_dir.join("eth-broadcasted");
    std::fs::create_dir_all(&broadcasted_dir)?;
    let archived = broadcasted_dir.join(format!("{}.json", request_id_hex));
    if let Err(e) = std::fs::rename(&pending_path, &archived) {
        ui::warn(&format!(
            "could not archive pending file {} → {}: {}",
            pending_path.display(),
            archived.display(),
            e
        ));
    } else {
        ui::step("archived:", &ui::dim(&archived.display().to_string()));
    }

    println!();
    Ok(())
}

/// Walk the SigningRequest body up to `completed_signature`.
fn parse_completed_signature(body: &[u8]) -> Result<Option<CompletedSignatureRaw>> {
    let mut cursor = 0usize;
    macro_rules! advance {
        ($n:expr) => {
            cursor = cursor.checked_add($n).ok_or_else(|| anyhow!("overflow"))?;
            if cursor > body.len() {
                return Err(anyhow!("body short at {}", cursor));
            }
        };
    }

    advance!(1); // bump
    advance!(32); // vault
    advance!(32); // tenant
    advance!(32); // request_id
    advance!(32); // derivation_path_hash
    advance!(133); // derivation_path_blob
    advance!(1); // derivation_path_len
    advance!(32); // sighash_to_sign
    advance!(1); // sighash_kind enum
    advance!(8); // deadline_slot
    advance!(8); // created_slot

    let tag = body[cursor];
    cursor += 1;
    if tag == 1 {
        cursor += 8;
    }
    advance!(1); // is_rotation_drain bool

    let tag = body[cursor];
    cursor += 1;
    if tag == 1 {
        cursor += 32;
    }
    advance!(1); // status enum
    advance!(7); // participating_operators

    let tag = body[cursor];
    cursor += 1;
    if tag == 0 {
        return Ok(None);
    }
    let mut slice = &body[cursor..];
    let sig = CompletedSignatureRaw::deserialize(&mut slice).context("decode CompletedSignature")?;
    Ok(Some(sig))
}
