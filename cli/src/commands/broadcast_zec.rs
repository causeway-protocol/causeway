//! `causeway-demo broadcast-zec` — read the on-chain SigningRequest,
//! decode the EcdsaDer aggregate signature, inject into the unsigned
//! v5 transparent tx's scriptSig, and broadcast via lightwalletd.
//!
//! Pure side-effect on top of the already-on-chain audit trail —
//! anyone with chain access + the local pending file can do this.

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use borsh::BorshDeserialize;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;
use zcash_encoding::CompactSize;

use crate::commands::zec_tx::PendingZecRequest;
use crate::solana_tx::{
    causeway_program_id, derivation_path_hash, find_signing_request, find_tenant_authority,
    find_vault, tenant_demo_program_id,
};
use crate::ui;
use crate::zec_rpc::LightwalletdClient;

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
    lightwalletd_url: &str,
    rpc_url: &str,
    request_id_hex: &str,
    user_pubkey_bs58: &str,
) -> Result<()> {
    let pending_path = bootstrap_dir
        .join("zec-pending")
        .join(format!("{}.json", request_id_hex));
    let raw = std::fs::read_to_string(&pending_path)
        .with_context(|| format!("read {}", pending_path.display()))?;
    let pending: PendingZecRequest = serde_json::from_str(&raw)?;

    ui::banner("Broadcast ZEC (read from chain)");
    ui::step("user:", &ui::cyan(&pending.user_pubkey));
    ui::step("vault t-address:", &ui::bold(&pending.vault_t_address));
    ui::step("destination:", &pending.destination_t_address);
    ui::step("amount (zat):", &pending.amount_zat.to_string());
    ui::step("request_id:", &ui::dim(request_id_hex));

    // Resolve the SigningRequest PDA from local state. Asset byte = 2
    // for the vault + tenant_authority derivations.
    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let user_pk: Pubkey = user_pubkey_bs58.parse()?;
    let user_bytes = user_pk.to_bytes();
    let path_hash = derivation_path_hash(&[&user_bytes]);
    let request_id_bytes = hex::decode(request_id_hex)?;
    let mut request_id = [0u8; 32];
    request_id.copy_from_slice(&request_id_bytes);
    let (vault_pda, _) = find_vault(&causeway_id, /* AssetId::ZecT */ 2, /* epoch */ 1);
    let (tenant_authority, _) = find_tenant_authority(&tenant_id, 2, &path_hash);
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
            "SigningRequest.completed_signature is None — run `complete-zec` first"
        ))?;
    if signature.signature_format != 1 {
        return Err(anyhow!(
            "expected SignatureFormat::EcdsaDer (=1), got {}",
            signature.signature_format
        ));
    }
    if !(70..=72).contains(&signature.signature_len) {
        return Err(anyhow!(
            "expected DER sig of 70-72 bytes, got signature_len={}",
            signature.signature_len
        ));
    }
    let der_bytes = &signature.signature_blob[..signature.signature_len as usize];
    ui::ok(&format!(
        "read {}-byte DER signature from on-chain SigningRequest",
        signature.signature_len
    ));
    ui::step("DER:", &ui::dim(&hex::encode(der_bytes)));

    // Reconstruct the signed v5 tx by replacing the empty scriptSig
    // of input 0 with `<push DER‖SIGHASH_ALL> <push 33-byte pubkey>`.
    // The unsigned tx in pending state has the canonical-empty
    // scriptSig (`compact_size(0)` = single 0x00 byte at the right
    // offset); we splice in the new push opcodes there.
    let unsigned_bytes = hex::decode(&pending.unsigned_tx_hex)?;
    let pubkey_bytes = hex::decode(&pending.vault_compressed_pubkey_hex)?;
    if pubkey_bytes.len() != 33 {
        return Err(anyhow!(
            "vault_compressed_pubkey_hex has {} bytes, expected 33",
            pubkey_bytes.len()
        ));
    }
    // ScriptSig content: <push N> <DER || SIGHASH_ALL> <push 33> <compressed_pubkey>
    //   where N = der_len + 1 (for the SIGHASH_ALL byte).
    let mut script_sig: Vec<u8> =
        Vec::with_capacity(1 + signature.signature_len as usize + 1 + 1 + 33);
    let push_sig_len = (signature.signature_len + 1) as u8;
    if push_sig_len > 75 {
        return Err(anyhow!(
            "scriptSig push too long for plain push opcode: {}",
            push_sig_len
        ));
    }
    script_sig.push(push_sig_len);
    script_sig.extend_from_slice(der_bytes);
    script_sig.push(0x01); // SIGHASH_ALL
    script_sig.push(33u8);
    script_sig.extend_from_slice(&pubkey_bytes);

    // Splice the scriptSig into the v5 byte stream. The unsigned form
    // has tx_in_count (=1 byte = 0x01) at a known offset, then for
    // input 0: 32 prev_hash + 4 prev_index_LE + compact_size(0) +
    // 4 sequence. The compact_size(0) is the single byte we replace
    // with our compact_size(len) + content.
    let signed_bytes = splice_scriptsig_into_unsigned_v5(&unsigned_bytes, &script_sig)?;
    ui::step(
        "signed tx size:",
        &format!("{} bytes", signed_bytes.len()),
    );

    println!();
    println!(
        "  {} broadcasting via lightwalletd...",
        ui::dim("→")
    );
    let mut lwd = LightwalletdClient::connect(lightwalletd_url).await?;
    lwd.send_transaction(&signed_bytes).await?;
    let txid_le = compute_zcash_txid(&signed_bytes);
    let txid_be: [u8; 32] = {
        let mut be = [0u8; 32];
        for i in 0..32 {
            be[i] = txid_le[31 - i];
        }
        be
    };
    let txid_hex = hex::encode(txid_be);
    ui::ok(&format!(
        "{} {}",
        ui::bold("broadcast accepted"),
        ui::dim("(by lightwalletd)")
    ));
    ui::step("tx hash:", &ui::green(&txid_hex));
    ui::step(
        "explorer:",
        &ui::dim(&ui::zec_tx_link(&txid_hex, &pending.network)),
    );
    ui::step(
        "from address:",
        &ui::dim(&ui::zec_address_link(&pending.vault_t_address, &pending.network)),
    );
    ui::step(
        "to address:",
        &ui::dim(&ui::zec_address_link(&pending.destination_t_address, &pending.network)),
    );

    // Wait briefly for inclusion. Zcash testnet has ~75s blocks; allow
    // up to 5 minutes before we declare a timeout.
    println!();
    println!(
        "  {} waiting for inclusion (≤5min)...",
        ui::dim("→")
    );
    match lwd
        .wait_for_inclusion(&txid_be, std::time::Duration::from_secs(300))
        .await
    {
        Ok(height) => ui::ok(&format!("included at block height {height}")),
        Err(e) => ui::warn(&format!("inclusion timeout: {e}")),
    }

    // Archive pending file so a second `broadcast-zec` for the same
    // request_id fails fast.
    let broadcasted_dir = bootstrap_dir.join("zec-broadcasted");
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

/// Splice a scriptSig into the canonical-empty input-0 slot of an
/// unsigned v5 transparent tx. The unsigned form encodes input 0 as
/// `prev_hash(32) || prev_index(4) || compact_size(0) || sequence(4)`;
/// we replace the single `0x00` (compact-size 0) at the scriptSig
/// position with `compact_size(len) || script_sig_bytes`.
fn splice_scriptsig_into_unsigned_v5(unsigned: &[u8], script_sig: &[u8]) -> Result<Vec<u8>> {
    // v5 header is fixed-width: 4+4+4+4+4 = 20 bytes. tx_in_count is
    // a compact-size at offset 20. For our 1-input/1-output tx the
    // count is 0x01 (single byte). Then input 0: 32 prev_hash + 4
    // prev_index = 36 bytes, then scriptSig compact-size byte at
    // offset 20 + 1 + 36 = 57.
    const SCRIPTSIG_LEN_OFFSET: usize = 20 + 1 + 32 + 4;
    if unsigned.len() <= SCRIPTSIG_LEN_OFFSET {
        return Err(anyhow!(
            "unsigned tx truncated at scriptSig offset {}",
            SCRIPTSIG_LEN_OFFSET
        ));
    }
    if unsigned[SCRIPTSIG_LEN_OFFSET] != 0x00 {
        return Err(anyhow!(
            "expected empty scriptSig (compact-size 0) at offset {}, got {:#x}",
            SCRIPTSIG_LEN_OFFSET,
            unsigned[SCRIPTSIG_LEN_OFFSET]
        ));
    }

    let mut out = Vec::with_capacity(unsigned.len() + script_sig.len());
    out.extend_from_slice(&unsigned[..SCRIPTSIG_LEN_OFFSET]);
    CompactSize::write(&mut out, script_sig.len())?;
    out.extend_from_slice(script_sig);
    // Skip the single-byte 0x00 in the source and copy everything
    // after (4 bytes sequence + outputs + sapling/orchard zeros).
    out.extend_from_slice(&unsigned[SCRIPTSIG_LEN_OFFSET + 1..]);
    Ok(out)
}

/// Compute the Zcash v5 txid: blake2b-256 of the auth-empty tx data
/// per ZIP-244 §S.1. For our purposes — a transparent-only v5 tx with
/// no shielded components — the txid is the same as the auth-data
/// digest computed over the body.
///
/// We use `Transaction::txid()` from zcash_primitives so we don't have
/// to re-implement the auth digester. Returns 32-byte LE txid (the
/// "internal" form); the explorer-visible form is its byte-reversal.
fn compute_zcash_txid(signed_bytes: &[u8]) -> [u8; 32] {
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::BranchId;

    // Parse with a permissive branch id — branch_id only affects
    // sighash, not txid digest fields.
    if let Ok(tx) =
        Transaction::read(signed_bytes, BranchId::Nu5)
            .or_else(|_| Transaction::read(signed_bytes, BranchId::Nu6))
    {
        return *tx.txid().as_ref();
    }
    // Fallback: compute blake2b-256 over the raw bytes. Not the
    // canonical txid but useful as a stable identifier for logging
    // when parse fails.
    use blake2b_simd::Params;
    let h = Params::new()
        .hash_length(32)
        .personal(b"ZcashTxHash_v5__")
        .hash(signed_bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.as_bytes());
    out
}

/// Walk the SigningRequest body up to `completed_signature`. Mirrors
/// the layout assumed by `broadcast_eth.rs::parse_completed_signature`.
/// Stays as a duplicate (rather than a shared helper) because the
/// account body is a Causeway-program detail that may diverge per
/// asset later.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splice_scriptsig_replaces_empty_with_provided_bytes() {
        // Construct a minimal v5-shaped byte string: 20-byte header
        // (zeroed; we don't read it), tx_in_count = 1, prev_hash =
        // 0xAA*32, prev_index = 0, scriptSig empty (0x00), sequence
        // = 0xFFFFFFFF, then the rest (zeros for output area).
        let mut unsigned = Vec::new();
        unsigned.extend_from_slice(&[0u8; 20]); // header (placeholder)
        unsigned.push(0x01); // tx_in_count
        unsigned.extend_from_slice(&[0xAAu8; 32]); // prev_hash
        unsigned.extend_from_slice(&0u32.to_le_bytes()); // prev_index
        unsigned.push(0x00); // empty scriptSig
        unsigned.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // sequence
        unsigned.push(0x42); // marker for "outputs area"

        let script_sig = vec![0x10u8; 5]; // dummy 5-byte scriptSig
        let signed = splice_scriptsig_into_unsigned_v5(&unsigned, &script_sig).unwrap();

        // Length should be unsigned + script_sig + (compact_size(5) is 1 byte,
        // replaces compact_size(0) which is 1 byte → net +5)
        assert_eq!(signed.len(), unsigned.len() + script_sig.len());
        // ScriptSig length byte
        assert_eq!(signed[20 + 1 + 36], 0x05);
        // ScriptSig content
        assert_eq!(&signed[20 + 1 + 36 + 1..20 + 1 + 36 + 1 + 5], &script_sig);
        // Sequence + outputs preserved.
        assert_eq!(signed[signed.len() - 1], 0x42);
    }

    #[test]
    fn splice_rejects_non_empty_scriptsig() {
        let mut unsigned = vec![0u8; 20];
        unsigned.push(0x01);
        unsigned.extend_from_slice(&[0xAAu8; 32]);
        unsigned.extend_from_slice(&0u32.to_le_bytes());
        unsigned.push(0x05); // non-empty (5-byte) scriptSig — should fail
        unsigned.extend_from_slice(&[0u8; 5]);
        unsigned.extend_from_slice(&0u32.to_le_bytes());
        let err = splice_scriptsig_into_unsigned_v5(&unsigned, &[0u8; 3]).unwrap_err();
        assert!(err.to_string().contains("expected empty scriptSig"));
    }
}
