//! `causeway-demo broadcast` — pure read-from-chain BTC broadcaster.
//!
//! Looks up the on-chain `SigningRequest` PDA created by an earlier
//! `initiate-send` + `complete` flow, reads its
//! `completed_signature.signature_blob`, assembles the BTC tx witness
//! against a locally-stored unsigned tx (in `bootstrap/pending/`),
//! and broadcasts via bitcoind.
//!
//! This decouples the protocol audit trail (Solana) from the Bitcoin
//! side-effect: any party who can read the chain and has the unsigned
//! tx hex can broadcast.

use std::path::Path;
use std::str::FromStr;

use anyhow::{anyhow, Context, Result};
use bitcoin::consensus::encode::{deserialize as btc_deserialize, serialize_hex};
use bitcoin::{Transaction, Witness};
use borsh::BorshDeserialize;
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::pubkey::Pubkey;

use crate::bitcoind::BitcoindClient;
use crate::commands::user_vault::PendingRequest;
use crate::solana_tx::{
    causeway_program_id, derivation_path_hash, find_signing_request, find_tenant_authority,
    find_vault, tenant_demo_program_id,
};
use crate::ui;

/// Borsh mirror of `causeway::state::CompletedSignature`. Field
/// ordering MUST match the on-chain struct.
#[derive(BorshDeserialize, Debug)]
struct CompletedSignatureRaw {
    pub signature_format: u8,
    pub signature_blob: [u8; 80],
    pub signature_len: u8,
    pub attempt_index: u8,
    pub round_id: [u8; 32],
    /// 7 × Option<[u8; 64]> — Borsh encodes Option as a 1-byte tag
    /// (0 = None, 1 = Some) followed by the value bytes.
    pub operator_attestations: [Option<[u8; 64]>; 7],
}

pub async fn run(
    bootstrap_dir: &Path,
    bitcoind: &BitcoindClient,
    rpc_url: &str,
    request_id_hex: &str,
    user_pubkey_bs58: &str,
) -> Result<()> {
    // Load the local pending state for the unsigned tx hex.
    let pending_path = bootstrap_dir
        .join("pending")
        .join(format!("{}.json", request_id_hex));
    let raw = std::fs::read_to_string(&pending_path)
        .with_context(|| format!("read {}", pending_path.display()))?;
    let pending: PendingRequest = serde_json::from_str(&raw).context("parse pending JSON")?;

    ui::banner("Broadcast (read from chain)");
    ui::step("user:", &ui::cyan(&pending.user_pubkey));
    ui::step("vault address:", &ui::bold(&pending.vault_address));
    ui::step("destination:", &pending.destination);
    ui::step("amount:", &format!("{} sats", pending.amount_sats));
    ui::step("request_id:", &ui::dim(request_id_hex));

    // Derive the on-chain SigningRequest PDA exactly the same way the
    // tenant program did during `initiate_btc_send`.
    let causeway_id = causeway_program_id()?;
    let tenant_id = tenant_demo_program_id()?;
    let user_pk: Pubkey = user_pubkey_bs58.parse().context("parse user_pubkey")?;
    let user_bytes = user_pk.to_bytes();
    let path_hash = derivation_path_hash(&[&user_bytes]);
    let request_id_bytes = hex::decode(request_id_hex).context("decode request_id hex")?;
    if request_id_bytes.len() != 32 {
        return Err(anyhow!("request_id must be 32 bytes"));
    }
    let mut request_id = [0u8; 32];
    request_id.copy_from_slice(&request_id_bytes);
    let (vault_pda, _) = find_vault(&causeway_id, 0, 1);
    let (tenant_authority, _) = find_tenant_authority(&tenant_id, 0, &path_hash);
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

    // Skip the 8-byte Anchor discriminator. Then walk the SigningRequest
    // borsh layout up to `completed_signature` (an Option<CompletedSignature>).
    // We don't fully decode every field — we just advance past the
    // fixed-width prefix so the Option's tag byte lands where expected.
    let body = &acc.data[8..];
    let signature = parse_completed_signature(body)?
        .ok_or_else(|| anyhow!("SigningRequest.completed_signature is None — run `complete` first"))?;
    if signature.signature_len as usize != 64 {
        return Err(anyhow!(
            "expected 64-byte BIP-340 sig, got signature_len={}",
            signature.signature_len
        ));
    }
    let sig_bytes = &signature.signature_blob[..64];
    ui::ok("read 64-byte BIP-340 signature from on-chain SigningRequest");
    ui::step("signature:", &ui::green(&hex::encode(sig_bytes)));

    // Stuff witness and broadcast.
    let unsigned_bytes = hex::decode(&pending.unsigned_tx_hex).context("decode unsigned tx hex")?;
    let mut tx: Transaction =
        btc_deserialize(&unsigned_bytes).context("deserialize unsigned tx")?;
    tx.input[0].witness = Witness::from_slice(&[sig_bytes]);
    let signed_hex = serialize_hex(&tx);
    ui::step("signed tx size:", &format!("{} bytes", signed_hex.len() / 2));

    println!();
    println!("  {} broadcasting via bitcoind...", ui::dim("→"));
    let txid = bitcoind
        .send_raw_transaction(&signed_hex)
        .await
        .context("broadcast")?;
    ui::ok(&format!(
        "{} {}",
        ui::bold("broadcast accepted"),
        ui::dim("(on testnet4)")
    ));
    ui::step("txid:", &ui::green(&txid));
    ui::step("explorer:", &ui::dim(&ui::btc_tx_link(&txid, "testnet4")));
    println!();
    Ok(())
}

/// Walk the SigningRequest body up to the completed_signature field
/// and return its decoded form (or None when the on-chain Option is
/// None). The fixed-width prefix lengths are derived from the
/// `causeway::state::SigningRequest` definition; if the on-chain
/// struct grows additional fields *before* completed_signature, the
/// offsets here need to follow.
fn parse_completed_signature(body: &[u8]) -> Result<Option<CompletedSignatureRaw>> {
    // Layout (cumulative byte offset, after the 8-byte Anchor disc):
    //   bump                                 u8           [0..1)
    //   vault                                Pubkey       [1..33)
    //   tenant                               Pubkey       [33..65)
    //   derivation_path_hash                 [u8; 32]     [65..97)
    //   derivation_path_blob                 [u8; 133]    [97..230)
    //   derivation_path_len                  u8           [230..231)
    //   sighash_to_sign                      [u8; 32]     [231..263)
    //   sighash_kind                         u8 (enum)    [263..264)
    //   deadline_slot                        u64          [264..272)
    //   created_slot                         u64          [272..280)
    //   completed_slot                       Option<u64>  [280..289 or 281)
    //   is_rotation_drain                    bool         next byte
    //   destination_address_hash             Option<[u8;32]>
    //   status                               u8 (enum)
    //   participating_operators              [bool; 7]
    //   completed_signature                  Option<CompletedSignature>  ← target
    //   rent_payer                           Pubkey
    //
    // We can't trust precomputed offsets because Option fields are
    // variable-width. So we walk borsh-style instead.

    let mut cursor = 0usize;
    macro_rules! advance {
        ($n:expr) => {
            cursor = cursor
                .checked_add($n)
                .ok_or_else(|| anyhow!("overflow"))?;
            if cursor > body.len() {
                return Err(anyhow!(
                    "SigningRequest body shorter than expected at cursor {}",
                    cursor
                ));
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

    // Option<u64> completed_slot
    let tag = body[cursor];
    cursor += 1;
    if tag == 1 {
        cursor += 8;
    }

    advance!(1); // is_rotation_drain bool

    // Option<[u8; 32]> destination_address_hash
    let tag = body[cursor];
    cursor += 1;
    if tag == 1 {
        cursor += 32;
    }

    advance!(1); // status enum
    advance!(7); // participating_operators

    // Option<CompletedSignature>
    let tag = body[cursor];
    cursor += 1;
    if tag == 0 {
        return Ok(None);
    }
    let mut slice = &body[cursor..];
    let sig = CompletedSignatureRaw::deserialize(&mut slice).context("decode CompletedSignature")?;
    Ok(Some(sig))
}
