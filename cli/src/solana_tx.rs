//! Solana transaction builders for the Causeway program.
//!
//! Hand-rolls the Anchor instruction discriminators
//! (`sha256("global:<fn>")[..8]`) and Borsh-encodes the argument
//! payloads. We avoid pulling in anchor-client because anchor's
//! transitive zeroize pin conflicts with the FROST stack already in
//! the cli.

use anyhow::{anyhow, Context, Result};
use borsh::BorshSerialize;
use sha2::{Digest, Sha256};
use solana_client::rpc_client::RpcClient;
use solana_sdk::commitment_config::CommitmentConfig;
use solana_sdk::instruction::{AccountMeta, Instruction};
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signature::{Keypair, Signature};
use solana_sdk::signer::Signer;
use solana_sdk::system_program;
use solana_sdk::transaction::Transaction;

/// Causeway program ID (committed in `programs/causeway/keypair.json`).
pub const CAUSEWAY_PROGRAM_ID_BS58: &str = "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi";

pub const PROTOCOL_CONFIG_SEED: &[u8] = b"causeway:protocol-config:v1";
pub const VAULT_SEED: &[u8] = b"causeway:vault:v1";
pub const TENANT_AUTHORITY_SEED: &[u8] = b"causeway:tenant-authority:v1";
pub const SIGNING_REQUEST_SEED: &[u8] = b"causeway:signing-request:v1";
pub const TENANT_REQUEST_SEED: &[u8] = b"tenant-demo:request:v1";

pub const TENANT_DEMO_PROGRAM_ID_BS58: &str = "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR";

pub fn tenant_demo_program_id() -> Result<Pubkey> {
    TENANT_DEMO_PROGRAM_ID_BS58
        .parse::<Pubkey>()
        .map_err(|e| anyhow!("parse tenant-demo program id: {e}"))
}

/// Canonicalise a path of segments into the on-chain canonical encoding:
/// `[segment_count][len_0][seg_0_bytes][len_1]...`. Returns the active
/// bytes only (not the 133-byte zero-padded blob).
pub fn canonicalize_path(segments: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + segments.iter().map(|s| 1 + s.len()).sum::<usize>());
    out.push(segments.len() as u8);
    for s in segments {
        out.push(s.len() as u8);
        out.extend_from_slice(s);
    }
    out
}

/// SHA-256 of the canonical-path-encoding's active bytes.
pub fn derivation_path_hash(segments: &[&[u8]]) -> [u8; 32] {
    let canonical = canonicalize_path(segments);
    let mut h = Sha256::new();
    h.update(&canonical);
    let out = h.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// Derive the tenant authority PDA under tenant-demo for a given
/// `(asset_byte, derivation_path_hash)`.
pub fn find_tenant_authority(
    tenant_program_id: &Pubkey,
    asset_byte: u8,
    path_hash: &[u8; 32],
) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[TENANT_AUTHORITY_SEED, &[asset_byte], path_hash],
        tenant_program_id,
    )
}

/// Derive the SigningRequest PDA under Causeway.
pub fn find_signing_request(
    causeway_program_id: &Pubkey,
    vault: &Pubkey,
    tenant_authority: &Pubkey,
    path_hash: &[u8; 32],
    request_id: &[u8; 32],
) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[
            SIGNING_REQUEST_SEED,
            vault.as_ref(),
            tenant_authority.as_ref(),
            path_hash,
            request_id,
        ],
        causeway_program_id,
    )
}

/// Derive the TenantRequest PDA under tenant-demo.
pub fn find_tenant_request(
    tenant_program_id: &Pubkey,
    user: &Pubkey,
    request_id: &[u8; 32],
) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[TENANT_REQUEST_SEED, user.as_ref(), request_id],
        tenant_program_id,
    )
}

pub fn causeway_program_id() -> Result<Pubkey> {
    CAUSEWAY_PROGRAM_ID_BS58
        .parse::<Pubkey>()
        .map_err(|e| anyhow!("parse program id: {e}"))
}

/// Anchor's discriminator: first 8 bytes of `sha256("global:<fn_name>")`.
pub fn anchor_ix_discriminator(fn_name: &str) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(b"global:");
    h.update(fn_name.as_bytes());
    let out = h.finalize();
    let mut disc = [0u8; 8];
    disc.copy_from_slice(&out[..8]);
    disc
}

/// Find ProtocolConfig PDA address.
pub fn find_protocol_config(program_id: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[PROTOCOL_CONFIG_SEED], program_id)
}

/// Find Vault PDA for `(asset_byte, epoch_le)`.
pub fn find_vault(program_id: &Pubkey, asset_byte: u8, epoch: u32) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[VAULT_SEED, &[asset_byte], &epoch.to_le_bytes()],
        program_id,
    )
}

/// Mirror of the on-chain `DerivationMode` enum.
#[derive(Debug, Clone, Copy, BorshSerialize)]
pub enum DerivationMode {
    /// Single canonical address per vault (Path A).
    SingleAddress,
    /// Per-tenant (Path B).
    PerTenant,
    /// Per-path (Path C).
    PerPath,
}

#[derive(Debug, Clone, BorshSerialize)]
pub struct InitializeProtocolConfigArgs {
    pub governance_authority: [u8; 32],
    pub upgrade_authority: [u8; 32],
    pub emergency_pause_authority: [u8; 32],
}

#[derive(Debug, Clone, BorshSerialize)]
pub struct InitializeVaultArgs {
    pub asset: u8, // AssetId discriminant
    pub epoch: u32,
    pub threshold_pubkey: [u8; 33],
    pub operator_set: [[u8; 32]; 7],
    pub k_sig: u8,
    pub n_op: u8,
    pub derivation_mode: DerivationMode,
}

pub fn build_initialize_protocol_config_ix(
    program_id: &Pubkey,
    payer: &Pubkey,
    args: &InitializeProtocolConfigArgs,
) -> Instruction {
    let (pda, _) = find_protocol_config(program_id);
    let mut data = Vec::with_capacity(8 + 96);
    data.extend_from_slice(&anchor_ix_discriminator("initialize_protocol_config"));
    args.serialize(&mut data).expect("borsh serialize");
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(pda, false),
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
        data,
    }
}

#[derive(Debug, Clone, BorshSerialize)]
pub struct InitiateBtcSendArgs {
    pub request_id: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub derivation_path: Vec<Vec<u8>>,
    pub sighash_to_sign: [u8; 32],
    pub deadline_slot: u64,
}

/// Build the tenant-demo `initiate_btc_send` instruction. The user
/// must be the signer; the tenant-demo program enforces that
/// `derivation_path == [user.pubkey]` so only the user's own vault
/// address can be spent from.
pub fn build_initiate_btc_send_ix(
    causeway_program_id: &Pubkey,
    tenant_program_id: &Pubkey,
    user: &Pubkey,
    vault: &Pubkey,
    args: &InitiateBtcSendArgs,
) -> Instruction {
    let (tenant_authority, _) =
        find_tenant_authority(tenant_program_id, /* AssetId::Btc */ 0, &args.derivation_path_hash);
    let (signing_request, _) = find_signing_request(
        causeway_program_id,
        vault,
        &tenant_authority,
        &args.derivation_path_hash,
        &args.request_id,
    );
    let (tenant_request, _) = find_tenant_request(tenant_program_id, user, &args.request_id);

    let mut data = Vec::new();
    data.extend_from_slice(&anchor_ix_discriminator("initiate_btc_send"));
    args.serialize(&mut data).expect("borsh serialize");

    Instruction {
        program_id: *tenant_program_id,
        accounts: vec![
            AccountMeta::new(tenant_request, false),
            AccountMeta::new(signing_request, false),
            AccountMeta::new_readonly(*vault, false),
            AccountMeta::new_readonly(*tenant_program_id, false),
            AccountMeta::new_readonly(tenant_authority, false),
            AccountMeta::new(*user, true),
            AccountMeta::new_readonly(*causeway_program_id, false),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
        data,
    }
}

pub fn build_initialize_vault_ix(
    program_id: &Pubkey,
    governance_authority: &Pubkey,
    payer: &Pubkey,
    args: &InitializeVaultArgs,
) -> Instruction {
    let (protocol_config_pda, _) = find_protocol_config(program_id);
    let (vault_pda, _) = find_vault(program_id, args.asset, args.epoch);
    let mut data = Vec::new();
    data.extend_from_slice(&anchor_ix_discriminator("initialize_vault"));
    args.serialize(&mut data).expect("borsh serialize");
    // Anchor's Option<Account> wire format: pass the program_id as the
    // account address when the option is None. This signals "no
    // account" without consuming a slot.
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new_readonly(protocol_config_pda, false),
            AccountMeta::new(vault_pda, false),
            AccountMeta::new_readonly(*program_id, false), // prior_vault = None
            AccountMeta::new_readonly(*governance_authority, true),
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(system_program::id(), false),
        ],
        data,
    }
}

/// Submit `instructions` as a single transaction signed by `signers`,
/// fetching a fresh blockhash. Returns the confirmed signature.
pub fn submit_tx(
    rpc: &RpcClient,
    payer: &Keypair,
    instructions: &[Instruction],
    extra_signers: &[&Keypair],
) -> Result<Signature> {
    let blockhash = rpc.get_latest_blockhash().context("get blockhash")?;
    let mut all_signers: Vec<&Keypair> = vec![payer];
    all_signers.extend_from_slice(extra_signers);
    let tx = Transaction::new_signed_with_payer(
        instructions,
        Some(&payer.pubkey()),
        &all_signers,
        blockhash,
    );
    let sig = rpc
        .send_and_confirm_transaction_with_spinner_and_commitment(&tx, CommitmentConfig::confirmed())
        .context("send and confirm tx")?;
    Ok(sig)
}

/// Read a Solana CLI keypair file (JSON array of 64 bytes).
pub fn load_keypair_from_file(path: &std::path::Path) -> Result<Keypair> {
    let json = std::fs::read_to_string(path)
        .with_context(|| format!("read keypair {}", path.display()))?;
    let bytes: Vec<u8> = serde_json::from_str(&json).context("parse keypair JSON array")?;
    if bytes.len() != 64 {
        return Err(anyhow!(
            "keypair file has {} bytes, expected 64",
            bytes.len()
        ));
    }
    Keypair::try_from(bytes.as_slice()).context("Keypair from bytes")
}

/// Hex-decode 32 bytes from a hex string (with or without `0x` prefix).
pub fn decode_32_hex(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim_start_matches("0x")).context("hex decode")?;
    if bytes.len() != 32 {
        return Err(anyhow!("expected 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Hex-decode 33 bytes (compressed secp256k1 pubkey).
pub fn decode_33_hex(s: &str) -> Result<[u8; 33]> {
    let bytes = hex::decode(s.trim_start_matches("0x")).context("hex decode")?;
    if bytes.len() != 33 {
        return Err(anyhow!("expected 33 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&bytes);
    Ok(out)
}
