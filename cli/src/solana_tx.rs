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
use solana_sdk::sysvar;
use solana_sdk::system_program;
use solana_sdk::transaction::Transaction;

/// Solana built-in Ed25519 signature verification program.
pub fn ed25519_program_id() -> Pubkey {
    "Ed25519SigVerify111111111111111111111111111"
        .parse::<Pubkey>()
        .expect("hardcoded program id parses")
}

/// Causeway program ID (committed in `programs/causeway/keypair.json`).
pub const CAUSEWAY_PROGRAM_ID_BS58: &str = "F3yjcupHLtAkAVfdpY9NMdxn5efFD9ThiCWxVqrgin3w";

pub const PROTOCOL_CONFIG_SEED: &[u8] = b"causeway:protocol-config:v1";
pub const VAULT_SEED: &[u8] = b"causeway:vault:v1";
pub const TENANT_AUTHORITY_SEED: &[u8] = b"causeway:tenant-authority:v1";
pub const SIGNING_REQUEST_SEED: &[u8] = b"causeway:signing-request:v1";
pub const TENANT_REQUEST_SEED: &[u8] = b"tenant-demo:request:v1";

pub const TENANT_DEMO_PROGRAM_ID_BS58: &str = "6dZjhd4Avpcoa8XdUjzm3or9q11vKdJnDS3hKjFjm4Hi";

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

#[derive(Debug, Clone, BorshSerialize)]
pub struct InitiateEthSendArgs {
    pub request_id: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub derivation_path: Vec<Vec<u8>>,
    /// keccak256(rlp(eip1559_tx)) — the message the threshold quorum
    /// will sign. Becomes `signing_request.sighash_to_sign` on chain.
    pub msg_hash: [u8; 32],
    pub deadline_slot: u64,
}

/// Build the tenant-demo `initiate_eth_send` instruction. Same
/// account layout as `initiate_btc_send` but with asset_byte=0x01
/// (Eth) feeding into the tenant_authority PDA derivation, so the
/// resulting on-chain SigningRequest is asset-tagged ETH.
pub fn build_initiate_eth_send_ix(
    causeway_program_id: &Pubkey,
    tenant_program_id: &Pubkey,
    user: &Pubkey,
    vault: &Pubkey,
    args: &InitiateEthSendArgs,
) -> Instruction {
    let (tenant_authority, _) =
        find_tenant_authority(tenant_program_id, /* AssetId::Eth */ 1, &args.derivation_path_hash);
    let (signing_request, _) = find_signing_request(
        causeway_program_id,
        vault,
        &tenant_authority,
        &args.derivation_path_hash,
        &args.request_id,
    );
    let (tenant_request, _) = find_tenant_request(tenant_program_id, user, &args.request_id);

    let mut data = Vec::new();
    data.extend_from_slice(&anchor_ix_discriminator("initiate_eth_send"));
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

#[derive(Debug, Clone, BorshSerialize)]
pub struct InitiateZecSendArgs {
    pub request_id: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub derivation_path: Vec<Vec<u8>>,
    /// 32-byte ZIP-244 v5 transparent sighash. Becomes
    /// `signing_request.sighash_to_sign` on chain.
    pub sighash_to_sign: [u8; 32],
    pub deadline_slot: u64,
}

/// Build the tenant-demo `initiate_zec_send` instruction. Same
/// account layout as `initiate_eth_send` but with asset_byte=0x02
/// (ZecT) feeding into the tenant_authority PDA derivation, so the
/// resulting on-chain SigningRequest is asset-tagged ZEC-T.
pub fn build_initiate_zec_send_ix(
    causeway_program_id: &Pubkey,
    tenant_program_id: &Pubkey,
    user: &Pubkey,
    vault: &Pubkey,
    args: &InitiateZecSendArgs,
) -> Instruction {
    let (tenant_authority, _) = find_tenant_authority(
        tenant_program_id,
        /* AssetId::ZecT */ 2,
        &args.derivation_path_hash,
    );
    let (signing_request, _) = find_signing_request(
        causeway_program_id,
        vault,
        &tenant_authority,
        &args.derivation_path_hash,
        &args.request_id,
    );
    let (tenant_request, _) = find_tenant_request(tenant_program_id, user, &args.request_id);

    let mut data = Vec::new();
    data.extend_from_slice(&anchor_ix_discriminator("initiate_zec_send"));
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

#[derive(Debug, Clone, BorshSerialize)]
pub struct InitiateSaplingSendArgs {
    pub request_id: [u8; 32],
    pub derivation_path_hash: [u8; 32],
    pub derivation_path: Vec<Vec<u8>>,
    /// 32-byte ZIP-244 v5 shielded sighash from the coordinator's
    /// PrepareSaplingSpend phase.
    pub sighash_to_sign: [u8; 32],
    pub deadline_slot: u64,
}

/// Build the tenant-demo `initiate_sapling_send` instruction. Same
/// account layout as the other initiate_* verbs but with
/// asset_byte=0x03 (Sapling) feeding the tenant_authority PDA
/// derivation, so the on-chain SigningRequest is asset-tagged
/// Sapling.
pub fn build_initiate_sapling_send_ix(
    causeway_program_id: &Pubkey,
    tenant_program_id: &Pubkey,
    user: &Pubkey,
    vault: &Pubkey,
    args: &InitiateSaplingSendArgs,
) -> Instruction {
    let (tenant_authority, _) = find_tenant_authority(
        tenant_program_id,
        /* AssetId::Sapling */ 3,
        &args.derivation_path_hash,
    );
    let (signing_request, _) = find_signing_request(
        causeway_program_id,
        vault,
        &tenant_authority,
        &args.derivation_path_hash,
        &args.request_id,
    );
    let (tenant_request, _) = find_tenant_request(tenant_program_id, user, &args.request_id);
    let mut data = Vec::new();
    data.extend_from_slice(&anchor_ix_discriminator("initiate_sapling_send"));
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

/// Solana built-in secp256k1_program (ECDSA verify) — id encoded as
/// the bs58 string in `solana_sdk::secp256k1_program::ID`.
pub fn secp256k1_program_id() -> Pubkey {
    solana_sdk::secp256k1_program::id()
}

/// Build one secp256k1_program verification instruction.
///
/// Layout (matches Solana's reference
/// `new_secp256k1_instruction_with_signature` and the on-chain
/// precompile `verify` parser):
///
///   byte 0:    num_signatures (u8) = 1
///   bytes 1..12: SecpSignatureOffsets (11 bytes)
///       signature_offset             u16 LE
///       signature_instruction_index  u8   (= tx_index of THIS ix)
///       eth_address_offset           u16 LE
///       eth_address_instruction_index u8  (= tx_index of THIS ix)
///       message_data_offset          u16 LE
///       message_data_size            u16 LE
///       message_instruction_index    u8   (= tx_index of THIS ix)
///   bytes 12.. : payload — `eth_address (20) | sig (64) | v (1) | message (N)`
///
/// The precompile keccak256-hashes `message` before verifying ECDSA,
/// so the caller passes a 32-byte digest as `message` and the
/// signature must be over `keccak256(message)`.
///
/// `tx_index` MUST be the position this Instruction will occupy in
/// the assembled transaction. The Solana runtime rejects `u8::MAX`
/// as out-of-bounds, so the previous "same instruction" sentinel
/// pattern (used by Ed25519) does NOT work for secp256k1.
pub fn build_secp256k1_verify_ix(
    eth_address: &[u8; 20],
    signature: &[u8; 64],
    recovery_id: u8,
    message: &[u8],
    tx_index: u8,
) -> Instruction {
    const HEADER_LEN: usize = 1;
    const OFFSETS_LEN: usize = 11;
    const ADDR_LEN: usize = 20;
    const SIG_LEN: usize = 64;
    const RECID_LEN: usize = 1;

    let mut data =
        Vec::with_capacity(HEADER_LEN + OFFSETS_LEN + ADDR_LEN + SIG_LEN + RECID_LEN + message.len());
    data.push(1u8); // num_signatures

    // Reference layout: address first, then sig+v, then message.
    let eth_address_offset = (HEADER_LEN + OFFSETS_LEN) as u16;
    let signature_offset = eth_address_offset + ADDR_LEN as u16;
    // recovery_id sits in `signature_instruction[sig_offset+64]`, so
    // `message` follows the recovery_id byte.
    let message_offset = signature_offset + SIG_LEN as u16 + RECID_LEN as u16;

    data.extend_from_slice(&signature_offset.to_le_bytes());
    data.push(tx_index);
    data.extend_from_slice(&eth_address_offset.to_le_bytes());
    data.push(tx_index);
    data.extend_from_slice(&message_offset.to_le_bytes());
    data.extend_from_slice(&(message.len() as u16).to_le_bytes());
    data.push(tx_index);

    data.extend_from_slice(eth_address);
    data.extend_from_slice(signature);
    data.push(recovery_id);
    data.extend_from_slice(message);

    Instruction {
        program_id: secp256k1_program_id(),
        accounts: vec![],
        data,
    }
}

#[cfg(test)]
mod secp_size_tests {
    use super::*;

    #[test]
    fn secp256k1_verify_ix_size_for_32byte_message_is_129() {
        // 1 header + 11 offsets + 20 addr + 64 sig + 1 recovery_id +
        // 32 message = 129 bytes. If this layout changes, the 5-of-7
        // transaction size budget needs revisiting because we ship
        // k_sig of these alongside the complete_signing ix.
        let addr = [0u8; 20];
        let sig = [0u8; 64];
        let msg = [0u8; 32];
        let ix = build_secp256k1_verify_ix(&addr, &sig, 0, &msg, 0);
        assert_eq!(ix.data.len(), 129);
    }

    #[test]
    fn secp256k1_verify_ix_offsets_layout_is_runtime_compatible() {
        let addr = [0xAAu8; 20];
        let sig = [0xBBu8; 64];
        let msg = [0xCCu8; 32];
        let recid = 1u8;
        let tx_index = 3u8;
        let ix = build_secp256k1_verify_ix(&addr, &sig, recid, &msg, tx_index);
        assert_eq!(ix.data[0], 1u8, "num_signatures");
        let off = &ix.data[1..12];
        let signature_offset = u16::from_le_bytes([off[0], off[1]]);
        // eth_address (20) sits first at offset 12, signature (64) at 12+20=32.
        assert_eq!(signature_offset, 32);
        assert_eq!(off[2], tx_index, "signature_instruction_index = tx_index");
        let eth_address_offset = u16::from_le_bytes([off[3], off[4]]);
        assert_eq!(eth_address_offset, 12);
        assert_eq!(off[5], tx_index, "eth_address_instruction_index = tx_index");
        let message_offset = u16::from_le_bytes([off[6], off[7]]);
        // message comes after sig (64) + recovery_id (1).
        assert_eq!(message_offset, 32 + 64 + 1);
        let message_size = u16::from_le_bytes([off[8], off[9]]);
        assert_eq!(message_size, 32);
        assert_eq!(off[10], tx_index, "message_instruction_index = tx_index");

        assert_eq!(&ix.data[12..32], &addr);
        assert_eq!(&ix.data[32..96], &sig);
        assert_eq!(ix.data[96], recid, "recovery_id byte at sig_end");
        assert_eq!(&ix.data[97..129], &msg);
    }
}

/// Build one Ed25519Program verification instruction. Layout matches
/// the Solana runtime's expectations and the on-chain
/// `parse_ed25519_instruction` (16-byte header+offsets, then pubkey,
/// signature, message). The CLI emits k_sig of these immediately
/// before `complete_signing`.
pub fn build_ed25519_verify_ix(
    pubkey: &[u8; 32],
    signature: &[u8; 64],
    message: &[u8],
) -> Instruction {
    const SAME_INSTRUCTION: u16 = u16::MAX;
    const HEADER_LEN: usize = 2;
    const OFFSETS_LEN: usize = 14;
    const PUBKEY_LEN: usize = 32;
    const SIGNATURE_LEN: usize = 64;

    let mut data =
        Vec::with_capacity(HEADER_LEN + OFFSETS_LEN + PUBKEY_LEN + SIGNATURE_LEN + message.len());
    data.push(1);
    data.push(0);

    let pubkey_offset = (HEADER_LEN + OFFSETS_LEN) as u16;
    let signature_offset = pubkey_offset + PUBKEY_LEN as u16;
    let message_offset = signature_offset + SIGNATURE_LEN as u16;
    data.extend_from_slice(&signature_offset.to_le_bytes());
    data.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&pubkey_offset.to_le_bytes());
    data.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&message_offset.to_le_bytes());
    data.extend_from_slice(&(message.len() as u16).to_le_bytes());
    data.extend_from_slice(&SAME_INSTRUCTION.to_le_bytes());

    data.extend_from_slice(pubkey);
    data.extend_from_slice(signature);
    data.extend_from_slice(message);

    Instruction {
        program_id: ed25519_program_id(),
        accounts: vec![],
        data,
    }
}

/// Compute canonical I4 payload_hash. Mirrors
/// `causeway::derivation_path::compute_payload_hash` byte-for-byte;
/// callers use it both for cross-checking the operator's attestations
/// and for sanity-asserting the value the on-chain program will derive.
pub fn compute_payload_hash(
    signing_request_pda: &[u8; 32],
    vault: &[u8; 32],
    tenant: &[u8; 32],
    derivation_path_hash: &[u8; 32],
    sighash_kind: u8,
    sighash_to_sign: &[u8; 32],
    signature_format: u8,
    attempt_index: u8,
    participating: &[bool; 7],
    round_id: &[u8; 32],
    is_rotation_drain: bool,
    destination_address_hash: &[u8; 32],
    signature_blob: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"causeway:complete:v1");
    hasher.update(signing_request_pda);
    hasher.update(vault);
    hasher.update(tenant);
    hasher.update(derivation_path_hash);
    hasher.update([sighash_kind]);
    hasher.update(sighash_to_sign);
    hasher.update([signature_format]);
    hasher.update([attempt_index]);
    hasher.update([participating_byte(participating)]);
    hasher.update(round_id);
    hasher.update([is_rotation_drain as u8]);
    hasher.update(destination_address_hash);
    hasher.update(signature_blob);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Canonical round_id formula. Matches
/// `causeway::derivation_path::compute_round_id`.
pub fn compute_round_id(
    signing_request_pda: &[u8; 32],
    attempt_index: u8,
    participating: &[bool; 7],
    sighash_to_sign: &[u8; 32],
    derivation_path_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"causeway:round:v1");
    hasher.update(signing_request_pda);
    hasher.update([attempt_index]);
    hasher.update([participating_byte(participating)]);
    hasher.update(sighash_to_sign);
    hasher.update(derivation_path_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

pub fn participating_byte(bits: &[bool; 7]) -> u8 {
    let mut byte = 0u8;
    for (i, &b) in bits.iter().enumerate() {
        if b {
            byte |= 1 << i;
        }
    }
    byte
}

#[derive(Debug, Clone, BorshSerialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum SignatureFormatBorsh {
    /// 64-byte BIP-340 Schnorr (BTC Taproot key-spend).
    Schnorr64 = 0,
    /// DER-encoded ECDSA, 70-72 bytes (ZEC-T or other DER consumers).
    EcdsaDer = 1,
    /// 65-byte recoverable ECDSA `r || s || v` (ETH).
    EcdsaRecoverable65 = 2,
    /// 64-byte FROST-RedJubjub spend-auth (Sapling).
    RedJubjub64 = 3,
    /// 64-byte FROST-RedPallas spend-auth (Orchard).
    RedPallas64 = 4,
}

#[derive(Debug, Clone, BorshSerialize)]
pub struct CompleteSigningArgs {
    pub participating_operators: [bool; 7],
    pub attempt_index: u8,
    pub round_id: [u8; 32],
    pub signature_format: SignatureFormatBorsh,
    pub signature_blob: [u8; 80],
    pub signature_len: u8,
}

/// Build the on-chain `complete_signing` Anchor instruction. Caller
/// MUST place exactly `k_sig` Ed25519 verification instructions
/// immediately preceding it in the transaction; the on-chain handler
/// walks positions n-k_sig..n-1 of the instructions sysvar to find
/// them.
pub fn build_complete_signing_ix(
    causeway_program_id: &Pubkey,
    signing_request_pda: &Pubkey,
    vault_pda: &Pubkey,
    args: &CompleteSigningArgs,
) -> Instruction {
    let mut data = Vec::with_capacity(8 + 1 + 1 + 32 + 1 + 80 + 1 + 7 * 65);
    data.extend_from_slice(&anchor_ix_discriminator("complete_signing"));
    args.serialize(&mut data).expect("borsh serialize");
    Instruction {
        program_id: *causeway_program_id,
        accounts: vec![
            AccountMeta::new(*signing_request_pda, false),
            AccountMeta::new_readonly(*vault_pda, false),
            AccountMeta::new_readonly(sysvar::instructions::id(), false),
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
