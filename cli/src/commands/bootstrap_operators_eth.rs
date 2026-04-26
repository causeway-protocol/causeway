//! `causeway-demo bootstrap-operators-eth` — runs ETH DKG via cait-sith
//! in-process, writes per-operator share + secp256k1 identity files.
//!
//! Output layout under `--output-dir`:
//!
//!   public-key-eth.hex                    33-byte vault threshold pubkey
//!   eth-shares/operator-{i}.json          per-op KeygenOutput + metadata
//!   eth-identities/operator-{i}.key       32-byte raw secp256k1 secret
//!   roster-eth.json                       operator-index → eth address
//!
//! The Solana operator-set already includes Ed25519 identity pubkeys
//! (used for I4 attestations). For ETH, the on-chain
//! `vault.eth_operator_addresses` carries 20-byte Ethereum addresses
//! derived from these new secp256k1 secrets — these are what the
//! `secp256k1_program` precompile sysvar walk validates against.

use std::path::Path;

use anyhow::{Context, Result};
use cait_sith::{
    keygen,
    protocol::{run_protocol, Participant, Protocol},
    KeygenOutput,
};
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, Secp256k1, SecretKey};
use rand_core::OsRng;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

const N: u16 = 7;
const K: u16 = 5;

#[derive(Debug, Serialize, Deserialize)]
pub struct EthShareFile {
    pub participant_index: u16,
    pub private_share_hex: String,
    pub public_key_hex: String,
    pub asset: String,
    pub epoch: u32,
    pub k_sig: u8,
    pub n_op: u8,
    pub vault_pubkey_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EthRosterEntry {
    pub operator_index: u8,
    pub participant_index: u16,
    pub eth_address_hex: String, // lowercase 20-byte hex, no 0x prefix
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EthRoster {
    pub asset: String,
    pub epoch: u32,
    pub k_sig: u8,
    pub n_op: u8,
    pub vault_pubkey_hex: String,
    pub operators: Vec<EthRosterEntry>,
}

pub fn run(asset: &str, epoch: u32, output_dir: &Path) -> Result<()> {
    if asset != "Eth" {
        anyhow::bail!("only Eth supported here (got {asset})");
    }

    // ---- DKG via cait-sith run_protocol ----
    let participants: Vec<Participant> = (0..N).map(|i| Participant::from(i as u32)).collect();
    let protos: Vec<(Participant, Box<dyn Protocol<Output = KeygenOutput<Secp256k1>>>)> =
        participants
            .iter()
            .map(|&p| {
                let proto = keygen::<Secp256k1>(&participants, p, K as usize)?;
                Ok::<_, anyhow::Error>((
                    p,
                    Box::new(proto) as Box<dyn Protocol<Output = KeygenOutput<Secp256k1>>>,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
    let mut outputs: Vec<(Participant, KeygenOutput<Secp256k1>)> =
        run_protocol(protos).map_err(|e| anyhow::anyhow!("dkg: {e:?}"))?;
    // run_protocol returns outputs in protocol-execution order (the
    // first participant whose state went DONE comes first). We need a
    // stable mapping operator-{i} → participant-{i}, so sort by
    // participant id before assigning slots.
    outputs.sort_by_key(|(p, _)| u32::from(*p));
    let group_pk = outputs[0].1.public_key;
    let group_pk_compressed = encode_compressed(&group_pk);

    // ---- Write share files + identities ----
    let shares_dir = output_dir.join("eth-shares");
    let identities_dir = output_dir.join("eth-identities");
    std::fs::create_dir_all(&shares_dir)?;
    std::fs::create_dir_all(&identities_dir)?;

    std::fs::write(
        output_dir.join("public-key-eth.hex"),
        &group_pk_compressed,
    )?;

    let mut roster = EthRoster {
        asset: asset.to_string(),
        epoch,
        k_sig: K as u8,
        n_op: N as u8,
        vault_pubkey_hex: group_pk_compressed.clone(),
        operators: Vec::new(),
    };

    let mut rng = OsRng;
    for (op_idx, (participant, kp)) in outputs.iter().enumerate() {
        let participant_index = participant_to_u16(participant);

        // Per-operator secp256k1 identity (separate from FROST share).
        // Reused on every bootstrap if the file already exists, so
        // running this command twice doesn't rotate the operator-set
        // ETH addresses underneath an existing on-chain vault.
        let identity_path = identities_dir.join(format!("operator-{op_idx}.key"));
        let secret = if identity_path.exists() {
            let bytes = std::fs::read(&identity_path)?;
            if bytes.len() != 32 {
                anyhow::bail!("existing eth identity wrong length: {}", bytes.len());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            SecretKey::from_bytes(&arr.into()).context("invalid secp256k1 secret on disk")?
        } else {
            let mut arr = [0u8; 32];
            loop {
                rng.fill_bytes(&mut arr);
                if let Ok(sk) = SecretKey::from_bytes(&arr.into()) {
                    std::fs::write(&identity_path, &arr)?;
                    break sk;
                }
                // Vanishingly rare; rejection sampling for scalar < n.
            }
        };

        let identity_pubkey = secret.public_key();
        let eth_address = eth_address_from_pubkey(&identity_pubkey);

        let private_bytes: [u8; 32] = kp.private_share.to_bytes().into();
        let pk_compressed = encode_compressed(&kp.public_key);
        let share_file = EthShareFile {
            participant_index,
            private_share_hex: hex::encode(private_bytes),
            public_key_hex: pk_compressed,
            asset: asset.to_string(),
            epoch,
            k_sig: K as u8,
            n_op: N as u8,
            vault_pubkey_hex: group_pk_compressed.clone(),
        };
        let share_path = shares_dir.join(format!("operator-{op_idx}.json"));
        std::fs::write(&share_path, serde_json::to_string_pretty(&share_file)?)?;

        roster.operators.push(EthRosterEntry {
            operator_index: op_idx as u8,
            participant_index,
            eth_address_hex: hex::encode(eth_address),
        });
    }

    let roster_path = output_dir.join("roster-eth.json");
    std::fs::write(&roster_path, serde_json::to_string_pretty(&roster)?)?;

    println!("eth bootstrap complete:");
    println!("  vault pubkey:        {}", group_pk_compressed);
    println!("  shares written:      {}", shares_dir.display());
    println!("  identities written:  {}", identities_dir.display());
    println!("  roster:              {}", roster_path.display());
    println!();
    println!("operator eth addresses:");
    for entry in &roster.operators {
        println!(
            "  operator-{}: 0x{}",
            entry.operator_index, entry.eth_address_hex
        );
    }

    Ok(())
}

fn encode_compressed(p: &k256::AffinePoint) -> String {
    let encoded = p.to_encoded_point(true);
    hex::encode(encoded.as_bytes())
}

fn eth_address_from_pubkey(pk: &k256::PublicKey) -> [u8; 20] {
    let encoded = pk.to_encoded_point(false); // 0x04 || X || Y
    let xy = &encoded.as_bytes()[1..];
    let mut hasher = Keccak256::new();
    hasher.update(xy);
    let h = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..]);
    out
}

fn participant_to_u16(p: &Participant) -> u16 {
    // `Participant::bytes()` is little-endian over the underlying u32;
    // `u32::from_be_bytes` then would read those LE bytes in BE order
    // and silently zero out small ids — bug from M1.1 bringup.
    // The clean conversion is via `u32::from(p)`.
    u32::from(*p) as u16
}
