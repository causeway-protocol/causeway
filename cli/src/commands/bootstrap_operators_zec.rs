//! `causeway-demo bootstrap-operators-zec` — runs ZEC-T DKG via cait-sith
//! in-process, writes per-operator share + secp256k1 identity files.
//!
//! Output layout under `--output-dir`:
//!
//!   public-key-zec.hex                    33-byte vault threshold pubkey
//!   zec-shares/operator-{i}.json          per-op KeygenOutput + metadata
//!   zec-identities/operator-{i}.key       32-byte raw secp256k1 secret
//!   roster-zec.json                       operator-index → secp256k1 identity address
//!
//! Same crypto as ETH (cait-sith ECDSA over secp256k1) but kept in
//! distinct files so the asset's keys can rotate independently. The
//! per-operator "address" stored in the roster is the keccak-derived
//! 20-byte hash of the operator's secp256k1 identity public key — same
//! shape ETH uses for the secp256k1 precompile sysvar walk. ZEC reuses
//! that exact attestation path, so the on-chain check looks for the
//! same 20-byte identifier.

use std::path::Path;

use anyhow::{Context, Result};
use cait_sith::{
    keygen,
    protocol::{run_protocol, Participant, Protocol},
    KeygenOutput,
};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{Secp256k1, SecretKey};
use rand_core::OsRng;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

const N: u16 = 7;
const K: u16 = 5;

#[derive(Debug, Serialize, Deserialize)]
pub struct ZecShareFile {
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
pub struct ZecRosterEntry {
    pub operator_index: u8,
    pub participant_index: u16,
    /// 20-byte hash of the operator's secp256k1 identity pubkey
    /// (keccak256(uncompressed_pubkey)[12..]). Same shape ETH uses;
    /// the on-chain precompile sysvar walk for ZEC reuses ETH's
    /// `vault.eth_operator_address(i)` accessor.
    pub identity_address_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ZecRoster {
    pub asset: String,
    pub epoch: u32,
    pub k_sig: u8,
    pub n_op: u8,
    pub vault_pubkey_hex: String,
    pub operators: Vec<ZecRosterEntry>,
}

pub fn run(asset: &str, epoch: u32, output_dir: &Path) -> Result<()> {
    if asset != "ZecT" {
        anyhow::bail!("only ZecT supported here (got {asset})");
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
    // Same fix as M1.1 ETH bootstrap: run_protocol returns outputs in
    // protocol-execution order. Sort by participant id so operator-{i}
    // gets participant {i}'s share — without this, the slot ↔ index
    // mapping is non-deterministic and the coordinator's bitmask
    // selection would point at the wrong shares.
    outputs.sort_by_key(|(p, _)| u32::from(*p));
    let group_pk = outputs[0].1.public_key;
    let group_pk_compressed = encode_compressed(&group_pk);

    // ---- Write share files + identities ----
    let shares_dir = output_dir.join("zec-shares");
    let identities_dir = output_dir.join("zec-identities");
    std::fs::create_dir_all(&shares_dir)?;
    std::fs::create_dir_all(&identities_dir)?;

    std::fs::write(
        output_dir.join("public-key-zec.hex"),
        &group_pk_compressed,
    )?;

    let mut roster = ZecRoster {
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

        // Per-operator secp256k1 identity. Idempotent: reused on
        // every bootstrap if the file already exists, so re-running
        // doesn't rotate the operator-set addresses out from under an
        // existing on-chain vault.
        let identity_path = identities_dir.join(format!("operator-{op_idx}.key"));
        let secret = if identity_path.exists() {
            let bytes = std::fs::read(&identity_path)?;
            if bytes.len() != 32 {
                anyhow::bail!("existing zec identity wrong length: {}", bytes.len());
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
            }
        };

        let identity_pubkey = secret.public_key();
        let identity_address = identity_address_from_pubkey(&identity_pubkey);

        let private_bytes: [u8; 32] = kp.private_share.to_bytes().into();
        let pk_compressed = encode_compressed(&kp.public_key);
        let share_file = ZecShareFile {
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

        roster.operators.push(ZecRosterEntry {
            operator_index: op_idx as u8,
            participant_index,
            identity_address_hex: hex::encode(identity_address),
        });
    }

    let roster_path = output_dir.join("roster-zec.json");
    std::fs::write(&roster_path, serde_json::to_string_pretty(&roster)?)?;

    println!("zec bootstrap complete:");
    println!("  vault pubkey:        {}", group_pk_compressed);
    println!("  shares written:      {}", shares_dir.display());
    println!("  identities written:  {}", identities_dir.display());
    println!("  roster:              {}", roster_path.display());
    println!();
    println!("operator identity addresses (20-byte keccak hash, same shape as ETH precompile path):");
    for entry in &roster.operators {
        println!(
            "  operator-{}: 0x{}",
            entry.operator_index, entry.identity_address_hex
        );
    }

    Ok(())
}

fn encode_compressed(p: &k256::AffinePoint) -> String {
    let encoded = p.to_encoded_point(true);
    hex::encode(encoded.as_bytes())
}

fn identity_address_from_pubkey(pk: &k256::PublicKey) -> [u8; 20] {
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
    // Same fix as M1.1 ETH bootstrap: cait-sith's `Participant::bytes()`
    // is little-endian; using `from_be_bytes` would silently zero
    // small ids and assign all operators participant 0. Use the
    // `u32::from(*p)` round-trip instead.
    u32::from(*p) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn tmpdir(suffix: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("causeway-zec-bootstrap-{suffix}-{nanos}"));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// Cheap (DKG ~1s on a laptop): runs the actual bootstrap and
    /// asserts the file layout + per-operator participant index
    /// uniqueness. Catches the `participant_to_u16` regression class
    /// from M1.1 — if all operators ended up with index 0 again, the
    /// `BTreeSet` would have len 1 instead of 7.
    #[test]
    fn bootstrap_writes_seven_distinct_shares() {
        let dir = tmpdir("seven-distinct");
        run("ZecT", 1, &dir).expect("bootstrap");

        let pk_file = dir.join("public-key-zec.hex");
        assert!(pk_file.exists());
        let pk = std::fs::read_to_string(&pk_file).unwrap();
        let pk_bytes = hex::decode(pk.trim()).unwrap();
        assert_eq!(pk_bytes.len(), 33);
        assert!(
            pk_bytes[0] == 0x02 || pk_bytes[0] == 0x03,
            "compressed prefix {:#x}", pk_bytes[0]
        );

        let mut indices = BTreeSet::new();
        let mut shares = BTreeSet::new();
        for i in 0..7 {
            let share_path = dir.join("zec-shares").join(format!("operator-{i}.json"));
            assert!(share_path.exists(), "missing operator-{i}.json");
            let raw = std::fs::read_to_string(&share_path).unwrap();
            let s: ZecShareFile = serde_json::from_str(&raw).unwrap();
            assert_eq!(s.asset, "ZecT");
            assert_eq!(s.k_sig, 5);
            assert_eq!(s.n_op, 7);
            assert_eq!(s.vault_pubkey_hex, pk.trim());
            // Each operator-{i} should map to participant {i} after the
            // sort-by-participant fix.
            assert_eq!(s.participant_index as u32, i, "operator-{i} expected participant {i}, got {}", s.participant_index);
            indices.insert(s.participant_index);
            shares.insert(s.private_share_hex.clone());
        }
        assert_eq!(indices.len(), 7, "all 7 participant indices distinct");
        assert_eq!(shares.len(), 7, "all 7 private shares distinct");

        let roster_path = dir.join("roster-zec.json");
        let roster_raw = std::fs::read_to_string(&roster_path).unwrap();
        let roster: ZecRoster = serde_json::from_str(&roster_raw).unwrap();
        assert_eq!(roster.operators.len(), 7);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Idempotency: re-running bootstrap with the same identities dir
    /// must reuse the existing identity keys (same operator
    /// addresses), but produce a NEW threshold pubkey (DKG uses
    /// fresh randomness each run). Mirrors the M1.1 ETH semantics
    /// that prevented "re-bootstrap accidentally rotates the
    /// operator-set ETH addresses out from under an existing vault".
    #[test]
    fn rebootstrap_reuses_identities() {
        let dir = tmpdir("rebootstrap");
        run("ZecT", 1, &dir).expect("first");
        let id0_first = std::fs::read(dir.join("zec-identities/operator-0.key")).unwrap();

        run("ZecT", 1, &dir).expect("second");
        let id0_second = std::fs::read(dir.join("zec-identities/operator-0.key")).unwrap();
        assert_eq!(id0_first, id0_second, "operator-0 identity must be idempotent");

        std::fs::remove_dir_all(&dir).ok();
    }
}

