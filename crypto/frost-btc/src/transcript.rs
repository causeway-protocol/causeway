//! DKG ceremony transcript (spec §5.2, §6.4 — recorded for audit even in
//! Path A; consumed by `register_derived_key` in Path B/C).
//!
//! The transcript captures every public output of a 5-party DKG:
//!   * the participant identifiers and their long-term identity pubkeys,
//!   * the round-1 commitments (one per participant),
//!   * the resulting shared `verifying_key` (the threshold public key),
//!   * a deterministic `dkg_transcript_hash` that operators and the
//!     coordinator agree on for replay/audit.
//!
//! The transcript is serialised as canonical JSON. The hash is SHA-256
//! over the canonical JSON bytes — `serde_json` with `to_vec` produces
//! deterministic output as long as we use ordered structs (which we do).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Stable wire version. Bumped if the transcript layout changes; old
/// transcripts must remain re-hashable.
pub const TRANSCRIPT_VERSION: &str = "causeway-frost-btc-dkg/v1";

/// Round-1 broadcast from one participant. The bytes are the
/// `frost-secp256k1-tr` round-1 package serialised via the library's
/// `serialize` method.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Round1CommitmentRecord {
    pub participant_index: u16,
    pub commitment_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParticipantRecord {
    pub participant_index: u16,
    pub identity_pubkey_hex: String,
}

/// The full ceremony transcript.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DkgTranscript {
    pub version: String,
    pub asset: String,
    pub epoch: u32,
    pub k_sig: u8,
    pub n_op: u8,
    pub participants: Vec<ParticipantRecord>,
    pub round1_commitments: Vec<Round1CommitmentRecord>,
    pub verifying_key_hex: String,
    pub completed_at: i64,
}

impl DkgTranscript {
    /// Canonical bytes used as input to the transcript hash and as the
    /// on-disk `dkg-transcript.json`. Sorted-key serde_json keeps the
    /// output stable across runs.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        // serde_json::to_vec keeps key order from the struct definition,
        // which is what we want — the struct is the spec.
        serde_json::to_vec(self).expect("transcript serialises")
    }

    /// SHA-256 of the canonical bytes. Consumed by `register_derived_key`
    /// in Path B/C and by the coordinator's audit log in Path A.
    pub fn dkg_transcript_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.canonical_bytes());
        let out = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        bytes
    }

    /// SHA-256 over the concatenation of round-1 commitment bytes in
    /// participant-index ascending order. This is the value that operators
    /// gossip to detect a forked DKG.
    pub fn operator_dkg_commitments_hash(&self) -> [u8; 32] {
        let mut sorted = self.round1_commitments.clone();
        sorted.sort_by_key(|r| r.participant_index);
        let mut hasher = Sha256::new();
        for record in &sorted {
            hasher.update(record.commitment_bytes.as_slice());
        }
        let out = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DkgTranscript {
        DkgTranscript {
            version: TRANSCRIPT_VERSION.to_string(),
            asset: "Btc".to_string(),
            epoch: 1,
            k_sig: 3,
            n_op: 5,
            participants: (0..5)
                .map(|i| ParticipantRecord {
                    participant_index: i,
                    identity_pubkey_hex: format!("{:064x}", i as u64),
                })
                .collect(),
            round1_commitments: (0..5)
                .map(|i| Round1CommitmentRecord {
                    participant_index: i,
                    commitment_bytes: vec![i as u8; 33],
                })
                .collect(),
            verifying_key_hex: "02".to_string() + &"00".repeat(32),
            completed_at: 1_700_000_000,
        }
    }

    #[test]
    fn canonical_bytes_round_trip() {
        let t = sample();
        let bytes = t.canonical_bytes();
        let parsed: DkgTranscript = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(t, parsed);
    }

    #[test]
    fn transcript_hash_is_deterministic() {
        let t1 = sample();
        let t2 = sample();
        assert_eq!(t1.dkg_transcript_hash(), t2.dkg_transcript_hash());
    }

    #[test]
    fn transcript_hash_is_input_sensitive() {
        let mut t = sample();
        let h1 = t.dkg_transcript_hash();
        t.epoch = 2;
        let h2 = t.dkg_transcript_hash();
        assert_ne!(h1, h2);
    }

    #[test]
    fn commitments_hash_ignores_input_order() {
        let mut t = sample();
        let h1 = t.operator_dkg_commitments_hash();
        t.round1_commitments.reverse();
        let h2 = t.operator_dkg_commitments_hash();
        assert_eq!(h1, h2, "hash must sort by participant_index before hashing");
    }
}
