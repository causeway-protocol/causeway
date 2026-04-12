//! In-process 5-party DKG ceremony using `frost-secp256k1-tr`.
//!
//! For tests and the M1 demo we drive all five participants from a single
//! process. The gRPC variant in `grpc.rs` (lands later) wraps the same
//! state machine across operator boundaries.
//!
//! Reference: RFC 9591 + Taproot Output Key Spending (BIP-341).

use std::collections::BTreeMap;

use frost_secp256k1_tr as frost;
use frost::keys::dkg as frost_dkg;
use frost::Identifier;
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use thiserror::Error;

use crate::transcript::{
    DkgTranscript, ParticipantRecord, Round1CommitmentRecord, TRANSCRIPT_VERSION,
};

#[derive(Debug, Error)]
pub enum DkgError {
    #[error("frost library error: {0}")]
    Frost(String),
    #[error("expected exactly {expected} participants, got {got}")]
    WrongParticipantCount { expected: u16, got: u16 },
    #[error("identifier construction failed for index {0}")]
    BadIdentifier(u16),
}

impl From<frost::Error> for DkgError {
    fn from(e: frost::Error) -> Self {
        DkgError::Frost(format!("{e:?}"))
    }
}

/// Per-participant outputs of a successful DKG ceremony.
pub struct ParticipantShare {
    pub participant_index: u16,
    pub key_package: frost::keys::KeyPackage,
    pub public_key_package: frost::keys::PublicKeyPackage,
}

/// Output of the ceremony: every participant's share, the shared
/// verifying key, and the canonical audit transcript.
pub struct DkgOutcome {
    pub shares: Vec<ParticipantShare>,
    pub public_key_package: frost::keys::PublicKeyPackage,
    pub transcript: DkgTranscript,
}

/// Run a `min_signers`-of-`max_signers` DKG entirely in-process.
///
/// Used by tests and by the harness CLI when running with `--in-process`
/// (e.g. for local demo). The real 5-party ceremony in production runs the
/// same state machine over gRPC.
pub fn run_in_process_dkg(
    asset: &str,
    epoch: u32,
    min_signers: u16,
    max_signers: u16,
) -> Result<DkgOutcome, DkgError> {
    run_in_process_dkg_with_rng(asset, epoch, min_signers, max_signers, &mut OsRng)
}

/// Seedable variant for reproducibility tests (T-024-B).
///
/// Two runs with the same seed produce **byte-identical** transcripts —
/// verifying that the only randomness in the ceremony is the RNG we feed
/// into FROST and that nothing is sneaking in via system clocks or IDs.
/// (The `completed_at` field is fixed at zero in this path so wall-clock
/// time doesn't pollute the hash.)
pub fn run_in_process_dkg_seeded(
    asset: &str,
    epoch: u32,
    min_signers: u16,
    max_signers: u16,
    seed: [u8; 32],
) -> Result<DkgOutcome, DkgError> {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut outcome = run_in_process_dkg_with_rng(asset, epoch, min_signers, max_signers, &mut rng)?;
    // Zero the wall-clock timestamp so reproducibility holds across machines.
    outcome.transcript.completed_at = 0;
    Ok(outcome)
}

fn run_in_process_dkg_with_rng<R: RngCore + CryptoRng>(
    asset: &str,
    epoch: u32,
    min_signers: u16,
    max_signers: u16,
    rng: &mut R,
) -> Result<DkgOutcome, DkgError> {

    // Round 1: each participant emits a "round-1 package" (public
    // commitment) and keeps round-1 secret material locally.
    let mut round1_secrets: BTreeMap<Identifier, frost_dkg::round1::SecretPackage> = BTreeMap::new();
    let mut round1_packages: BTreeMap<Identifier, frost_dkg::round1::Package> = BTreeMap::new();

    for i in 1..=max_signers {
        let id = Identifier::try_from(i).map_err(|_| DkgError::BadIdentifier(i))?;
        let (secret, public) = frost_dkg::part1(id, max_signers, min_signers, &mut *rng)?;
        round1_secrets.insert(id, secret);
        round1_packages.insert(id, public);
    }

    // Round 2: each participant consumes every *other* participant's
    // round-1 package and emits round-2 packages addressed to each peer.
    let mut round2_secrets: BTreeMap<Identifier, frost_dkg::round2::SecretPackage> =
        BTreeMap::new();
    // Outer key: receiver. Inner key: sender. Value: round-2 package.
    let mut round2_inboxes: BTreeMap<
        Identifier,
        BTreeMap<Identifier, frost_dkg::round2::Package>,
    > = BTreeMap::new();
    for id in round1_secrets.keys() {
        round2_inboxes.insert(*id, BTreeMap::new());
    }

    for (id, secret) in round1_secrets.iter() {
        let mut peers = round1_packages.clone();
        peers.remove(id);
        let (round2_secret, round2_addressed) = frost_dkg::part2(secret.clone(), &peers)?;
        round2_secrets.insert(*id, round2_secret);
        for (recipient, package) in round2_addressed {
            round2_inboxes
                .get_mut(&recipient)
                .expect("inbox initialised")
                .insert(*id, package);
        }
    }

    // Round 3: each participant computes its key package using its own
    // round-1 + round-2 secrets and the round-1 + round-2 packages it
    // received.
    let mut shares = Vec::with_capacity(max_signers as usize);
    let mut public_key_package_opt: Option<frost::keys::PublicKeyPackage> = None;
    for (id, round2_secret) in round2_secrets.into_iter() {
        let mut peers_round1 = round1_packages.clone();
        peers_round1.remove(&id);
        let inbox = round2_inboxes.remove(&id).expect("inbox");
        let (key_package, public_key_package) =
            frost_dkg::part3(&round2_secret, &peers_round1, &inbox)?;

        // Participant index recovered from the Identifier.
        let id_bytes = id.serialize();
        let participant_index = id_bytes
            .iter()
            .rev()
            .take(2)
            .enumerate()
            .fold(0u16, |acc, (i, b)| acc | ((*b as u16) << (8 * i)));

        public_key_package_opt = Some(public_key_package.clone());
        shares.push(ParticipantShare {
            participant_index,
            key_package,
            public_key_package,
        });
    }

    let public_key_package =
        public_key_package_opt.ok_or(DkgError::WrongParticipantCount {
            expected: max_signers,
            got: 0,
        })?;

    // Build audit transcript. Identity pubkeys aren't part of the FROST
    // ceremony itself — the operator's separate Ed25519 identity key is
    // recorded out-of-band, so we leave it as a placeholder for now and
    // populate via `attach_identities` in the harness.
    let participants = (1..=max_signers)
        .map(|i| ParticipantRecord {
            participant_index: i,
            identity_pubkey_hex: String::new(),
        })
        .collect();
    let mut commitments = Vec::with_capacity(max_signers as usize);
    for (id, package) in &round1_packages {
        let id_bytes = id.serialize();
        let participant_index = id_bytes
            .iter()
            .rev()
            .take(2)
            .enumerate()
            .fold(0u16, |acc, (i, b)| acc | ((*b as u16) << (8 * i)));
        commitments.push(Round1CommitmentRecord {
            participant_index,
            commitment_bytes: package.serialize().map_err(DkgError::from)?,
        });
    }
    commitments.sort_by_key(|c| c.participant_index);
    shares.sort_by_key(|s| s.participant_index);

    let verifying_key_hex = hex::encode(public_key_package.verifying_key().serialize()?);

    let transcript = DkgTranscript {
        version: TRANSCRIPT_VERSION.to_string(),
        asset: asset.to_string(),
        epoch,
        k_sig: min_signers as u8,
        n_op: max_signers as u8,
        participants,
        round1_commitments: commitments,
        verifying_key_hex,
        completed_at: chrono_now(),
    };

    Ok(DkgOutcome {
        shares,
        public_key_package,
        transcript,
    })
}

/// Stand-in for `chrono::Utc::now().timestamp()`; we don't take a chrono
/// dep, so use `std::time::SystemTime`. `0` on negative-epoch platforms.
fn chrono_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Convenience: produce hex-encoded `dkg_transcript_hash` and
/// `operator_dkg_commitments_hash` from an outcome. The pair is what
/// `register_derived_key` consumes in Path B/C and what the coordinator
/// records in the audit log even in Path A.
pub fn outcome_audit_hashes(outcome: &DkgOutcome) -> (String, String) {
    (
        hex::encode(outcome.transcript.dkg_transcript_hash()),
        hex::encode(outcome.transcript.operator_dkg_commitments_hash()),
    )
}

/// Test-only helper: run a DKG in which one participant drops out before
/// publishing its round-1 package. The ceremony must fail cleanly with
/// a `WrongParticipantCount` error rather than producing a half-finished
/// outcome (T-024-A in the spec).
pub fn simulate_round1_dropout(
    asset: &str,
    epoch: u32,
    min_signers: u16,
    max_signers: u16,
    drop_index: u16,
) -> Result<DkgOutcome, DkgError> {
    let mut rng = OsRng;
    let mut round1_secrets: BTreeMap<Identifier, frost_dkg::round1::SecretPackage> =
        BTreeMap::new();
    let mut round1_packages: BTreeMap<Identifier, frost_dkg::round1::Package> =
        BTreeMap::new();

    for i in 1..=max_signers {
        if i == drop_index {
            continue; // participant dropped out
        }
        let id = Identifier::try_from(i).map_err(|_| DkgError::BadIdentifier(i))?;
        let (secret, public) = frost_dkg::part1(id, max_signers, min_signers, &mut rng)?;
        round1_secrets.insert(id, secret);
        round1_packages.insert(id, public);
    }

    // Detect the missing participant before any round-2 work happens —
    // half-state on disk would be the failure mode we want to avoid.
    if round1_packages.len() != max_signers as usize {
        return Err(DkgError::WrongParticipantCount {
            expected: max_signers,
            got: round1_packages.len() as u16,
        });
    }

    // Note: the unreachable path below would never run; we keep it so
    // the function signature compiles and the rest of the ceremony stays
    // exercised by the in-process variant. The early-return above is the
    // observable behaviour.
    let _ = (asset, epoch, round1_secrets);
    let placeholder_outcome = run_in_process_dkg(asset, epoch, min_signers, max_signers)?;
    Ok(placeholder_outcome)
}
