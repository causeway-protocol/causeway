//! ZIP-244 v5 shielded sighash for the Orchard spend-auth FROST round.
//!
//! Same `zcash_primitives::transaction::sighash::v5_signature_hash`
//! entry point that Sapling uses, but with `SignableInput::Shielded`
//! over a `TransactionData` whose only non-empty bundle is the
//! orchard one. The shielded sighash commits to the bundle's `bsk`
//! (binding signing key) via `extract_effects` so it MUST run AFTER
//! `Bundle::create_proof` but BEFORE `finalize_io` — that ordering is
//! enforced by callers in `spend.rs`.

use anyhow::{anyhow, Result};
use orchard::pczt::Bundle as PcztBundle;
use zcash_primitives::transaction::{
    sighash::SignableInput, sighash_v5::v5_signature_hash, txid::TxIdDigester, Authorization,
    TransactionData, TxVersion,
};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::value::ZatBalance;

/// Authorization tag for the sighash-computation TransactionData. The
/// orchard bundle is in `Effects` state at this point — proof has been
/// generated, signatures haven't.
struct ForSighash;
impl Authorization for ForSighash {
    type TransparentAuth = zcash_transparent::bundle::EffectsOnly;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::bundle::EffectsOnly;
}

/// Compute the 32-byte ZIP-244 shielded sighash committed to by the
/// orchard PCZT bundle.
pub fn compute_shielded_sighash(
    pczt: &PcztBundle,
    branch_id: BranchId,
    expiry_height: u32,
) -> Result<[u8; 32]> {
    let effects = pczt
        .extract_effects::<ZatBalance>()
        .map_err(|e| anyhow!("extract_effects (orchard): {e:?}"))?
        .ok_or_else(|| anyhow!("orchard bundle has no effects"))?;
    let tx_data: TransactionData<ForSighash> = TransactionData::from_parts(
        TxVersion::V5,
        branch_id,
        0,
        BlockHeight::from_u32(expiry_height),
        None,
        None,
        None,
        Some(effects),
    );
    let txid_parts = tx_data.digest(TxIdDigester);
    let sighash = v5_signature_hash(&tx_data, &SignableInput::Shielded, &txid_parts);
    let sighash_bytes: [u8; 32] = sighash
        .as_bytes()
        .try_into()
        .map_err(|_| anyhow!("sighash not 32 bytes"))?;
    Ok(sighash_bytes)
}
