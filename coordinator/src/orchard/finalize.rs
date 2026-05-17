//! Finalise an unsigned Orchard PCZT into a broadcastable v5
//! transaction.
//!
//! Pipeline post-FROST (matches the spike's test 23):
//!   1. `pczt.actions_mut()[spend_action_index].apply_signature(sighash, sig)`
//!      — splices the 64-byte aggregated FROST-RedPallas signature into the
//!      Action's `spend_auth_sig` slot. `spend_action_index` comes from
//!      `BundleMetadata::spend_action_index(0)` — NOT zero in general,
//!      because orchard pads + shuffles bundles for indistinguishability.
//!      Internally validates `rk.verify` so a bad sig fails fast.
//!   2. `Bundle::extract::<ZatBalance>()` → `Bundle<Unbound, ZatBalance>`.
//!   3. `apply_binding_signature(sighash, rng)` → `Bundle<Authorized>`.
//!   4. `TransactionData::from_parts(V5, Nu6, …).freeze()` → broadcastable
//!      `Transaction`.
//!   5. Serialize → ~2.5KB v5 tx.

use anyhow::{anyhow, Result};
use orchard::pczt::Bundle as PcztBundle;
use orchard::primitives::redpallas;
use rand::rngs::OsRng;
use zcash_primitives::transaction::{Authorization, TransactionData, TxVersion};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::value::ZatBalance;

pub struct FinalisedOrchardTx {
    /// Serialized v5 transaction. ~2.5KB for single-Action shape
    /// (orchard-only; sapling + transparent bundles empty). Halo 2
    /// proof bytes dominate the size.
    pub raw_tx: Vec<u8>,
    /// 32-byte zcash txid in internal byte order (block explorers
    /// display the byte-reversed form).
    pub txid: [u8; 32],
}

/// Splice the aggregated FROST signature into the action's
/// spend_auth_sig slot. `frost_sig_bytes` is the 64-byte BIP-340-style
/// RedPallas signature output by `causeway_reddsa::orchard::aggregate`.
///
/// `spend_action_index` is the post-shuffle index of the user's spend
/// in the bundle's action vector (returned from
/// `builder::build_unsigned_pczt` via `UnsignedOrchardBundle::spend_action_index`).
/// Orchard pads + shuffles bundles for indistinguishability, so the
/// real spend isn't always at action[0].
pub fn apply_signature(
    pczt: &mut PcztBundle,
    spend_action_index: usize,
    sighash: [u8; 32],
    frost_sig_bytes: [u8; 64],
) -> Result<()> {
    let frost_sig = redpallas::Signature::<redpallas::SpendAuth>::from(frost_sig_bytes);
    pczt.actions_mut()[spend_action_index]
        .apply_signature(sighash, frost_sig)
        .map_err(|e| anyhow!("orchard apply_signature: {e:?}"))?;
    Ok(())
}

/// Authorization stamp for the post-FROST orchard-only bundle.
struct OrchardAuthorized;
impl Authorization for OrchardAuthorized {
    type TransparentAuth = zcash_transparent::bundle::Authorized;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

/// `Bundle::extract` + `apply_binding_signature` + freeze. Returns a
/// broadcastable v5 transaction.
pub fn extract_and_freeze(
    pczt: PcztBundle,
    sighash: [u8; 32],
    branch_id: BranchId,
    expiry_height: u32,
) -> Result<FinalisedOrchardTx> {
    let mut rng = OsRng;
    let extracted = pczt
        .extract::<ZatBalance>()
        .map_err(|e| anyhow!("orchard extract: {e:?}"))?;
    let extracted =
        extracted.ok_or_else(|| anyhow!("orchard extract returned None (empty bundle)"))?;
    let bundle_authorized = extracted
        .apply_binding_signature(sighash, &mut rng)
        .ok_or_else(|| anyhow!("apply_binding_signature returned None"))?;

    let final_tx_data: TransactionData<zcash_primitives::transaction::Authorized> =
        TransactionData::from_parts(
            TxVersion::V5,
            branch_id,
            0,
            BlockHeight::from_u32(expiry_height),
            None,
            None,
            None,
            Some(bundle_authorized),
        );
    let final_tx = final_tx_data.freeze().map_err(|e| anyhow!("orchard freeze: {e:?}"))?;

    let mut tx_bytes = Vec::new();
    final_tx
        .write(&mut tx_bytes)
        .map_err(|e| anyhow!("orchard serialize transaction: {e}"))?;
    let mut txid = [0u8; 32];
    txid.copy_from_slice(final_tx.txid().as_ref());

    Ok(FinalisedOrchardTx {
        raw_tx: tx_bytes,
        txid,
    })
}

// Silence unused-warning for the auth marker type until M6e uses it.
#[allow(dead_code)]
fn _auth_marker(_: OrchardAuthorized) {}
