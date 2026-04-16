//! Deterministic subset selection (spec §8.1).
//!
//! For each `SigningRequest` we deterministically pick a `k_sig`-of-`n_op`
//! subset from the operators currently observed online. The algorithm is:
//!
//! ```text
//! seed   = SHA256(request_pda)
//! rank_i = SHA256(seed || [i as u8])    for each online operator i
//! sort online operators by rank_i (ties broken by index)
//! take the first k_sig
//! return bitmask
//! ```
//!
//! Determinism is the load-bearing property: with two coordinators
//! observing the same `request_pda` and the same online snapshot, both
//! pick **the same subset**. That collapses naturally to dispatching
//! the same set of operators with the same `round_id` — the dual-
//! coordinator race resolves cleanly without extra coordination.

use sha2::{Digest, Sha256};

/// M1 freeze constants. Mirror of `causeway::M1_K_SIG` / `M1_N_OP`.
pub const M1_K_SIG: u8 = 5;
pub const M1_N_OP: u8 = 7;

/// Deterministic 5-of-7 (under M1 freeze) subset selection.
///
/// `online[i] == true` means operator `i` is reachable per the
/// coordinator's heartbeat snapshot. Returns `None` when fewer than
/// `k_sig` operators are online — caller waits for heartbeat recovery.
///
/// The returned `u8` is the bitmask: bit `i` set iff operator `i` was
/// chosen. Always exactly `k_sig` bits set; the high bit is always 0
/// (n_op fits in 7 bits).
pub fn select_subset(
    request_pda: &[u8; 32],
    online: &[bool; 7],
    k_sig: u8,
) -> Option<u8> {
    let online_indices: Vec<usize> = (0..7).filter(|&i| online[i]).collect();
    if online_indices.len() < k_sig as usize {
        return None;
    }

    // seed = SHA256(request_pda)
    let mut h = Sha256::new();
    h.update(request_pda);
    let seed: [u8; 32] = h.finalize().into();

    // For each online operator, compute SHA256(seed || [i as u8]).
    let mut ranked: Vec<(usize, [u8; 32])> = online_indices
        .into_iter()
        .map(|i| {
            let mut h = Sha256::new();
            h.update(seed);
            h.update([i as u8]);
            let rank: [u8; 32] = h.finalize().into();
            (i, rank)
        })
        .collect();

    // Sort by rank (lex on bytes), tie-break by index ascending.
    ranked.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

    let mut bitmask: u8 = 0;
    for &(i, _) in ranked.iter().take(k_sig as usize) {
        bitmask |= 1 << i;
    }
    Some(bitmask)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pda(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn selects_exactly_k_sig_when_all_online() {
        let bitmask = select_subset(&pda(0xAA), &[true; 7], 5).expect("ok");
        assert_eq!(
            bitmask.count_ones(),
            5,
            "exactly 5 bits must be set in the chosen subset"
        );
    }

    #[test]
    fn t_013_a_deterministic_for_same_inputs() {
        let bitmask_a = select_subset(&pda(0xAA), &[true; 7], 5).unwrap();
        let bitmask_b = select_subset(&pda(0xAA), &[true; 7], 5).unwrap();
        assert_eq!(
            bitmask_a, bitmask_b,
            "same inputs MUST yield identical bitmask — that's the dual-coordinator convergence guarantee"
        );
    }

    #[test]
    fn t_013_b_with_only_k_sig_online_picks_those_exact_indices() {
        // Online: 0, 2, 3, 4, 6 (exactly 5).
        let online = [true, false, true, true, true, false, true];
        let bitmask = select_subset(&pda(0xCC), &online, 5).expect("k=n");
        assert_eq!(bitmask, 0b1011101, "must select all online operators");
    }

    #[test]
    fn t_013_c_returns_none_when_fewer_than_k_online() {
        let online = [true, true, false, false, true, false, true]; // 4 online
        assert!(select_subset(&pda(0xDD), &online, 5).is_none());
    }

    #[test]
    fn distinct_pdas_likely_pick_different_subsets() {
        // With 7 operators all online, there are C(7,5) = 21 possible
        // 5-subsets. 32 random PDAs will not all converge on the same
        // pick — distribute fairly.
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for i in 0..32u8 {
            let bitmask = select_subset(&pda(i), &[true; 7], 5).unwrap();
            seen.insert(bitmask);
        }
        assert!(
            seen.len() > 1,
            "different PDAs must distribute across multiple subsets"
        );
    }

    #[test]
    fn bitmask_high_bit_is_always_zero_under_m1_freeze() {
        for i in 0..32u8 {
            let bitmask = select_subset(&pda(i), &[true; 7], 5).unwrap();
            assert_eq!(
                bitmask & 0b1000_0000,
                0,
                "bit 7 must never be set under 5-of-7"
            );
        }
    }

    #[test]
    fn excluding_an_operator_from_online_excludes_them_from_subset() {
        // Compare two scenarios that differ only in operator 3's status.
        let online_with = [true; 7];
        let online_without = [true, true, true, false, true, true, true];
        let with = select_subset(&pda(0x42), &online_with, 5).unwrap();
        let without = select_subset(&pda(0x42), &online_without, 5).unwrap();

        // operator 3 may or may not be in the "with" subset; if they
        // were, the "without" subset MUST exclude them.
        if (with & (1 << 3)) != 0 {
            assert_eq!(without & (1 << 3), 0);
        }
        // operator 3 is NEVER in the "without" subset.
        assert_eq!(without & (1 << 3), 0);
    }
}
