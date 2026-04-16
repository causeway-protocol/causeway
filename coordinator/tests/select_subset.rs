//! Integration tests for `select_subset` — coordinator-side guarantees
//! the dual-coordinator design depends on.

use causeway_coordinator::select_subset::select_subset;

fn pda(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// T-013-A — given 7 operators all online, `select_subset` returns a
/// deterministic 5-of-7 bitmask. Running it 1000 times on the same
/// inputs yields the same answer every time.
#[test]
fn t_013_a_subset_is_deterministic_across_1000_runs() {
    let online = [true; 7];
    let first = select_subset(&pda(0xAA), &online, 5).expect("ok");
    for _ in 0..1000 {
        let bitmask = select_subset(&pda(0xAA), &online, 5).expect("ok");
        assert_eq!(bitmask, first);
    }
    assert_eq!(first.count_ones(), 5);
}

/// Two independent coordinator processes computing `select_subset` on
/// the same `request_pda` and the same online snapshot MUST converge.
/// This is what makes the dual-coordinator architecture safe — both
/// dispatch the same operators with the same `round_id`.
#[test]
fn two_coordinators_converge_on_same_subset_for_same_pda() {
    let online = [true, true, false, true, true, true, true]; // op 2 down
    for byte in 0u8..32 {
        let coord_a = select_subset(&pda(byte), &online, 5).unwrap();
        let coord_b = select_subset(&pda(byte), &online, 5).unwrap();
        assert_eq!(coord_a, coord_b, "convergence fail at pda byte={byte}");
        // Op 2 is offline; never picked.
        assert_eq!(coord_a & (1 << 2), 0);
    }
}

/// T-013-B — with exactly 5 operators online, the subset MUST equal
/// the online set. There's no choice to make.
#[test]
fn t_013_b_exactly_k_online_yields_unique_subset() {
    let online = [true, false, true, true, true, false, true]; // 5 online
    let bitmask = select_subset(&pda(0xCC), &online, 5).expect("k=n");
    assert_eq!(bitmask, 0b1011101);
}

/// T-013-C — fewer than k_sig online → no subset can be chosen.
#[test]
fn t_013_c_fewer_than_k_returns_none() {
    let online = [true, true, false, false, true, false, true]; // 4 online
    assert!(select_subset(&pda(0xDD), &online, 5).is_none());
}

/// Sanity: if 6 of 7 are online, the algorithm picks 5 of those 6
/// (which 5 depends on PDA hashing). The unpicked operator is one of
/// the 6 online — never the offline one.
#[test]
fn six_online_picks_five_excluding_the_offline_one() {
    for offline_idx in 0..7usize {
        let mut online = [true; 7];
        online[offline_idx] = false;
        let bitmask = select_subset(&pda(0xEE), &online, 5).expect("ok");
        assert_eq!(
            bitmask & (1 << offline_idx),
            0,
            "offline operator {offline_idx} must never be picked"
        );
        assert_eq!(bitmask.count_ones(), 5);
    }
}
