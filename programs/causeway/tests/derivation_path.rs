//! Cross-language vector tests for derivation-path canonicalization.
//!
//! The on-chain Rust code, the `causeway-derive-rs` SDK, and the
//! TypeScript `@causeway/derive` package MUST produce byte-identical
//! canonical encodings and identical SHA-256 hashes. The vectors below are
//! the source of truth — they get re-imported into the SDK test suites so
//! drift is caught at CI time.

use causeway::derivation_path::{canonicalize_derivation_path, derivation_path_hash};

/// One row of the matrix: a path expressed as a list of segments, plus the
/// expected canonical encoding length.
struct Vector {
    segments: &'static [&'static [u8]],
    expected_len: u8,
    expected_first_bytes: &'static [u8],
}

const VECTORS: &[Vector] = &[
    Vector {
        segments: &[],
        expected_len: 1,
        expected_first_bytes: &[0],
    },
    Vector {
        segments: &[b"alice"],
        expected_len: 1 + 1 + 5,
        expected_first_bytes: &[1, 5, b'a', b'l', b'i', b'c', b'e'],
    },
    Vector {
        segments: &[b"a", b"b", b"c", b"d"],
        expected_len: 1 + 4 * (1 + 1),
        expected_first_bytes: &[
            4, 1, b'a', 1, b'b', 1, b'c', 1, b'd',
        ],
    },
];

#[test]
fn canonical_encodings_match_vectors() {
    for v in VECTORS {
        let segs: Vec<Vec<u8>> = v.segments.iter().map(|s| s.to_vec()).collect();
        let c = canonicalize_derivation_path(&segs).expect("vector must encode");
        assert_eq!(c.len, v.expected_len, "len mismatch for {:?}", v.segments);
        assert_eq!(
            &c.bytes[..v.expected_first_bytes.len()],
            v.expected_first_bytes,
            "prefix mismatch for {:?}",
            v.segments
        );
    }
}

#[test]
fn distinct_paths_hash_distinctly() {
    let a =
        canonicalize_derivation_path(&[b"alice".to_vec()]).expect("encode alice");
    let b = canonicalize_derivation_path(&[b"bob".to_vec()]).expect("encode bob");
    assert_ne!(derivation_path_hash(&a), derivation_path_hash(&b));
}

#[test]
fn identical_paths_hash_identically() {
    let a =
        canonicalize_derivation_path(&[b"alice".to_vec()]).expect("encode 1");
    let b =
        canonicalize_derivation_path(&[b"alice".to_vec()]).expect("encode 2");
    assert_eq!(derivation_path_hash(&a), derivation_path_hash(&b));
}

#[test]
fn segment_order_matters_for_hash() {
    // Two paths with the same segments in different order MUST hash to
    // different values — the canonical encoding embeds order.
    let a = canonicalize_derivation_path(&[b"x".to_vec(), b"y".to_vec()])
        .expect("encode xy");
    let b = canonicalize_derivation_path(&[b"y".to_vec(), b"x".to_vec()])
        .expect("encode yx");
    assert_ne!(derivation_path_hash(&a), derivation_path_hash(&b));
}

#[test]
fn empty_segment_is_not_the_same_as_no_segments() {
    let no_segs = canonicalize_derivation_path(&[]).expect("empty path");
    let one_empty_seg =
        canonicalize_derivation_path(&[Vec::new()]).expect("single empty seg");
    assert_ne!(no_segs.len, one_empty_seg.len);
    assert_ne!(
        derivation_path_hash(&no_segs),
        derivation_path_hash(&one_empty_seg)
    );
}
