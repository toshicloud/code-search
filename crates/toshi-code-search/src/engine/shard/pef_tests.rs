//! Partition boundary, padding, and wide-universe coverage.
use super::*;

#[test]
fn roundtrip_every_count_and_extreme_universes() {
    for n in 1..=128 {
        for last in [n - 1, n * 3, n * 567, u32::MAX] {
            let docs: Vec<_> = (0..n - 1).chain([last]).collect();
            let p = Partition::new(0, last, docs.len()).unwrap();
            let mut out = vec![];
            p.encode(&docs, &mut out);
            assert_eq!(out.len(), 1 + p.len());
            p.validate(&out[1..], docs.len()).unwrap();
            let mut cursor = Unary::default();
            for (i, &doc) in docs.iter().enumerate() {
                assert_eq!(cursor.next(&out[1..], 0, p.width, docs.len(), i), Some(doc));
            }
        }
    }
}

#[test]
fn malformed_partitions_do_not_validate() {
    use super::super::bp128::{Bp128DocCursor, encode_doc_list};
    let docs: Vec<_> = (0..16).chain([136]).collect();
    let mut bytes = vec![];
    encode_doc_list(&docs, &mut bytes).unwrap();
    let validate = |b: &[u8]| Bp128DocCursor::validate(b, 0, 17, 137);
    assert_eq!(bytes[8], TAG | 3);
    assert_eq!(validate(&bytes), Some(bytes.len()));
    for i in 0..bytes.len() {
        assert_eq!(validate(&bytes[..i]), None);
    }
    for (i, mask) in [
        (0, 1),
        (4, 1),
        (8, 1),
        (8, 64),
        (9, 1),
        (15, 128),
        (16, 1),
        (bytes.len() - 1, 128),
    ] {
        let mut bad = bytes.clone();
        bad[i] ^= mask;
        assert_eq!(validate(&bad), None, "byte {i}");
    }
}
