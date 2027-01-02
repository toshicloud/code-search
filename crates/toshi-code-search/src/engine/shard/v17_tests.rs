//! v17 mixed-codec lists, partial Block-Max bounds, and score parity.
use super::{bp128::*, pef::TAG};
#[test]
fn mixed_partitions_skip_and_validate_bounds() {
    let ids: Vec<_> = (0..128).chain(300..428).chain(600..631).collect();
    let pairs: Vec<_> = ids.iter().map(|&id| (id, id + 1)).collect();
    let mut docs = vec![];
    let mut fields = vec![];
    encode_doc_list(&ids, &mut docs).unwrap();
    encode_field_list(&pairs, &mut fields).unwrap();
    assert_eq!(docs[24], 0);
    assert_ne!(docs[25] & TAG, 0);
    assert_eq!(
        Bp128DocCursor::validate(&docs, 0, 287, 631),
        Some(docs.len())
    );
    assert_eq!(
        Bp128FieldCursor::validate(&fields, 0, 287, 631),
        Some(fields.len())
    );
    let mut dc = Bp128DocCursor::new(&docs, 0, 287).unwrap();
    let mut fc = Bp128FieldCursor::new(&fields, 0, 287).unwrap();
    for (target, id, last) in [
        (50, 50, 127),
        (130, 300, 427),
        (340, 340, 427),
        (555, 600, 630),
        (620, 620, 630),
    ] {
        assert_eq!(dc.skip_to(target), Some(id));
        assert_eq!(fc.skip_to(target), Some((id, id + 1)));
        assert_eq!(fc.block_bound(), Some((last, last + 1)));
    }
    assert_eq!(dc.skip_to(700), None);
    assert_eq!(fc.skip_to(700), None);
    *fields.last_mut().unwrap() ^= 1;
    assert_eq!(Bp128FieldCursor::validate(&fields, 0, 287, 631), None);
}

#[test]
fn clustered_terms_score_like_live_postings() {
    use crate::{engine::CodeSearchIndex, shard_store::InMemoryShardStore};
    let mut index = CodeSearchIndex::new();
    for i in 0..600 {
        let body = if i < 64 || (300..396).contains(&i) {
            "clustered word"
        } else {
            "another word"
        };
        assert!(index.upsert_file(format!("src/p{i:03}.txt"), body));
    }
    let live = index.search("clustered", 200);
    assert!(!live.is_empty());
    assert!(index.seal_to_shard(&InMemoryShardStore::new(), "cluster"));
    assert_eq!(index.search("clustered", 200), live);
}
