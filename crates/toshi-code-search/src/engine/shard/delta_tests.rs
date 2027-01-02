//! Transactional overlay acceptance and deletion-only segments.
use crate::engine::CodeSearchIndex;
use crate::sha256::sha256_hex;
use crate::shard_store::InMemoryShardStore;
use crate::shard_store::IndexShardStore;
use std::collections::BTreeMap;

#[test]
fn deletion_only_requires_exact_live_set_and_seal() {
    let store = InMemoryShardStore::with_deltas();
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let mut index = CodeSearchIndex::new();
    for path in ["a.txt", "b.txt"] {
        assert!(index.upsert_file(path, path));
    }
    assert!(index.seal_to_shard(&store, &a));
    assert!(!index.seal_delta_to_store(&store, &b, &a));
    assert!(index.remove_file("a.txt"));
    assert!(index.seal_delta_to_store(&store, &b, &a));
    let bytes = store.load_delta(&b).unwrap();
    assert_eq!(bytes.len(), 8 + 4 + 64 + 4 + 4 + 5 + 32);
    let mut live = BTreeMap::new();
    let mut mounted = CodeSearchIndex::new();
    for digest in [None, Some("0".repeat(64))] {
        live.insert("b.txt".into(), digest);
        assert_eq!(mounted.reopen_delta_in(&store, &b, &live, 100, None), None);
    }
    live.insert("b.txt".into(), Some(sha256_hex(b"b.txt")));
    for path in ["a.txt", "missing.txt"] {
        live.insert(path.into(), Some(sha256_hex(path.as_bytes())));
        assert_eq!(mounted.reopen_delta_in(&store, &b, &live, 100, None), None);
        live.remove(path);
    }
    assert_eq!(mounted.reopen_delta_in(&store, &b, &live, 4, None), None);
    assert!(mounted.is_empty());
    assert_eq!(mounted.reopen_delta_in(&store, &b, &live, 5, None), Some(5));
    assert!(mounted.has_file("b.txt") && !mounted.has_file("a.txt"));
}

#[test]
fn changes_over_limit_are_not_written() {
    let store = InMemoryShardStore::with_deltas();
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let mut index = CodeSearchIndex::new();
    assert!(index.upsert_file("base.txt", "base"));
    assert!(index.seal_to_shard(&store, &a));
    for i in 0..65 {
        assert!(index.upsert_file(format!("add{i}.txt"), "text"));
    }
    assert!(!index.seal_delta_to_store(&store, &b, &a));
    assert!(store.load_delta(&b).is_none());
}
