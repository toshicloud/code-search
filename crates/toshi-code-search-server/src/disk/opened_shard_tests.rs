//! The opened cache shares one immutable shard per live disk snapshot.

use super::*;
use toshi_code_search::engine::CodeSearchIndex;

#[test]
fn opened_shard_is_weak_and_never_reused_after_replacement() {
    let dir = crate::server::correctness_tests::TempRepo::new("opened-shard");
    let store = DiskShardStore::with_limits(dir.path().to_owned(), 4, MAX_SHARD_BYTES);
    let key = "a".repeat(64);
    let mut index = CodeSearchIndex::new();
    index.upsert_file("a.rs", "fn unique_needle() {}");
    index.upsert_file("b.rs", "fn unrelated() {}");
    assert!(index.seal_to_shard_in(&store, &key, None));
    // Obtain a real opened shard from the engine's public snapshot API.
    let query = toshi_code_search::extract_trigram_query("unique_needle", true, true).unwrap();
    let snapshot = index.trigram_prefilter_snapshot(&query).unwrap();
    let bytes = store.load_shard(&key).unwrap();
    let first = store
        .store_opened_shard_cached(&key, (*bytes).as_ref(), |stored| {
            assert!(Arc::ptr_eq(&bytes, &stored));
            Some(snapshot.shard)
        })
        .unwrap();
    drop(index);
    for _ in 0..2 {
        let reused = store
            .load_opened_shard_cached(&key, |_| panic!("reinflated"))
            .unwrap();
        assert!(Arc::ptr_eq(&first, &reused));
    }
    let weak = Arc::downgrade(&first);
    let other = DiskShardStore::with_limits(dir.path().to_owned(), 4, MAX_SHARD_BYTES);
    let replacement = vec![0; (*bytes).as_ref().len()];
    other.store_shard(&key, &replacement).unwrap();
    let current = store.load_shard(&key).unwrap();
    store.cache_opened_shard_if(&key, &first, |live| Arc::ptr_eq(live, &bytes));
    assert!(!Arc::ptr_eq(&bytes, &current));
    assert!(
        store
            .load_opened_shard_cached(&key, |current| {
                assert_eq!((*current).as_ref(), replacement);
                None
            })
            .is_none()
    );
    drop(first);
    assert!(weak.upgrade().is_none());
}
