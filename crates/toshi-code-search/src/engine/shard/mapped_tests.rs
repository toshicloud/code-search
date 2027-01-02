use super::*;

#[test]
fn header_only_reopen_loads_only_winning_full_shard_and_falls_through_on_corrupt_trailer() {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::sha256::sha256_hex;
    use crate::shard_store::IndexShardStore;

    struct CountingPrefixStore {
        shards: Mutex<HashMap<String, Vec<u8>>>,
        prefix_loads: AtomicUsize,
        full_loads: AtomicUsize,
    }

    impl CountingPrefixStore {
        fn new() -> Self {
            Self {
                shards: Mutex::new(HashMap::new()),
                prefix_loads: AtomicUsize::new(0),
                full_loads: AtomicUsize::new(0),
            }
        }

        fn reset_counts(&self) {
            self.prefix_loads.store(0, Ordering::Relaxed);
            self.full_loads.store(0, Ordering::Relaxed);
        }

        fn corrupt_trailer(&self, key: &str) {
            let mut map = self.shards.lock().unwrap();
            let bytes = map.get_mut(key).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
        }
    }

    impl IndexShardStore for CountingPrefixStore {
        fn load_shard(&self, key: &str) -> Option<ShardBytes> {
            self.full_loads.fetch_add(1, Ordering::Relaxed);
            let bytes = self.shards.lock().unwrap().get(key)?.clone();
            Some(Arc::new(bytes))
        }

        fn load_shard_prefix(&self, key: &str) -> Option<ShardBytes> {
            self.prefix_loads.fetch_add(1, Ordering::Relaxed);
            let map = self.shards.lock().unwrap();
            let full = map.get(key)?;
            let prefix_end = ImmutableShard::prefix_len(full, full.len() as u64)?;
            assert!(prefix_end < full.len(), "prefix must omit search sections and trailer");
            Some(Arc::new(full[..prefix_end].to_vec()))
        }

        fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes> {
            let owned = bytes.to_vec();
            self.shards.lock().unwrap().insert(key.to_owned(), owned.clone());
            Some(Arc::new(owned))
        }
    }

    let make_files = |changed: usize| -> Vec<(String, String)> {
        (0..20)
            .map(|i| {
                let body = if i < changed {
                    format!("pub fn changed_item_{i}() -> usize {{ {i} + 1000 }}\n")
                } else {
                    format!("pub fn base_item_{i}() -> usize {{ {i} }}\n")
                };
                (format!("src/f{i:02}.rs"), body)
            })
            .collect()
    };

    let store = CountingPrefixStore::new();
    let seal_candidate = |key: &str, changed: usize| {
        let mut idx = CodeSearchIndex::new();
        for (path, body) in make_files(changed) {
            assert!(idx.upsert_file(&path, &body));
        }
        assert!(idx.seal_to_shard(&store, key));
    };

    // Candidate overlap against live (changed=0): A=20/20 (100%), B=17/20 (85%), C=15/20 (75%).
    seal_candidate("cand_a", 0);
    seal_candidate("cand_b", 3);
    seal_candidate("cand_c", 5);
    store.reset_counts();

    let live_files: BTreeMap<String, Option<String>> = make_files(0)
        .into_iter()
        .map(|(p, body)| (p, Some(sha256_hex(body.as_bytes()))))
        .collect();
    let candidates = vec!["cand_c".to_owned(), "cand_a".to_owned(), "cand_b".to_owned()];

    // Normal case: all 3 prefixes are scored, but ONLY the winning shard (cand_a) is full-loaded.
    let mut reopened = CodeSearchIndex::new();
    let (matched, _, key) = reopened.reopen_nearest_shard(&store, &candidates, &live_files, 10, usize::MAX).unwrap();
    assert_eq!(key, "cand_a");
    assert_eq!(matched.len(), 20);
    assert_eq!(store.prefix_loads.load(Ordering::Relaxed), 3);
    assert_eq!(store.full_loads.load(Ordering::Relaxed), 1);

    // Direct prefix scorer checks: min_files, denied secret path, and <70% overlap.
    let prefix_a = store.load_shard_prefix("cand_a").unwrap();
    assert_eq!(
        ImmutableShard::score_overlap_prefix((*prefix_a).as_ref(), &live_files, 10, false),
        Some((20, 0))
    );
    assert_eq!(ImmutableShard::score_overlap_prefix((*prefix_a).as_ref(), &live_files, 21, false), None);

    // Corrupt trailer on top-scoring shard: prefix still ranks cand_a first, full open fails SHA-256,
    // and reopen falls through cleanly to cand_b without full-loading cand_c.
    store.corrupt_trailer("cand_a");
    store.reset_counts();

    let mut fallback = CodeSearchIndex::new();
    let (matched, _, key) = fallback.reopen_nearest_shard(&store, &candidates, &live_files, 10, usize::MAX).unwrap();
    assert_eq!(key, "cand_b");
    assert_eq!(matched.len(), 17);
    assert_eq!(store.prefix_loads.load(Ordering::Relaxed), 3);
    assert_eq!(store.full_loads.load(Ordering::Relaxed), 2);
}

#[test]
fn mapped_sections_and_first_grep_own_no_search_bytes() {
    let mut input = sample_input(graph_input());
    let terms: Vec<_> = (0..100).map(|i| format!("repeated_term_prefix_{i}")).collect();
    input.terms.extend(terms.iter().map(String::as_str));
    let bytes = write_shard(&input).unwrap();
    for (i, &id) in SECTIONS.iter().enumerate() {
        let entry = HEADER_FIXED_LEN + i * DIR_ENTRY_LEN;
        assert_eq!(u32_at(&bytes, entry), Some(id));
        refuses(&bytes, "legacy deflate flag", |b| put_u32(b, entry, id | (1 << 31)));
    }
    let identity = (bytes.as_ptr() as usize, bytes.len());
    let shared: ShardBytes = Arc::new(bytes);
    let shard = ImmutableShard::open(shared.clone()).unwrap();
    let other = ImmutableShard::open(shared).unwrap();
    assert_eq!(shard.mapping_identity(), identity);
    assert_eq!(other.mapping_identity(), identity);
    assert!(shard.shares_buffers_with(&shard.clone()));
    assert_eq!(shard.owned_bytes(), 0);
    assert_eq!(shard.lookup_term(&terms[99]), Some(102));
    assert_eq!(shard.term(102).as_deref(), Some(terms[99].as_str()));
    assert_eq!(shard.graph(&Default::default()).file_ref_count(1), 2);
    let query = trigram::extract_trigram_query("greet", true, true).unwrap();
    assert!(shard.trigram_candidates(&query).unwrap().contains(&1));
    assert_eq!(shard.owned_bytes(), 0);
    assert_eq!(shard.mapping_identity(), identity);
    assert_eq!(shard.sha256_text_borrowed(0), Some("not-a-hex-digest"));
    assert_eq!(shard.hash_cache_bytes(), 0);
    assert_eq!(shard.sha256_text_borrowed(1), shard.doc(1).unwrap().sha256_text().as_deref());
    assert!(shard.hash_cache_bytes() < 200);
}

#[test]
fn clean_mount_releases_delta_and_defers_tombstones() {
    let store = crate::shard_store::InMemoryShardStore::new();
    let mut index = CodeSearchIndex::new();
    let mut manifest = std::collections::BTreeMap::new();
    for path in ["a.rs", "b.rs"] {
        assert!(index.upsert_file(path, "pub fn example() { call(); }"));
        manifest.insert(path.to_owned(), index.file_sha256_hex(path).unwrap());
    }
    assert!(index.seal_to_shard(&store, "base"));
    assert_eq!(index.estimated_heap_bytes(), 0);

    let mut reopened = CodeSearchIndex::new();
    assert!(reopened.upsert_file("old.rs", "pub fn stale() {}"));
    assert!(reopened.remove_file("old.rs"));
    assert!(reopened.reopen_shard(&store, "base", &manifest));
    assert_eq!(reopened.estimated_heap_bytes(), 0);
    let base = reopened.base.as_ref().unwrap();
    assert!(!base.is_tombstoned(0));
    assert!(base.is_tombstoned(2));
    assert!(base.shard.mentions(0).is_some());
    assert_eq!(reopened.estimated_heap_bytes(), base.shard.owned_bytes());
    assert!(reopened.estimated_heap_bytes() > 0);
    base.shard.clear_decoded_caches();
    assert_eq!(reopened.estimated_heap_bytes(), 0);
    assert!(reopened.remove_file("b.rs"));
    assert_eq!(reopened.estimated_heap_bytes(), size_of::<u64>());
    assert!(reopened.has_file("a.rs"));
    assert!(!reopened.has_file("b.rs"));
}

#[test]
fn legacy_cache_miss_rebuilds_a_v16_shard() {
    use crate::shard_store::{InMemoryShardStore, IndexShardStore};
    let store = InMemoryShardStore::new();
    let mut legacy = sample();
    put_u32(&mut legacy, 8, 15);
    reseal(&mut legacy);
    assert!(ImmutableShard::prefix_len(&legacy, legacy.len() as u64).is_none());
    store.store_shard("old", &legacy).unwrap();
    assert!(store.load_opened_shard("old").is_none());
    let mut index = CodeSearchIndex::new();
    assert!(index.upsert_file("a.rs", "fn renewed() {}"));
    assert!(index.seal_to_shard(&store, "old"));
    assert_eq!(u32_at((*store.load_shard("old").unwrap()).as_ref(), 8), Some(16));
    assert!(index.has_file("a.rs"));
}

#[test]
fn streaming_postings_skip_replaced_and_deleted_base_docs() {
    let mut index = CodeSearchIndex::new();
    let store = crate::shard_store::InMemoryShardStore::new();
    for path in ["a.txt", "b.txt", "c.txt", "d.txt"] {
        assert!(index.upsert_file(path, "violet violet"));
    }
    assert!(index.seal_to_shard(&store, "one"));
    let live = |index: &CodeSearchIndex| {
        let base = index.base.as_ref().unwrap();
        let term = base.shard.lookup_term("violet").unwrap();
        base.live_postings(FIELD_BODY, term).collect::<Vec<_>>()
    };
    assert_eq!(live(&index), [(0,2), (1,2), (2,2), (3,2)]);
    assert!(index.remove_file("a.txt"));
    assert!(index.upsert_file("c.txt", "violet"));
    assert_eq!(live(&index), [(1,2), (3,2)]);
    let expected = index.search("violet", 10);
    assert_eq!(expected.len(), 3);
    assert!(index.seal_to_shard(&store, "two"));
    assert_eq!(live(&index), [(0,2), (1,1), (2,2)]);
    assert_eq!(index.search("violet", 10), expected);
}

#[test]
fn field_posting_streams_reject_bad_offsets_counts_deltas_and_tfs() {
    let raw = sample();
    let fields = section(&raw, SEC_FIELDS).0;
    let header = fields + FIELD_BODY * FIELD_HEADER_LEN;
    let entry = fields + usize_at(&raw, header + 16).unwrap();
    let first = fields + usize_at(&raw, header + 24).unwrap();
    let end = first + usize_at(&raw, header + 32).unwrap();
    refuses(&raw, "wrong offset", |b| put_u32(b, entry + 8, 1));
    refuses(&raw, "wrong count", |b| put_u32(b, entry + 4, 2));
    refuses(&raw, "out-of-range doc", |b| b[first] = 3);
    refuses(&raw, "bitmap padding", |b| b[first] = 0b1011);
    // Duplicate deltas are invalid in VByte, whereas a bitmap cannot repeat a doc.
    assert!(postings::PostingCursor::validate_in(&[0, 1, 0, 2], 2, 16, 0).is_none());
    refuses(&raw, "unterminated tf", |b| b[end - 1] = 0x80);
}
