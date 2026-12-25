//! File-sliced v9 shards, deterministic section builds and verified text retention.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::sha256::{sha256_bytes, sha256_hex};

use super::super::CodeSearchIndex;
use super::content_cache::ExternalContent;
use super::*;
use crate::shard_store::{ContentBacking, InMemoryShardStore, IndexShardStore, ShardBytes};

const ROOT: &str = "/workspace";
const TEXT: &str = "pub fn example() {\n    println!(\"hello\");\n}\n";

fn input<'a>(paths: &'a [String], text: &'a str) -> ShardInput<'a> {
    let digest = sha256_bytes(text.as_bytes());
    let total_lines = text.lines().count();
    let docs = paths
        .iter()
        .enumerate()
        .map(|(id, path)| ShardDocInput {
            doc_id: id as u32,
            path,
            content: text.as_bytes(),
            raw_len: text.len(),
            content_deflated: false,
            precomputed_trigrams: Some(None),
            sha256: Some(digest),
            sha256_ascii: None,
            total_lines,
            field_lens: [0; FIELD_COUNT],
            is_test_file: false,
            body_truncated: false,
            class: Default::default(),
            fallback_symbols: &[],
            fallback_symbol_is_test: &[],
        })
        .collect();
    ShardInput {
        docs,
        terms: Vec::new(),
        fields: std::array::from_fn(|_| ShardFieldInput { total_tokens: 0, doc_count: 0, postings: Vec::new() }),
        graph: ShardGraphInput::default(),
    }
}

fn section(bytes: &[u8], id: u32) -> (usize, usize) {
    let entry = HEADER_FIXED_LEN + (id as usize - 1) * DIR_ENTRY_LEN;
    assert_eq!(u32_at(bytes, entry), Some(id));
    (usize_at(bytes, entry + 4).unwrap(), usize_at(bytes, entry + 12).unwrap())
}

#[test]
fn sliced_text_keeps_its_metadata_and_only_embeds_docs_without_a_digest() {
    let paths = ["a.rs".into(), "b.rs".into()];
    let mut input = input(&paths, TEXT);
    input.docs[1].content_deflated = true;
    input.docs[1].content = &[];
    let bytes = write_shard_file_sliced(&input, &[]).unwrap();
    assert_eq!(section(&bytes, SEC_CONTENT).1, 0);
    let shard = ImmutableShard::open(Arc::new(bytes)).unwrap();
    assert!(shard.has_external_content());
    for id in 0..2 {
        let doc = shard.doc(id).unwrap();
        assert!(doc.content_external && !doc.content_deflated);
        assert_eq!(doc.raw_len, TEXT.len());
        assert_eq!(doc.total_lines, 3);
        assert_eq!(doc.sha256, Some(sha256_bytes(TEXT.as_bytes())));
        assert!(shard.content(id).is_none());
    }
    input.docs[0].sha256 = None;
    input.docs[0].sha256_ascii = Some("custom");
    let mixed = write_shard_file_sliced(&input, &[]).unwrap();
    assert_eq!(section(&mixed, SEC_CONTENT).1, TEXT.len());
    let shard = ImmutableShard::open(Arc::new(mixed)).unwrap();
    assert_eq!(shard.content(0).as_deref(), Some(TEXT));
    assert!(shard.doc(1).unwrap().content_external);
}

#[test]
fn refuses_invalid_external_records_even_with_a_valid_seal() {
    let good = write_shard_file_sliced(&input(&["a.rs".into()], TEXT), &[]).unwrap();
    let (doc, _) = section(&good, SEC_DOCS);
    let flags = doc + DOC_RECORD_LEN - 4;
    for (offset, mask) in [(flags, FLAG_CONTENT_DEFLATED), (flags, FLAG_HAS_SHA256), (doc + 32, 1), (doc + 40, 1)] {
        let mut bytes = good.clone();
        if mask == FLAG_HAS_SHA256 {
            bytes[doc..doc + 32].fill(0);
        }
        bytes[offset] ^= mask as u8;
        let body = bytes.len() - DIGEST_LEN;
        let digest = sha256_bytes(&bytes[..body]);
        bytes[body..].copy_from_slice(&digest);
        assert!(ImmutableShard::open(Arc::new(bytes)).is_none(), "offset {offset}, mask {mask}");
    }
}

#[test]
fn parallel_sections_are_byte_identical_on_repeated_writes() {
    let names: Vec<_> = (0..100).rev().map(|id| format!("repeated_term_{id}")).collect();
    let mut input = input(&names, TEXT);
    input.terms = names.iter().map(String::as_str).collect();
    for doc in &mut input.docs {
        doc.precomputed_trigrams = None;
    }
    let bytes = write_shard(&input).unwrap();
    assert!(ImmutableShard::open(Arc::new(bytes.clone())).is_some());
    for _ in 0..4 {
        assert_eq!(write_shard(&input).unwrap(), bytes);
    }
}

struct Backing {
    text: String,
    digest: [u8; 32],
    reads: AtomicUsize,
}

impl Backing {
    fn new(text: String) -> Self {
        Self { digest: sha256_bytes(text.as_bytes()), text, reads: AtomicUsize::new(0) }
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::Relaxed)
    }
}

impl ContentBacking for Backing {
    fn read_verified(&self, root: &str, path: &str, expected: &[u8; 32]) -> Option<String> {
        assert_eq!(root, ROOT);
        assert!(path.ends_with(".rs"));
        self.reads.fetch_add(1, Ordering::Relaxed);
        (expected == &self.digest).then(|| self.text.clone())
    }
}

fn mounted(count: usize, size: usize) -> (ImmutableShard, Arc<Backing>) {
    let paths: Vec<_> = (0..count).map(|id| format!("{id:03}.rs")).collect();
    let backing = Arc::new(Backing::new("x".repeat(size)));
    let bytes = write_shard_file_sliced(&input(&paths, &backing.text), &[]).unwrap();
    let external = ExternalContent::new(backing.clone(), ROOT);
    let shard = ImmutableShard::open(Arc::new(bytes)).unwrap().with_external_content(Some(Arc::new(external)));
    (shard, backing)
}

#[test]
fn hit_promotes_an_entry_and_the_129th_file_evicts_the_oldest() {
    let (shard, backing) = mounted(129, 10);
    for id in 0..128 {
        shard.content_arc(id).unwrap();
    }
    let first = shard.content_arc(0).unwrap();
    shard.content_arc(128).unwrap();
    assert!(Arc::ptr_eq(&first, &shard.clone().content_arc(0).unwrap()));
    assert_eq!(backing.reads(), 129);
    shard.content_arc(1).unwrap();
    assert_eq!(backing.reads(), 130);
}

#[test]
fn byte_limit_evicts_only_above_eight_mib() {
    const SIZE: usize = 4 * 1024 * 1024;
    let (shard, backing) = mounted(3, SIZE);
    for id in [0, 1, 0, 2, 0] {
        assert_eq!(shard.content_arc(id).unwrap().len(), SIZE);
    }
    assert_eq!(backing.reads(), 3);
    assert!((2 * SIZE..2 * SIZE + 1024).contains(&shard.external_cache_bytes()));
    shard.content_arc(1).unwrap();
    assert_eq!(backing.reads(), 4);
}

#[test]
fn oversized_text_is_returned_but_not_retained() {
    const SIZE: usize = 8 * 1024 * 1024 + 1;
    let (shard, backing) = mounted(1, SIZE);
    for _ in 0..2 {
        assert_eq!(shard.content_arc(0).unwrap().len(), SIZE);
    }
    assert_eq!(shard.external_cache_bytes(), 0);
    assert_eq!(backing.reads(), 2);
}

struct Store {
    shards: InMemoryShardStore,
    backing: Arc<Backing>,
}

impl IndexShardStore for Store {
    fn load_shard(&self, key: &str) -> Option<ShardBytes> {
        self.shards.load_shard(key)
    }

    fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes> {
        self.shards.store_shard(key, bytes)
    }

    fn content_backing(&self) -> Option<Arc<dyn ContentBacking>> {
        Some(self.backing.clone())
    }
}

#[test]
fn seal_and_reopen_require_verified_text_and_refuse_unbacked_slices() {
    let mut store = Store { shards: InMemoryShardStore::new(), backing: Arc::new(Backing::new(TEXT.into())) };
    let mut index = CodeSearchIndex::new();
    let path = "src/lib.rs";
    let keys = ["key".into()];
    let files = BTreeMap::from([(path.into(), Some(sha256_hex(TEXT.as_bytes())))]);
    assert!(index.upsert_file(path, TEXT));
    assert!(index.seal_to_shard_in(&store, "key", Some(ROOT)));
    assert_eq!(store.backing.reads(), 0);
    let first = index.file_content_arc(path).unwrap();
    assert_eq!(&*first, TEXT);
    assert!(Arc::ptr_eq(&first, &index.file_content_arc(path).unwrap()));
    assert_eq!(store.backing.reads(), 1);

    let mut reopened = CodeSearchIndex::new();
    assert!(reopened.reopen_nearest_shard(&store, &keys, &files, 1, TEXT.len()).is_none());
    assert!(reopened.reopen_nearest_shard_in(&store.shards, &keys, &files, 1, TEXT.len(), Some(ROOT)).is_none());
    reopened.reopen_nearest_shard_in(&store, &keys, &files, 1, TEXT.len(), Some(ROOT)).unwrap();
    assert_eq!(reopened.file_content(path).as_deref(), Some(TEXT));
    assert_eq!(store.backing.reads(), 2);

    store.backing = Arc::new(Backing::new("modified".into()));
    let mut stale = CodeSearchIndex::new();
    stale.reopen_nearest_shard_in(&store, &keys, &files, 1, TEXT.len(), Some(ROOT)).unwrap();
    assert!(stale.file_content_arc(path).is_none());
    assert!(stale.file_content(path).is_none());
    assert_eq!(store.backing.reads(), 2);

    let mut embedded = CodeSearchIndex::new();
    assert!(embedded.upsert_file(path, TEXT));
    assert!(embedded.seal_to_shard_in(&store.shards, "key", Some(ROOT)));
    assert_eq!(store.shards.writes(), 2);
    assert_eq!(embedded.file_content(path).as_deref(), Some(TEXT));
}
