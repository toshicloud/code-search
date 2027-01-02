//! Where a code search index keeps its immutable base shards, by key: [`IndexShardStore`], the contract a host
//! backs with a file, a map or nothing at all, and [`InMemoryShardStore`], the process-local one.
//!
//! A shard's bytes are shared, never copied out: [`ShardBytes`] may borrow a host's own mapping, so the store hands
//! back the same bytes every reader of the key sees. A store that can't keep a shard answers `None`, and the
//! index keeps working from its live state alone.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use crate::engine::shard::ImmutableShard;

/// One shard's bytes, shared and read-only: a heap buffer, or whatever mapping the host backs them with.
pub type ShardBytes = Arc<dyn AsRef<[u8]> + Send + Sync>;

/// Verified workspace content reader for file-sliced base shards whose `SEC_CONTENT` is omitted on disk.
///
/// Implementations MUST confine reads inside `workspace_root` without following symlinks and MUST verify
/// the raw bytes' SHA-256 against `expected_sha256` before returning `Some`.
pub trait ContentBacking: Send + Sync {
    /// Read `rel_path` below `workspace_root` iff it is a regular file within size limits whose SHA-256
    /// equals `expected_sha256` and whose bytes are valid UTF-8; otherwise `None`.
    fn read_verified(&self, workspace_root: &str, rel_path: &str, expected_sha256: &[u8; 32]) -> Option<String>;
}

/// Maximum size of one complete sealed workspace overlay, including its trailer.
pub const MAX_DELTA_BYTES: usize = 4 * 1024 * 1024;

/// Keeps the immutable base shards of code search indexes, by key.
pub trait IndexShardStore: Send + Sync {
    /// An exact-workspace overlay, never a candidate base shard.
    fn load_delta(&self, _key: &str) -> Option<Vec<u8>> { None }

    /// Return false if this store cannot persist overlays.
    fn store_delta(&self, _key: &str, _bytes: &[u8]) -> bool { false }

    /// Independent writer and reader for one private, already unlinked run.
    /// Stores without scratch space keep the live-index build path.
    fn create_scratch_file(&self) -> Option<(std::fs::File, std::fs::File)> {
        None
    }

    /// Best-effort page-cache hint after flushing a sequential scratch run.
    fn advise_scratch_dontneed(&self, _file: &std::fs::File) {}

    /// The shard kept under `key`, where there is one.
    fn load_shard(&self, key: &str) -> Option<ShardBytes>;

    /// Read only the header + paths/docs prefix needed to score shard overlap without loading
    /// search sections. Defaults to [`Self::load_shard`].
    fn load_shard_prefix(&self, key: &str) -> Option<ShardBytes> {
        self.load_shard(key)
    }

    /// Keep `bytes` under `key`, replacing what was there, and answer the shared bytes now kept; `None` where the
    /// store can't keep them.
    fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes>;

    /// Call `write_body` once for a complete shard, including its header and digest, in order.
    /// A streaming store can supply a buffered file and publish only after success.
    /// The compatibility path buffers once and delegates to [Self::store_shard].
    fn store_shard_streaming(
        &self,
        key: &str,
        total_len: u64,
        write_body: &mut dyn FnMut(&mut dyn std::io::Write) -> std::io::Result<()>,
    ) -> Option<ShardBytes> {
        let len = usize::try_from(total_len).ok()?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).ok()?;
        write_body(&mut bytes).ok()?;
        if bytes.len() != len {
            return None;
        }
        self.store_shard(key, &bytes)
    }

    /// Load and open the shard kept under `key`.
    ///
    /// Stores that retain `Weak<ImmutableShard>` handles can override this so sibling worktrees
    /// share validated metadata and avoid repeated checksum and layout checks.
    fn load_opened_shard(&self, key: &str) -> Option<Arc<ImmutableShard>> {
        self.load_shard(key).and_then(ImmutableShard::open).map(Arc::new)
    }

    /// Persist `bytes` under `key` and return the freshly opened shard.
    fn store_opened_shard(&self, key: &str, bytes: &[u8]) -> Option<Arc<ImmutableShard>> {
        self.store_shard(key, bytes).and_then(ImmutableShard::open_fresh).map(Arc::new)
    }

    /// Optional hint allowing a store to retain a `Weak<ImmutableShard>` after storing raw bytes
    /// via [`Self::store_shard`] and opening them after releasing unsealed index memory.
    fn cache_opened_shard(&self, _key: &str, _shard: &Arc<ImmutableShard>) {}

    /// Stable repository lineage id for `workspace_root` (for example, hash of canonical git `commondir`),
    /// allowing linked worktrees of the same repository to share cached base shards.
    fn repo_lineage_id(&self, _workspace_root: &str) -> Option<String> {
        None
    }

    /// Record `shard_key` as a recent sealed base shard for `repo_id`, most recent first.
    fn record_repo_shard(&self, _repo_id: &str, _shard_key: &str) {}

    /// Recent sealed base shard keys recorded for `repo_id`, most recent first.
    fn repo_shards(&self, _repo_id: &str) -> Vec<String> {
        Vec::new()
    }

    /// Hint that the process is idle, so the store may let go of what no reader needs. Shards a reader still holds stay
    /// readable: one kept as an owned heap buffer is freed only when its last reader drops it. Returns how many shards
    /// are still held.
    fn advise_idle(&self) -> usize {
        0
    }

    /// Optional verified workspace content reader enabling file-sliced shards (`SEC_CONTENT` omitted on disk).
    fn content_backing(&self) -> Option<Arc<dyn ContentBacking>> {
        None
    }
}

/// An [`IndexShardStore`] in this process's heap, which counts its loads and writes.
#[derive(Default)]
pub struct InMemoryShardStore {
    deltas: Option<Mutex<HashMap<String, Vec<u8>>>>,
    shards: Mutex<HashMap<String, ShardBytes>>,
    opened: Mutex<HashMap<String, Weak<ImmutableShard>>>,
    lineage_ids: Mutex<HashMap<String, String>>,
    repo_shards: Mutex<HashMap<String, Vec<String>>>,
    load_hits: AtomicUsize,
    load_misses: AtomicUsize,
    writes: AtomicUsize,
}

impl InMemoryShardStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// A store that also keeps overlay segments. By default this test store
    /// models base-only hosts, including their full-reseal fallback.
    pub fn with_deltas() -> Self {
        Self { deltas: Some(Mutex::default()), ..Self::default() }
    }

    /// Associate `workspace_root` with repository lineage id `repo_id` for cross-worktree shard lookup in tests.
    pub fn set_repo_lineage(&self, workspace_root: impl Into<String>, repo_id: impl Into<String>) {
        self.lineage_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(workspace_root.into(), repo_id.into());
    }

    /// How many loads found a shard.
    pub fn load_hits(&self) -> usize {
        self.load_hits.load(Ordering::Relaxed)
    }

    /// How many loads found none.
    pub fn load_misses(&self) -> usize {
        self.load_misses.load(Ordering::Relaxed)
    }

    /// How many shards were stored.
    pub fn writes(&self) -> usize {
        self.writes.load(Ordering::Relaxed)
    }

    /// Drop every shard; the counters keep counting.
    pub fn clear(&self) {
        if let Some(deltas) = &self.deltas {
            deltas.lock().unwrap_or_else(PoisonError::into_inner).clear();
        }
        self.shards.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.opened.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }
}

impl IndexShardStore for InMemoryShardStore {
    fn load_delta(&self, key: &str) -> Option<Vec<u8>> {
        self.deltas.as_ref()?.lock().ok()?.get(key).cloned()
    }

    fn store_delta(&self, key: &str, bytes: &[u8]) -> bool {
        let Some(deltas) = &self.deltas else { return false };
        if bytes.is_empty() || bytes.len() > MAX_DELTA_BYTES { return false; }
        deltas.lock().unwrap_or_else(PoisonError::into_inner).insert(key.to_owned(), bytes.to_vec());
        true
    }

    fn load_shard(&self, key: &str) -> Option<ShardBytes> {
        let found = self.shards.lock().unwrap_or_else(PoisonError::into_inner).get(key).cloned();
        let counter = if found.is_some() { &self.load_hits } else { &self.load_misses };
        counter.fetch_add(1, Ordering::Relaxed);
        found
    }

    fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes> {
        let shared: ShardBytes = Arc::new(bytes.to_vec());
        self.shards.lock().unwrap_or_else(PoisonError::into_inner).insert(key.to_owned(), Arc::clone(&shared));
        // Invalidate any previously cached opened shard for this key.
        self.opened.lock().unwrap_or_else(PoisonError::into_inner).remove(key);
        self.writes.fetch_add(1, Ordering::Relaxed);
        Some(shared)
    }

    fn load_opened_shard(&self, key: &str) -> Option<Arc<ImmutableShard>> {
        let cached = self
            .opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .and_then(Weak::upgrade);
        if let Some(shard) = cached {
            self.load_hits.fetch_add(1, Ordering::Relaxed);
            return Some(shard);
        }
        let shard = self.load_shard(key).and_then(ImmutableShard::open).map(Arc::new)?;
        self.cache_opened_shard(key, &shard);
        Some(shard)
    }

    fn store_opened_shard(&self, key: &str, bytes: &[u8]) -> Option<Arc<ImmutableShard>> {
        let shard = self.store_shard(key, bytes).and_then(ImmutableShard::open_fresh).map(Arc::new)?;
        self.cache_opened_shard(key, &shard);
        Some(shard)
    }

    fn cache_opened_shard(&self, key: &str, shard: &Arc<ImmutableShard>) {
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), Arc::downgrade(shard));
    }

    fn repo_lineage_id(&self, workspace_root: &str) -> Option<String> {
        self.lineage_ids.lock().unwrap_or_else(PoisonError::into_inner).get(workspace_root).cloned()
    }

    fn record_repo_shard(&self, repo_id: &str, shard_key: &str) {
        let mut map = self.repo_shards.lock().unwrap_or_else(PoisonError::into_inner);
        let keys = map.entry(repo_id.to_owned()).or_default();
        keys.retain(|k| k != shard_key);
        keys.insert(0, shard_key.to_owned());
        keys.truncate(4);
    }

    fn repo_shards(&self, repo_id: &str) -> Vec<String> {
        self.repo_shards.lock().unwrap_or_else(PoisonError::into_inner).get(repo_id).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_stream_preserves_v17_bytes_and_length() {
        use crate::engine::CodeSearchIndex;
        let mut index = CodeSearchIndex::new();
        for (path, text) in [
            ("src/lib.rs", "pub use crate::utils::do_it as run;\npub fn invoke() { run(); }\n"),
            ("src/utils.rs", "pub fn do_it() {}\n"),
            ("README.md", "Call invoke() from here.\n"),
        ] {
            assert!(index.upsert_file(path, text));
        }
        let store = InMemoryShardStore::new();
        assert!(index.seal_to_shard(&store, "original"));
        let original = store.load_shard("original").unwrap();
        assert_eq!(crate::sha256::sha256_hex(original.as_ref().as_ref()), "3fa68970ed39e656a779a62f3900651bc795a06ab0eecda62523f3daa5b6848a");
        assert!(index.seal_to_shard(&store, "reseal"));
        let resealed = store.load_shard("reseal").unwrap();
        assert_eq!(original.as_ref().as_ref(), resealed.as_ref().as_ref());
    }

    #[test]
    fn in_memory_shard_store_counts_loads_and_writes() {
        let store = InMemoryShardStore::new();
        assert!(store.load_shard("a").is_none());
        let kept = store.store_shard("a", b"abc").expect("the heap keeps it");
        assert_eq!((*kept).as_ref(), b"abc");
        let loaded = store.load_shard("a").expect("stored");
        assert!(Arc::ptr_eq(&kept, &loaded));
        assert_eq!((store.load_hits(), store.load_misses(), store.writes()), (1, 1, 1));
        store.clear();
        assert!(store.load_shard("a").is_none());
        assert_eq!(store.load_misses(), 2);
    }

    #[test]
    fn in_memory_shard_store_shares_weak_opened_shards_and_invalidates_on_overwrite() {
        use crate::engine::shard::{FIELD_COUNT, ShardDocInput, ShardFieldInput, ShardGraphInput, ShardInput, write_shard};
        let input = ShardInput {
            docs: vec![ShardDocInput {
                doc_id: 0,
                path: "src/lib.rs",
                content: b"pub fn alpha() {}
",
                raw_len: 18,
                content_deflated: false,
                precomputed_trigrams: Some(None),
                sha256: None,
                sha256_ascii: None,
                total_lines: 1,
                field_lens: [0; FIELD_COUNT],
                is_test_file: false,
                body_truncated: false,
                class: Default::default(),
                fallback_symbols: &[],
                fallback_symbol_is_test: &[],
            }],
            terms: vec!["alpha"],
            fields: std::array::from_fn(|_| ShardFieldInput {
                total_tokens: 0,
                doc_count: 0,
                postings: Vec::new(),
            }),
            graph: ShardGraphInput::default(),
        };
        let bytes = write_shard(&input).expect("write shard");
        let store = InMemoryShardStore::new();

        let first = store.store_opened_shard("k", &bytes).expect("store opened");
        let second = store.load_opened_shard("k").expect("load opened");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.mapping_identity(), second.mapping_identity());
        assert_eq!((store.load_hits(), store.load_misses(), store.writes()), (1, 0, 1));

        // Overwriting the key invalidates the cached Weak handle.
        let replaced = store.store_opened_shard("k", &bytes).expect("replace opened");
        assert!(!Arc::ptr_eq(&first, &replaced));

        // Dropping all live handles lets the Weak expire cleanly.
        let weak = Arc::downgrade(&replaced);
        drop(first);
        drop(second);
        drop(replaced);
        assert!(weak.upgrade().is_none());
        let reopened = store.load_opened_shard("k").expect("reopen after drop");
        assert_eq!(reopened.doc_count(), 1);
    }
}