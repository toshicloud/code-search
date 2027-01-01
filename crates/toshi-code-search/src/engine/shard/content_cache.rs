//! Verified external file text caching for file-sliced shards.
//!
//! [`ExternalContent::for_store`] shares one process-wide `(sha256 -> Arc<str>)` LRU capped at
//! 4 MiB / 128 entries across all mounted worktrees while still verifying per-workspace policy
//! and digest via each workspace's [`ContentBacking`] before authorizing access.
//! [`ExternalContent::new`] keeps an isolated per-instance cache for direct unit tests.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use super::ImmutableShard;
use crate::shard_store::{ContentBacking, IndexShardStore};

const DEFAULT_MAX_CACHED_FILES: usize = 128;
const DEFAULT_MAX_CACHED_BYTES: usize = 8 * 1024 * 1024;
const MAX_CACHED_FILES: usize = 128;
const MAX_CACHED_BYTES: usize = 4 * 1024 * 1024;

// Keys link the recency list directly, so a hit or victim removal touches
// only its neighbors. No stale touch records accumulate between evictions.
struct Entry<K> {
    older: Option<K>,
    newer: Option<K>,
    text: Arc<str>,
}

struct LruCache<K> {
    entries: HashMap<K, Entry<K>>,
    oldest: Option<K>,
    newest: Option<K>,
    total_bytes: usize,
    max_files: usize,
    max_bytes: usize,
}

impl<K: Eq + std::hash::Hash + Copy> LruCache<K> {
    fn with_limits(max_files: usize, max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            oldest: None,
            newest: None,
            total_bytes: 0,
            max_files,
            max_bytes,
        }
    }

    fn unlink(&mut self, older: Option<K>, newer: Option<K>) {
        if let Some(k) = older {
            self.entries.get_mut(&k).expect("older entry").newer = newer;
        } else {
            self.oldest = newer;
        }
        if let Some(k) = newer {
            self.entries.get_mut(&k).expect("newer entry").older = older;
        } else {
            self.newest = older;
        }
    }

    fn append(&mut self, key: K) {
        if let Some(k) = self.newest.replace(key) {
            self.entries.get_mut(&k).expect("newest entry").newer = Some(key);
        } else {
            self.oldest = Some(key);
        }
    }

    fn get(&mut self, key: &K) -> Option<Arc<str>> {
        let entry = self.entries.get_mut(key)?;
        let text = Arc::clone(&entry.text);
        if entry.newer.is_some() {
            let older = std::mem::replace(&mut entry.older, self.newest);
            let newer = entry.newer.take();
            self.unlink(older, newer);
            self.append(*key);
        }
        Some(text)
    }

    fn insert(&mut self, key: K, text: Arc<str>) -> Arc<str> {
        // A concurrent reader may have filled the entry while this reader was verifying it.
        if let Some(hit) = self.get(&key) {
            return hit;
        }
        if self.max_files == 0 || text.len() > self.max_bytes {
            return text;
        }
        while self.entries.len() >= self.max_files
            || self.total_bytes.saturating_add(text.len()) > self.max_bytes
        {
            let key = self.oldest.expect("nonempty cache");
            let evicted = self.entries.remove(&key).expect("oldest entry");
            self.unlink(None, evicted.newer);
            self.total_bytes -= evicted.text.len();
        }
        self.total_bytes += text.len();
        self.entries.insert(key, Entry { older: self.newest, newer: None, text: Arc::clone(&text) });
        self.append(key);
        text
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.total_bytes = 0;
        self.oldest = None;
        self.newest = None;
    }

    fn heap_bytes(&self) -> usize {
        self.total_bytes
            + self.entries.capacity() * (size_of::<(K, Entry<K>)>() + 1)
            + self.entries.len() * size_of::<[usize; 2]>()
    }
}

struct VerifiedDocs {
    epoch: u64,
    clock: u64,
    entries: HashMap<u32, (u64, [u8; 32])>,
    max_entries: usize,
}

impl VerifiedDocs {
    fn new(epoch: u64, max_entries: usize) -> Self {
        Self {
            epoch,
            clock: 0,
            entries: HashMap::new(),
            max_entries,
        }
    }

    fn sync_epoch(&mut self, current: u64) {
        if self.epoch != current {
            self.entries.clear();
            self.epoch = current;
        }
    }

    fn contains(&mut self, current: u64, doc: u32, sha256: &[u8; 32]) -> bool {
        self.sync_epoch(current);
        let Some((stamp, cached_sha)) = self.entries.get_mut(&doc) else {
            return false;
        };
        if cached_sha != sha256 {
            return false;
        }
        self.clock += 1;
        *stamp = self.clock;
        true
    }

    fn record(&mut self, expected_epoch: u64, current: u64, doc: u32, sha256: [u8; 32]) {
        self.sync_epoch(current);
        if self.epoch != expected_epoch || self.max_entries == 0 {
            return;
        }
        if let Some((stamp, cached_sha)) = self.entries.get_mut(&doc) {
            self.clock += 1;
            *stamp = self.clock;
            *cached_sha = sha256;
            return;
        }
        while self.entries.len() >= self.max_entries {
            let Some((&oldest_doc, _)) = self.entries.iter().min_by_key(|(_, (stamp, _))| *stamp)
            else {
                break;
            };
            self.entries.remove(&oldest_doc);
        }
        self.clock += 1;
        self.entries.insert(doc, (self.clock, sha256));
    }

    fn heap_bytes(&self) -> usize {
        self.entries.capacity() * (size_of::<(u32, (u64, [u8; 32]))>() + 1)
    }
}

static SHARED_CONTENT_CACHE: OnceLock<Mutex<LruCache<[u8; 32]>>> = OnceLock::new();
static SHARED_CONTENT_EPOCH: AtomicU64 = AtomicU64::new(0);

fn shared_cache() -> &'static Mutex<LruCache<[u8; 32]>> {
    SHARED_CONTENT_CACHE.get_or_init(|| Mutex::new(LruCache::with_limits(MAX_CACHED_FILES, MAX_CACHED_BYTES)))
}

fn current_epoch() -> u64 {
    SHARED_CONTENT_EPOCH.load(Ordering::Acquire)
}

/// Drops all entries from the process-wide shared external content cache and invalidates
/// per-workspace authorization records so subsequent reads re-verify against their backing.
pub fn clear_shared_content_cache() {
    SHARED_CONTENT_EPOCH.fetch_add(1, Ordering::Release);
    if let Some(cache) = SHARED_CONTENT_CACHE.get() {
        cache.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }
}

enum CacheMode {
    Local(Mutex<LruCache<u32>>),
    Shared(Mutex<VerifiedDocs>),
}

pub(crate) struct ExternalContent {
    backing: Arc<dyn ContentBacking>,
    workspace_root: String,
    max_bytes: usize,
    mode: CacheMode,
}

impl fmt::Debug for ExternalContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalContent").field("heap_bytes", &self.heap_bytes()).finish_non_exhaustive()
    }
}

impl ExternalContent {
    pub(crate) fn new(backing: Arc<dyn ContentBacking>, workspace_root: impl Into<String>) -> Self {
        Self::with_limits(backing, workspace_root, DEFAULT_MAX_CACHED_FILES, DEFAULT_MAX_CACHED_BYTES)
    }

    pub(crate) fn with_limits(
        backing: Arc<dyn ContentBacking>,
        workspace_root: impl Into<String>,
        max_files: usize,
        max_bytes: usize,
    ) -> Self {
        Self {
            backing,
            workspace_root: workspace_root.into(),
            max_bytes,
            mode: CacheMode::Local(Mutex::new(LruCache::with_limits(max_files, max_bytes))),
        }
    }

    pub(crate) fn for_store(store: &dyn IndexShardStore, root: Option<&str>) -> Option<Arc<Self>> {
        let root = root?;
        Some(Arc::new(Self {
            backing: store.content_backing()?,
            workspace_root: root.to_owned(),
            max_bytes: MAX_CACHED_BYTES,
            mode: CacheMode::Shared(Mutex::new(VerifiedDocs::new(current_epoch(), MAX_CACHED_FILES))),
        }))
    }

    pub(crate) fn read_direct(&self, path: &str, digest: &[u8; 32]) -> Option<String> {
        self.backing.read_verified(&self.workspace_root, path, digest)
    }

    pub(crate) fn get(&self, shard: &ImmutableShard, doc: u32) -> Option<Arc<str>> {
        match &self.mode {
            CacheMode::Local(cache) => {
                if let Some(hit) = cache.lock().unwrap_or_else(PoisonError::into_inner).get(&doc) {
                    return Some(hit);
                }
                // Never hold the cache lock while waiting for the host.
                let path = shard.path(doc)?;
                let sha256 = shard.doc(doc)?.sha256?;
                let text = self.backing.read_verified(&self.workspace_root, path, &sha256)?;
                let text: Arc<str> = Arc::from(text);
                if text.len() > self.max_bytes {
                    return Some(text);
                }
                Some(cache.lock().unwrap_or_else(PoisonError::into_inner).insert(doc, text))
            }
            CacheMode::Shared(verified) => {
                let path = shard.path(doc)?;
                let sha256 = shard.doc(doc)?.sha256?;
                let epoch = current_epoch();
                let already_verified = verified
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains(epoch, doc, &sha256);
                if already_verified
                    && let Some(hit) = shared_cache().lock().unwrap_or_else(PoisonError::into_inner).get(&sha256)
                {
                    return Some(hit);
                }
                // Never hold any cache lock while waiting for the host. Every unverified lookup or
                // shared-cache miss validates workspace policy and digest via this workspace's backing.
                let text = self.backing.read_verified(&self.workspace_root, path, &sha256)?;
                let text: Arc<str> = Arc::from(text);
                if text.len() > self.max_bytes || current_epoch() != epoch {
                    return Some(text);
                }
                let shared_arc = {
                    let mut cache = shared_cache().lock().unwrap_or_else(PoisonError::into_inner);
                    if current_epoch() != epoch {
                        return Some(text);
                    }
                    cache.insert(sha256, text)
                };
                verified
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record(epoch, current_epoch(), doc, sha256);
                Some(shared_arc)
            }
        }
    }

    /// Read and verify content for an unsealed external-backed document using its path and raw SHA-256 digest.
    pub(crate) fn get_by_path_sha256(&self, path: &str, sha256: &[u8; 32]) -> Option<Arc<str>> {
        let epoch = current_epoch();
        let text = self.backing.read_verified(&self.workspace_root, path, sha256)?;
        let text: Arc<str> = Arc::from(text);
        if text.len() > self.max_bytes {
            return Some(text);
        }
        match &self.mode {
            CacheMode::Local(_) => Some(text),
            CacheMode::Shared(_) => {
                if current_epoch() != epoch {
                    return Some(text);
                }
                let mut cache = shared_cache().lock().unwrap_or_else(PoisonError::into_inner);
                if current_epoch() != epoch {
                    return Some(text);
                }
                Some(cache.insert(*sha256, text))
            }
        }
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        match &self.mode {
            CacheMode::Local(cache) => cache.lock().unwrap_or_else(PoisonError::into_inner).heap_bytes(),
            CacheMode::Shared(verified) => {
                let mut guard = verified.lock().unwrap_or_else(PoisonError::into_inner);
                guard.sync_epoch(current_epoch());
                guard.heap_bytes()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    use super::*;
    use crate::engine::shard::{
        FIELD_COUNT, ShardDocInput, ShardFieldInput, ShardGraphInput, ShardInput,
        write_shard_file_sliced,
    };
    use crate::sha256::sha256_bytes;
    use crate::shard_store::ShardBytes;

    static SHARED_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct DummyBacking;

    impl ContentBacking for DummyBacking {
        fn read_verified(&self, _root: &str, _path: &str, _sha256: &[u8; 32]) -> Option<String> {
            None
        }
    }

    struct PolicyBacking {
        expected_root: String,
        text: String,
        digest: [u8; 32],
        allow: bool,
        reads: AtomicUsize,
    }

    impl PolicyBacking {
        fn new(expected_root: &str, text: &str, allow: bool) -> Self {
            Self {
                expected_root: expected_root.to_owned(),
                text: text.to_owned(),
                digest: sha256_bytes(text.as_bytes()),
                allow,
                reads: AtomicUsize::new(0),
            }
        }

        fn reads(&self) -> usize {
            self.reads.load(AtomicOrdering::Relaxed)
        }
    }

    impl ContentBacking for PolicyBacking {
        fn read_verified(&self, root: &str, _path: &str, expected: &[u8; 32]) -> Option<String> {
            assert_eq!(root, self.expected_root);
            self.reads.fetch_add(1, AtomicOrdering::Relaxed);
            if !self.allow || expected != &self.digest {
                return None;
            }
            Some(self.text.clone())
        }
    }

    struct StoreWithBacking(Arc<dyn ContentBacking>);

    impl IndexShardStore for StoreWithBacking {
        fn load_shard(&self, _key: &str) -> Option<ShardBytes> {
            None
        }

        fn store_shard(&self, _key: &str, _bytes: &[u8]) -> Option<ShardBytes> {
            None
        }

        fn content_backing(&self) -> Option<Arc<dyn ContentBacking>> {
            Some(Arc::clone(&self.0))
        }
    }

    fn single_file_shard(path: &str, text: &str) -> ImmutableShard {
        let input = ShardInput {
            docs: vec![ShardDocInput {
                doc_id: 0,
                path,
                content: text.as_bytes(),
                raw_len: text.len(),
                content_deflated: false,
                precomputed_trigrams: Some(None),
                sha256: Some(sha256_bytes(text.as_bytes())),
                sha256_ascii: None,
                total_lines: text.lines().count(),
                field_lens: [0; FIELD_COUNT],
                is_test_file: false,
                body_truncated: false,
                class: Default::default(),
                fallback_symbols: &[],
                fallback_symbol_is_test: &[],
            }],
            terms: Vec::new(),
            fields: std::array::from_fn(|_| ShardFieldInput {
                total_tokens: 0,
                doc_count: 0,
                postings: Vec::new(),
            }),
            graph: ShardGraphInput::default(),
        };
        let bytes = write_shard_file_sliced(&input, &[]).expect("write sliced shard");
        ImmutableShard::open(Arc::new(bytes)).expect("open sliced shard")
    }

    #[test]
    fn lru_o1_hit_promotes_and_evicts_least_recently_used() {
        let mut cache = LruCache::with_limits(3, 1024);
        let a = cache.insert(0, Arc::from("alpha"));
        let _b = cache.insert(1, Arc::from("beta"));
        let _c = cache.insert(2, Arc::from("gamma"));
        // Re-inserting an already-cached key returns the existing Arc without duplicating bytes.
        let dup = cache.insert(0, Arc::from("alpha"));
        assert!(Arc::ptr_eq(&a, &dup));
        assert_eq!(cache.total_bytes, "alpha".len() + "beta".len() + "gamma".len());

        // Key 0 was just promoted, so inserting key 3 must evict key 1 (least recently used).
        cache.insert(3, Arc::from("delta"));
        assert_eq!(cache.entries.len(), 3);
        assert!(cache.get(&0).is_some());
        assert!(cache.get(&1).is_none());
        assert!(cache.get(&2).is_some());
        assert!(cache.get(&3).is_some());
        assert_eq!(cache.total_bytes, "alpha".len() + "gamma".len() + "delta".len());
    }

    #[test]
    fn lru_evicts_to_byte_budget_and_skips_oversized_entries() {
        let mut cache = LruCache::with_limits(16, 10);
        cache.insert(0, Arc::from("1234"));
        cache.insert(1, Arc::from("5678"));
        assert_eq!(cache.total_bytes, 8);
        // Oversized entry is returned untouched without evicting cached entries.
        let big = cache.insert(99, Arc::from("01234567890"));
        assert_eq!(&*big, "01234567890");
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.total_bytes, 8);

        // Promote key 0; inserting 6 bytes must evict key 1 so total_bytes stays <= 10.
        assert!(cache.get(&0).is_some());
        cache.insert(2, Arc::from("abcdef"));
        assert_eq!(cache.total_bytes, 10);
        assert!(cache.get(&0).is_some());
        assert!(cache.get(&1).is_none());
        assert!(cache.get(&2).is_some());
    }

    #[test]
    fn for_store_uses_shared_128_file_and_4_mib_cache_limits() {
        let store = StoreWithBacking(Arc::new(DummyBacking));
        let external = ExternalContent::for_store(&store, Some("/workspace")).unwrap();
        assert_eq!(external.max_bytes, MAX_CACHED_BYTES);
        assert_eq!(MAX_CACHED_FILES, 128);
        assert_eq!(MAX_CACHED_BYTES, 4 * 1024 * 1024);

        let mut cache = LruCache::<[u8; 32]>::with_limits(MAX_CACHED_FILES, MAX_CACHED_BYTES);
        let key = |id: u32| {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&id.to_le_bytes());
            k
        };
        for id in 0..128_u32 {
            cache.insert(key(id), Arc::from("x"));
        }
        assert_eq!(cache.entries.len(), 128);
        assert_eq!(cache.total_bytes, 128);
        // Promote key 0, then insert the 129th entry -> key 1 evicted, key 0 preserved.
        assert!(cache.get(&key(0)).is_some());
        cache.insert(key(128), Arc::from("y"));
        assert_eq!(cache.entries.len(), 128);
        assert!(cache.get(&key(0)).is_some());
        assert!(cache.get(&key(1)).is_none());
        assert!(cache.get(&key(128)).is_some());
        assert!(cache.heap_bytes() > cache.total_bytes);
        let full: Arc<str> = Arc::from("x".repeat(MAX_CACHED_BYTES));
        cache.insert(key(129), full);
        assert_eq!(cache.total_bytes, MAX_CACHED_BYTES);
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.oldest, Some(key(129)));
        assert_eq!(cache.newest, cache.oldest);
    }

    #[test]
    fn for_store_shares_arc_across_workspaces_and_enforces_policy_and_digest() {
        let _guard = SHARED_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        clear_shared_content_cache();

        let text = "pub fn shared_content_cache_entry() -> usize { 42 }\n";
        let shard_a = single_file_shard("src/lib.rs", text);
        let shard_b = single_file_shard("src/lib.rs", text);
        let shard_denied = single_file_shard("src/lib.rs", text);
        let shard_mismatch = single_file_shard("src/lib.rs", text);

        let backing_a = Arc::new(PolicyBacking::new("/ws-a", text, true));
        let backing_b = Arc::new(PolicyBacking::new("/ws-b", text, true));
        let backing_denied = Arc::new(PolicyBacking::new("/ws-denied", text, false));
        let backing_mismatch = Arc::new(PolicyBacking::new("/ws-mismatch", "pub fn tampered() {}\n", true));

        let ext_a = ExternalContent::for_store(&StoreWithBacking(backing_a.clone()), Some("/ws-a")).unwrap();
        let ext_b = ExternalContent::for_store(&StoreWithBacking(backing_b.clone()), Some("/ws-b")).unwrap();
        let ext_denied = ExternalContent::for_store(&StoreWithBacking(backing_denied.clone()), Some("/ws-denied")).unwrap();
        let ext_mismatch = ExternalContent::for_store(&StoreWithBacking(backing_mismatch.clone()), Some("/ws-mismatch")).unwrap();

        let arc_a = ext_a.get(&shard_a, 0).expect("ws-a allowed");
        let arc_b = ext_b.get(&shard_b, 0).expect("ws-b allowed");
        assert!(Arc::ptr_eq(&arc_a, &arc_b), "identical sha256 must share one Arc<str>");
        assert_eq!(backing_a.reads(), 1);
        assert_eq!(backing_b.reads(), 1);

        // Repeat reads in both workspaces hit the shared cache with zero additional backing reads.
        assert!(Arc::ptr_eq(&arc_a, &ext_a.get(&shard_a, 0).unwrap()));
        assert!(Arc::ptr_eq(&arc_b, &ext_b.get(&shard_b, 0).unwrap()));
        assert_eq!(backing_a.reads(), 1);
        assert_eq!(backing_b.reads(), 1);

        // Per-workspace policy denial and digest mismatch must NEVER bypass via the shared cache.
        assert!(ext_denied.get(&shard_denied, 0).is_none());
        assert_eq!(backing_denied.reads(), 1);
        assert!(ext_mismatch.get(&shard_mismatch, 0).is_none());
        assert_eq!(backing_mismatch.reads(), 1);

        // Clearing the shared cache forces re-verification on subsequent reads.
        clear_shared_content_cache();
        let arc_a2 = ext_a.get(&shard_a, 0).expect("ws-a re-verified");
        assert_eq!(&*arc_a2, text);
        assert_eq!(backing_a.reads(), 2);
    }
}