//! One verified text cache per mounted shard, shared by that shard's snapshots.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use super::ImmutableShard;
use crate::shard_store::{ContentBacking, IndexShardStore};

const DEFAULT_MAX_CACHED_FILES: usize = 128;
const DEFAULT_MAX_CACHED_BYTES: usize = 8 * 1024 * 1024;
const MAX_CACHED_FILES: usize = 1024;
const MAX_CACHED_BYTES: usize = 32 * 1024 * 1024;

struct LruCache {
    // O(1) lookup by doc id; monotonic `clock` tracks recency for LRU eviction.
    entries: HashMap<u32, (u64, Arc<str>)>,
    total_bytes: usize,
    clock: u64,
    max_files: usize,
    max_bytes: usize,
}

impl LruCache {
    fn with_limits(max_files: usize, max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            clock: 0,
            max_files,
            max_bytes,
        }
    }

    fn get(&mut self, doc: u32) -> Option<Arc<str>> {
        let (stamp, text) = self.entries.get_mut(&doc)?;
        self.clock += 1;
        *stamp = self.clock;
        Some(Arc::clone(text))
    }

    fn insert(&mut self, doc: u32, text: Arc<str>) -> Arc<str> {
        // A concurrent reader may have filled the entry while this reader was verifying it.
        if let Some(hit) = self.get(doc) {
            return hit;
        }
        if self.max_files == 0 || text.len() > self.max_bytes {
            return text;
        }
        while self.entries.len() >= self.max_files
            || self.total_bytes.saturating_add(text.len()) > self.max_bytes
        {
            let Some((&oldest_doc, _)) = self.entries.iter().min_by_key(|(_, (stamp, _))| *stamp)
            else {
                break;
            };
            if let Some((_, evicted)) = self.entries.remove(&oldest_doc) {
                self.total_bytes -= evicted.len();
            }
        }
        self.clock += 1;
        self.total_bytes += text.len();
        self.entries.insert(doc, (self.clock, Arc::clone(&text)));
        text
    }
}

pub(crate) struct ExternalContent {
    backing: Arc<dyn ContentBacking>,
    workspace_root: String,
    max_bytes: usize,
    cache: Mutex<LruCache>,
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
            cache: Mutex::new(LruCache::with_limits(max_files, max_bytes)),
        }
    }

    pub(crate) fn for_store(store: &dyn IndexShardStore, root: Option<&str>) -> Option<Arc<Self>> {
        let root = root?;
        Some(Arc::new(Self::with_limits(
            store.content_backing()?,
            root,
            MAX_CACHED_FILES,
            MAX_CACHED_BYTES,
        )))
    }

    pub(crate) fn get(&self, shard: &ImmutableShard, doc: u32) -> Option<Arc<str>> {
        if let Some(hit) = self.cache.lock().unwrap_or_else(PoisonError::into_inner).get(doc) {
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
        Some(self.cache.lock().unwrap_or_else(PoisonError::into_inner).insert(doc, text))
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.total_bytes
            + cache.entries.capacity() * (size_of::<(u32, (u64, Arc<str>))>() + 1)
            + cache.entries.len() * size_of::<[usize; 2]>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shard_store::ShardBytes;

    struct DummyBacking;

    impl ContentBacking for DummyBacking {
        fn read_verified(&self, _root: &str, _path: &str, _sha256: &[u8; 32]) -> Option<String> {
            None
        }
    }

    struct DummyStore;

    impl IndexShardStore for DummyStore {
        fn load_shard(&self, _key: &str) -> Option<ShardBytes> {
            None
        }

        fn store_shard(&self, _key: &str, _bytes: &[u8]) -> Option<ShardBytes> {
            None
        }

        fn content_backing(&self) -> Option<Arc<dyn ContentBacking>> {
            Some(Arc::new(DummyBacking))
        }
    }

    #[test]
    fn lru_o1_hit_promotes_and_evicts_least_recently_used() {
        let mut cache = LruCache::with_limits(3, 1024);
        let a = cache.insert(0, Arc::from("alpha"));
        let _b = cache.insert(1, Arc::from("beta"));
        let _c = cache.insert(2, Arc::from("gamma"));
        // Re-inserting an already-cached doc returns the existing Arc without duplicating bytes.
        let dup = cache.insert(0, Arc::from("alpha"));
        assert!(Arc::ptr_eq(&a, &dup));
        assert_eq!(cache.total_bytes, "alpha".len() + "beta".len() + "gamma".len());

        // Doc 0 was just promoted, so inserting doc 3 must evict doc 1 (least recently used).
        cache.insert(3, Arc::from("delta"));
        assert_eq!(cache.entries.len(), 3);
        assert!(cache.get(0).is_some());
        assert!(cache.get(1).is_none());
        assert!(cache.get(2).is_some());
        assert!(cache.get(3).is_some());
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

        // Promote doc 0; inserting 6 bytes must evict doc 1 so total_bytes stays <= 10.
        assert!(cache.get(0).is_some());
        cache.insert(2, Arc::from("abcdef"));
        assert_eq!(cache.total_bytes, 10);
        assert!(cache.get(0).is_some());
        assert!(cache.get(1).is_none());
        assert!(cache.get(2).is_some());
    }

    #[test]
    fn for_store_uses_1024_file_and_32_mib_cache_limits() {
        let external = ExternalContent::for_store(&DummyStore, Some("/workspace")).unwrap();
        assert_eq!(external.max_bytes, MAX_CACHED_BYTES);
        assert_eq!(MAX_CACHED_FILES, 1024);
        assert_eq!(MAX_CACHED_BYTES, 32 * 1024 * 1024);

        let mut cache = external.cache.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(cache.max_files, 1024);
        assert_eq!(cache.max_bytes, 32 * 1024 * 1024);
        for id in 0..1024_u32 {
            cache.insert(id, Arc::from("x"));
        }
        assert_eq!(cache.entries.len(), 1024);
        assert_eq!(cache.total_bytes, 1024);
        // Promote doc 0, then insert 1025th entry -> doc 1 evicted, doc 0 preserved.
        assert!(cache.get(0).is_some());
        cache.insert(1024, Arc::from("y"));
        assert_eq!(cache.entries.len(), 1024);
        assert!(cache.get(0).is_some());
        assert!(cache.get(1).is_none());
        assert!(cache.get(1024).is_some());
        drop(cache);
        assert!(external.heap_bytes() > 1024);
    }
}
