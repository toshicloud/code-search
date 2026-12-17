//! One verified text cache per mounted shard, shared by that shard's snapshots.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use super::ImmutableShard;
use crate::shard_store::{ContentBacking, IndexShardStore};

const MAX_CACHED_FILES: usize = 128;
const MAX_CACHED_BYTES: usize = 8 * 1024 * 1024;

#[derive(Default)]
struct LruCache {
    // Least recently used first. The small entry cap bounds the cost of a linear lookup.
    entries: VecDeque<(u32, Arc<str>)>,
    total_bytes: usize,
}

impl LruCache {
    fn get(&mut self, doc: u32) -> Option<Arc<str>> {
        let pos = self.entries.iter().rposition(|&(id, _)| id == doc)?;
        let entry = self.entries.remove(pos)?;
        let text = Arc::clone(&entry.1);
        self.entries.push_back(entry);
        Some(text)
    }

    fn insert(&mut self, doc: u32, text: Arc<str>) -> Arc<str> {
        // A concurrent reader may have filled the entry while this reader was verifying it.
        if let Some(hit) = self.get(doc) {
            return hit;
        }
        while self.entries.len() >= MAX_CACHED_FILES || self.total_bytes + text.len() > MAX_CACHED_BYTES {
            let Some((_, evicted)) = self.entries.pop_front() else { break };
            self.total_bytes -= evicted.len();
        }
        self.total_bytes += text.len();
        self.entries.push_back((doc, Arc::clone(&text)));
        text
    }
}

pub(crate) struct ExternalContent {
    backing: Arc<dyn ContentBacking>,
    workspace_root: String,
    cache: Mutex<LruCache>,
}

impl fmt::Debug for ExternalContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalContent").field("heap_bytes", &self.heap_bytes()).finish_non_exhaustive()
    }
}

impl ExternalContent {
    pub(crate) fn new(backing: Arc<dyn ContentBacking>, workspace_root: impl Into<String>) -> Self {
        Self { backing, workspace_root: workspace_root.into(), cache: Mutex::default() }
    }

    pub(crate) fn for_store(store: &dyn IndexShardStore, root: Option<&str>) -> Option<Arc<Self>> {
        let root = root?;
        Some(Arc::new(Self::new(store.content_backing()?, root)))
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
        if text.len() > MAX_CACHED_BYTES {
            return Some(text);
        }
        Some(self.cache.lock().unwrap_or_else(PoisonError::into_inner).insert(doc, text))
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.total_bytes
            + cache.entries.capacity() * size_of::<(u32, Arc<str>)>()
            + cache.entries.len() * size_of::<[usize; 2]>()
    }
}
