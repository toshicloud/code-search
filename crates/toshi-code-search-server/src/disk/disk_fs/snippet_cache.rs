//! Bounded racy-safe cache of verified regular-file text for [`DiskContentBacking::read_verified`].
//!
//! Callers still validate workspace root identity and every parent/leaf via `O_NOFOLLOW` before
//! consulting this cache, and only entries strictly older than `RACY_WINDOW_NS` are cached or hit.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use super::{StatKey, stat_is_past_racy_window};

const MAX_FILES: usize = 128;
const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENTRY_BYTES: usize = 256 * 1024;

type CacheKey = (StatKey, [u8; 32]);

struct SnippetCache {
    entries: HashMap<CacheKey, (Arc<str>, bool)>,
    order: VecDeque<CacheKey>,
    total_bytes: usize,
}

impl SnippetCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_bytes: 0,
        }
    }

    fn get(&mut self, key: &CacheKey) -> Option<Arc<str>> {
        let (text, referenced) = self.entries.get_mut(key)?;
        *referenced = true;
        Some(Arc::clone(text))
    }

    fn insert(&mut self, key: CacheKey, text: Arc<str>) {
        let len = text.len();
        if len > MAX_ENTRY_BYTES {
            return;
        }
        if let Some((existing, referenced)) = self.entries.get_mut(&key) {
            *referenced = true;
            let _ = existing;
            return;
        }
        while self.entries.len() >= MAX_FILES || self.total_bytes.saturating_add(len) > MAX_TOTAL_BYTES {
            let Some(candidate) = self.order.pop_front() else {
                break;
            };
            if let Some((evicted, referenced)) = self.entries.get_mut(&candidate) {
                if *referenced {
                    *referenced = false;
                    self.order.push_back(candidate);
                } else {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
                    self.entries.remove(&candidate);
                }
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries.insert(key, (text, true));
        self.order.push_back(key);
    }
}

static VERIFIED_SNIPPETS: OnceLock<Mutex<SnippetCache>> = OnceLock::new();

fn cache() -> &'static Mutex<SnippetCache> {
    VERIFIED_SNIPPETS.get_or_init(|| Mutex::new(SnippetCache::new()))
}

pub(super) fn get(st: &libc::stat, sha256: &[u8; 32], now_ns: Option<i128>) -> Option<String> {
    let now_ns = now_ns?;
    if !stat_is_past_racy_window(st, now_ns) {
        return None;
    }
    let key = (StatKey::from_stat(st)?, *sha256);
    let text = cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)?;
    Some(text.as_ref().to_owned())
}

pub(super) fn insert(st: &libc::stat, sha256: [u8; 32], text: &str, now_ns: Option<i128>) {
    let Some(now_ns) = now_ns else { return };
    if text.len() > MAX_ENTRY_BYTES
        || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || !stat_is_past_racy_window(st, now_ns)
    {
        return;
    }
    let Some(stat_key) = StatKey::from_stat(st) else {
        return;
    };
    cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert((stat_key, sha256), Arc::from(text));
}

pub(super) fn clear() {
    if let Some(c) = VERIFIED_SNIPPETS.get() {
        *c.lock().unwrap_or_else(PoisonError::into_inner) = SnippetCache::new();
    }
}

#[cfg(test)]
pub(super) fn len() -> usize {
    VERIFIED_SNIPPETS
        .get()
        .map_or(0, |c| c.lock().unwrap_or_else(PoisonError::into_inner).entries.len())
}
