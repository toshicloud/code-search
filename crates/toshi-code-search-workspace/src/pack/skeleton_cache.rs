//! Bounded outline and digest caches for indexless skeleton requests.

use super::*;

/// Maximum file outlines retained in the process-wide indexless skeleton LRU cache.
const SKELETON_CACHE_MAX_ENTRIES: usize = 256;
/// Maximum estimated heap bytes retained in the process-wide indexless skeleton LRU cache.
const SKELETON_CACHE_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum absolute-path-to-digest hints retained for zero-read `verify_digests` checks.
const SKELETON_PATH_CACHE_MAX_ENTRIES: usize = 256;
/// Cached structural outline for one `(rel_path, raw_content_sha256)` pair.
pub(in crate::pack::code_search) struct CachedFileOutline {
    pub(in crate::pack::code_search) raw_len: usize,
    pub(in crate::pack::code_search) text_len: usize,
    pub(in crate::pack::code_search) total_lines: usize,
    /// Pre-sorted, pre-clipped (`LINE_BYTES`) symbol lines without trailing `\n`.
    pub(in crate::pack::code_search) symbol_lines: Vec<String>,
    pub(in crate::pack::code_search) approx_bytes: usize,
}

struct CachedOutlineEntry {
    outline: Arc<CachedFileOutline>,
    last_used: u64,
}

struct CachedPathEntry {
    rel: String,
    digest: String,
    sha256: [u8; 32],
    last_used: u64,
}

pub(in crate::pack::code_search) struct SkeletonFileCache {
    outlines: HashMap<(String, [u8; 32]), CachedOutlineEntry>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
    path_digests: HashMap<String, CachedPathEntry>,
    max_path_entries: usize,
    clock: u64,
}

impl SkeletonFileCache {
    pub(in crate::pack::code_search) fn new(
        max_entries: usize,
        max_bytes: usize,
        max_path_entries: usize,
    ) -> Self {
        Self {
            outlines: HashMap::new(),
            total_bytes: 0,
            max_entries,
            max_bytes,
            path_digests: HashMap::new(),
            max_path_entries,
            clock: 0,
        }
    }

    fn clear(&mut self) {
        *self = Self::new(self.max_entries, self.max_bytes, self.max_path_entries);
    }

    pub(in crate::pack::code_search) fn get_outline(
        &mut self,
        rel: &str,
        sha256: &[u8; 32],
    ) -> Option<Arc<CachedFileOutline>> {
        let key = (rel.to_owned(), *sha256);
        let entry = self.outlines.get_mut(&key)?;
        self.clock += 1;
        entry.last_used = self.clock;
        Some(Arc::clone(&entry.outline))
    }

    pub(super) fn lookup_path_outline(
        &mut self,
        abs: &str,
        rel: &str,
    ) -> Option<(String, Arc<CachedFileOutline>)> {
        let (digest, sha256) = {
            let path_entry = self.path_digests.get_mut(abs)?;
            if path_entry.rel != rel {
                return None;
            }
            self.clock += 1;
            path_entry.last_used = self.clock;
            (path_entry.digest.clone(), path_entry.sha256)
        };
        let outline = self.get_outline(rel, &sha256)?;
        Some((digest, outline))
    }

    pub(in crate::pack::code_search) fn insert_outline(
        &mut self,
        rel: String,
        sha256: [u8; 32],
        outline: Arc<CachedFileOutline>,
    ) {
        if self.max_entries == 0 || outline.approx_bytes > self.max_bytes {
            return;
        }
        let key = (rel, sha256);
        if let Some(existing) = self.outlines.get_mut(&key) {
            self.total_bytes = self
                .total_bytes
                .saturating_sub(existing.outline.approx_bytes)
                .saturating_add(outline.approx_bytes);
            self.clock += 1;
            existing.outline = outline;
            existing.last_used = self.clock;
            return;
        }
        while self.outlines.len() >= self.max_entries
            || self.total_bytes.saturating_add(outline.approx_bytes) > self.max_bytes
        {
            let Some(victim) = self
                .outlines
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.outlines.remove(&victim) {
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(removed.outline.approx_bytes);
            }
        }
        self.clock += 1;
        self.total_bytes = self.total_bytes.saturating_add(outline.approx_bytes);
        self.outlines.insert(
            key,
            CachedOutlineEntry {
                outline,
                last_used: self.clock,
            },
        );
    }

    pub(super) fn record_path_digest(&mut self, abs: String, rel: String, sha256: [u8; 32]) {
        if self.max_path_entries == 0 {
            return;
        }
        let digest = format!("sha256:{}", hex_encode_32(&sha256));
        if let Some(existing) = self.path_digests.get_mut(&abs) {
            self.clock += 1;
            existing.rel = rel;
            existing.digest = digest;
            existing.sha256 = sha256;
            existing.last_used = self.clock;
            return;
        }
        while self.path_digests.len() >= self.max_path_entries {
            let Some(victim) = self
                .path_digests
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.path_digests.remove(&victim);
        }
        self.clock += 1;
        self.path_digests.insert(
            abs,
            CachedPathEntry {
                rel,
                digest,
                sha256,
                last_used: self.clock,
            },
        );
    }
}

static SKELETON_FILE_CACHE: OnceLock<Mutex<SkeletonFileCache>> = OnceLock::new();

/// Drop cached file outlines and path-to-digest hints when the host goes idle.
pub fn clear_skeleton_file_cache() {
    if let Some(cache) = SKELETON_FILE_CACHE.get() {
        cache.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }
}

#[test]
fn clearing_skeletons_releases_outlines_and_path_hints() {
    let mut cache = SkeletonFileCache::new(2, 1024, 2);
    let outline = Arc::new(CachedFileOutline {
        raw_len: 1,
        text_len: 1,
        total_lines: 1,
        symbol_lines: vec![],
        approx_bytes: 64,
    });
    cache.insert_outline("lib.rs".into(), [1; 32], outline.clone());
    cache.record_path_digest("/repo/lib.rs".into(), "lib.rs".into(), [1; 32]);
    assert!(
        cache
            .lookup_path_outline("/repo/lib.rs", "lib.rs")
            .is_some()
    );
    cache.clear();
    assert_eq!(Arc::strong_count(&outline), 1);
    assert!(cache.path_digests.is_empty());
    assert_eq!(cache.total_bytes, 0);
}

pub(super) fn skeleton_file_cache() -> &'static Mutex<SkeletonFileCache> {
    SKELETON_FILE_CACHE.get_or_init(|| {
        Mutex::new(SkeletonFileCache::new(
            SKELETON_CACHE_MAX_ENTRIES,
            SKELETON_CACHE_MAX_BYTES,
            SKELETON_PATH_CACHE_MAX_ENTRIES,
        ))
    })
}

pub(super) fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
