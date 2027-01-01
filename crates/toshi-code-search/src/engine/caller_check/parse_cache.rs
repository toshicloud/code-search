//! Bounded process-wide content-addressed LRU cache for parsed tree-sitter trees used by caller-check.

use std::collections::HashMap;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::sync::{Mutex, OnceLock, PoisonError};

use tree_sitter::Tree;

use super::super::ast::AstLang;
use crate::sha256::sha256_bytes;

/// Maximum parsed syntax trees retained in the process-wide caller-check parse cache.
pub(super) const MAX_CACHED_TREES: usize = 16;
/// Bound dense syntax independently of the size of the source text.
pub(super) const MAX_CACHED_CST_NODES: usize = 32_000;
pub(super) const MAX_CACHED_SRC_BYTES: usize = 1024 * 1024;
/// Files larger than this (`512 KiB`) bypass the cache so a single huge file never flushes smaller entries.
pub(super) const MAX_SINGLE_FILE_BYTES: usize = 512 * 1024;

type CacheKey = ([u8; 32], AstLang);

struct Entry {
    tree: Tree,
    src_bytes: usize,
    nodes: usize,
    last_used: u64,
    #[cfg(test)]
    hits: u64,
}

pub(super) struct TreeLru {
    entries: HashMap<CacheKey, Entry>,
    total_src_bytes: usize,
    total_nodes: usize,
    clock: u64,
    max_trees: usize,
    max_src_bytes: usize,
    max_single_file_bytes: usize,
}

impl TreeLru {
    fn new() -> Self {
        Self::with_limits(
            MAX_CACHED_TREES,
            MAX_CACHED_SRC_BYTES,
            MAX_SINGLE_FILE_BYTES,
        )
    }

    fn with_limits(max_trees: usize, max_src_bytes: usize, max_single_file_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            total_src_bytes: 0,
            total_nodes: 0,
            clock: 0,
            max_trees,
            max_src_bytes,
            max_single_file_bytes,
        }
    }

    fn get(&mut self, key: &CacheKey) -> Option<Tree> {
        let entry = self.entries.get_mut(key)?;
        self.clock += 1;
        entry.last_used = self.clock;
        #[cfg(test)]
        {
            entry.hits += 1;
        }
        Some(entry.tree.clone())
    }

    fn insert(&mut self, key: CacheKey, src_bytes: usize, tree: Tree) {
        let nodes = tree.root_node().descendant_count();
        if self.max_trees == 0
            || nodes > MAX_CACHED_CST_NODES
            || src_bytes > self.max_single_file_bytes
            || src_bytes > self.max_src_bytes
        {
            return;
        }
        if let Some(existing) = self.entries.get_mut(&key) {
            self.clock += 1;
            existing.last_used = self.clock;
            return;
        }
        while self.entries.len() >= self.max_trees
            || self.total_nodes + nodes > MAX_CACHED_CST_NODES
            || self.total_src_bytes.saturating_add(src_bytes) > self.max_src_bytes
        {
            let Some((&victim, _)) = self.entries.iter().min_by_key(|(_, entry)| entry.last_used)
            else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&victim) {
                self.total_src_bytes -= evicted.src_bytes;
                self.total_nodes -= evicted.nodes;
            }
        }
        self.clock += 1;
        self.total_src_bytes += src_bytes;
        self.total_nodes += nodes;
        self.entries.insert(
            key,
            Entry {
                tree,
                src_bytes,
                nodes,
                last_used: self.clock,
                #[cfg(test)]
                hits: 0,
            },
        );
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.total_src_bytes = 0;
        self.total_nodes = 0;
    }
}

static CACHE: OnceLock<Mutex<TreeLru>> = OnceLock::new();

#[cfg(test)]
static TEST_HITS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_MISSES: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_CACHE_LOCK: RwLock<()> = RwLock::new(());

#[cfg(test)]
pub(super) fn test_shared_guard() -> RwLockReadGuard<'static, ()> {
    TEST_CACHE_LOCK.read().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
fn test_exclusive_guard() -> RwLockWriteGuard<'static, ()> {
    TEST_CACHE_LOCK.write().unwrap_or_else(PoisonError::into_inner)
}

fn global_cache() -> &'static Mutex<TreeLru> {
    CACHE.get_or_init(|| Mutex::new(TreeLru::new()))
}

/// Drops every cached tree-sitter CST from the process-wide caller-check parse cache.
pub fn clear_caller_parse_cache() {
    if let Some(cache) = CACHE.get() {
        cache.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }
}

/// Look up `(sha256, lang)` in the bounded parse cache, reusing `precomputed_sha256` when supplied
/// instead of re-hashing `content`, falling back to `parse_fn` outside the cache lock on a miss,
/// and caching only successful parses within [`MAX_SINGLE_FILE_BYTES`].
pub(super) fn parse_cached_with_hash(
    lang: AstLang,
    content: &str,
    precomputed_sha256: Option<[u8; 32]>,
    parse_fn: impl FnOnce() -> Option<Tree>,
) -> Option<Tree> {
    if content.len() > MAX_SINGLE_FILE_BYTES {
        #[cfg(test)]
        TEST_MISSES.fetch_add(1, Ordering::Relaxed);
        return parse_fn();
    }
    let digest = precomputed_sha256.unwrap_or_else(|| sha256_bytes(content.as_bytes()));
    let key = (digest, lang);
    if let Some(tree) = global_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        #[cfg(test)]
        TEST_HITS.fetch_add(1, Ordering::Relaxed);
        return Some(tree);
    }
    #[cfg(test)]
    TEST_MISSES.fetch_add(1, Ordering::Relaxed);
    let tree = parse_fn()?;
    global_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, content.len(), tree.clone());
    Some(tree)
}

/// Look up `(sha256(content), lang)` in the bounded parse cache, falling back to `parse_fn` outside
/// the cache lock on a miss and caching only successful parses within [`MAX_SINGLE_FILE_BYTES`].
#[cfg(test)]
pub(super) fn parse_cached(
    lang: AstLang,
    content: &str,
    parse_fn: impl FnOnce() -> Option<Tree>,
) -> Option<Tree> {
    parse_cached_with_hash(lang, content, None, parse_fn)
}

#[cfg(test)]
pub(super) fn test_stats() -> (u64, u64) {
    (
        TEST_HITS.load(Ordering::Relaxed),
        TEST_MISSES.load(Ordering::Relaxed),
    )
}

#[cfg(test)]
pub(super) fn entry_hits_for_test(lang: AstLang, content: &str) -> Option<u64> {
    let key = (sha256_bytes(content.as_bytes()), lang);
    global_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entries
        .get(&key)
        .map(|entry| entry.hits)
}

#[cfg(test)]
mod tests {
    use tree_sitter::Parser;

    use super::*;

    fn parse_rust(src: &str) -> Tree {
        let mut parser = Parser::new();
        parser.set_language(&AstLang::Rust.grammar()).unwrap();
        parser.parse(src, None).unwrap()
    }

    #[test]
    fn tree_and_lru_are_send_and_clones_survive_eviction() {
        fn assert_send<T: Send>() {}
        assert_send::<Tree>();
        assert_send::<TreeLru>();

        let src = "pub fn cached_clone_check() -> usize { 42 }\n";
        let key = (sha256_bytes(src.as_bytes()), AstLang::Rust);
        let mut lru = TreeLru::with_limits(1, 1024, 1024);
        lru.insert(key, src.len(), parse_rust(src));
        let cloned = lru.get(&key).expect("cache hit");
        let other = "pub fn evictor_fn() {}\n";
        lru.insert(
            (sha256_bytes(other.as_bytes()), AstLang::Rust),
            other.len(),
            parse_rust(other),
        );
        assert!(lru.get(&key).is_none());
        assert_eq!(cloned.root_node().kind(), "source_file");
    }

    #[test]
    fn tree_lru_respects_max_trees_and_lru_order() {
        let mut lru = TreeLru::with_limits(3, 1024 * 1024, 1024);
        let sources = [
            "pub fn f0() {}\n",
            "pub fn f1() {}\n",
            "pub fn f2() {}\n",
            "pub fn f3() {}\n",
        ];
        let keys: Vec<_> = sources
            .iter()
            .map(|s| (sha256_bytes(s.as_bytes()), AstLang::Rust))
            .collect();
        for i in 0..3 {
            lru.insert(keys[i], sources[i].len(), parse_rust(sources[i]));
        }
        // Touch key 0 so key 1 becomes the least recently used entry.
        assert!(lru.get(&keys[0]).is_some());
        lru.insert(keys[3], sources[3].len(), parse_rust(sources[3]));

        assert_eq!(lru.entries.len(), 3);
        assert!(lru.entries.contains_key(&keys[0]));
        assert!(
            !lru.entries.contains_key(&keys[1]),
            "LRU entry must be evicted"
        );
        assert!(lru.entries.contains_key(&keys[2]));
        assert!(lru.entries.contains_key(&keys[3]));
        assert_eq!(
            lru.total_src_bytes,
            sources[0].len() + sources[2].len() + sources[3].len()
        );
    }

    #[test]
    fn tree_lru_respects_max_src_bytes_and_single_file_cap() {
        let a = "pub fn alpha_cap_fn() { let x = 1; }\n"; // 37 bytes
        let b = "pub fn beta_cap_fn()  { let y = 2; }\n"; // 37 bytes
        let c = "pub fn gamma_cap_fn() { let z = 3; }\n"; // 37 bytes
        let huge = format!("pub fn huge_cap_fn() {{ /* {} */ }}\n", "x".repeat(40));
        let mut lru = TreeLru::with_limits(16, 80, 50);

        let ka = (sha256_bytes(a.as_bytes()), AstLang::Rust);
        let kb = (sha256_bytes(b.as_bytes()), AstLang::Rust);
        let kc = (sha256_bytes(c.as_bytes()), AstLang::Rust);
        let kh = (sha256_bytes(huge.as_bytes()), AstLang::Rust);

        lru.insert(ka, a.len(), parse_rust(a));
        lru.insert(kb, b.len(), parse_rust(b));
        assert_eq!(lru.entries.len(), 2);
        assert_eq!(lru.total_src_bytes, a.len() + b.len());

        // Oversized single file must bypass cache without evicting existing entries.
        lru.insert(kh, huge.len(), parse_rust(&huge));
        assert!(!lru.entries.contains_key(&kh));
        assert_eq!(lru.entries.len(), 2);
        assert_eq!(lru.total_src_bytes, a.len() + b.len());

        // Promote `a` so inserting `c` evicts `b` to stay within the 80-byte budget.
        assert!(lru.get(&ka).is_some());
        lru.insert(kc, c.len(), parse_rust(c));
        assert!(lru.total_src_bytes <= 80);
        assert!(lru.entries.contains_key(&ka));
        assert!(!lru.entries.contains_key(&kb));
        assert!(lru.entries.contains_key(&kc));
    }

    #[test]
    fn parse_cached_separates_languages_and_never_caches_none() {
        let _guard = test_shared_guard();
        let shared = "function unique_parse_cache_lang_split_9182() { return 1; }\n";
        let failed = "pub fn unique_parse_cache_none_9182() {}\n";

        assert!(parse_cached(AstLang::Rust, failed, || None).is_none());
        assert_eq!(entry_hits_for_test(AstLang::Rust, failed), None);

        let mut js_parses = 0usize;
        let mut ts_parses = 0usize;
        let parse_lang = |lang: AstLang, count: &mut usize| {
            parse_cached(lang, shared, || {
                *count += 1;
                let mut parser = Parser::new();
                parser.set_language(&lang.grammar()).ok()?;
                parser.parse(shared, None)
            })
            .unwrap()
        };

        let _ = parse_lang(AstLang::JavaScript, &mut js_parses);
        let _ = parse_lang(AstLang::JavaScript, &mut js_parses);
        let _ = parse_lang(AstLang::TypeScript, &mut ts_parses);
        let _ = parse_lang(AstLang::TypeScript, &mut ts_parses);

        assert_eq!(js_parses, 1);
        assert_eq!(ts_parses, 1);
        assert_eq!(entry_hits_for_test(AstLang::JavaScript, shared), Some(1));
        assert_eq!(entry_hits_for_test(AstLang::TypeScript, shared), Some(1));
    }

    #[test]
    fn parse_cached_with_hash_reuses_same_entry_as_computed_hash() {
        let _guard = test_shared_guard();
        let src = "pub fn precomputed_hash_cache_entry_7419() -> u32 { 7 }\n";
        let digest = sha256_bytes(src.as_bytes());
        let mut parses = 0usize;
        let run = |hash: Option<[u8; 32]>, count: &mut usize| {
            parse_cached_with_hash(AstLang::Rust, src, hash, || {
                *count += 1;
                Some(parse_rust(src))
            })
            .unwrap()
        };

        let first = run(Some(digest), &mut parses);
        assert_eq!(parses, 1);
        assert_eq!(entry_hits_for_test(AstLang::Rust, src), Some(0));

        let second = run(None, &mut parses);
        assert_eq!(parses, 1);
        assert_eq!(entry_hits_for_test(AstLang::Rust, src), Some(1));

        let third = run(Some(digest), &mut parses);
        assert_eq!(parses, 1);
        assert_eq!(entry_hits_for_test(AstLang::Rust, src), Some(2));
        assert_eq!(first.root_node().kind(), second.root_node().kind());
        assert_eq!(second.root_node().kind(), third.root_node().kind());
    }

    #[test]
    fn dense_trees_hit_node_budget_before_byte_or_file_limits() {
        let mut lru = TreeLru::new();
        let src = "fn dense() { x(); }\n".repeat(1000);
        let tree = parse_rust(&src);
        let nodes = tree.root_node().descendant_count();
        let capacity = MAX_CACHED_CST_NODES / nodes;
        assert!(capacity > 0 && capacity < MAX_CACHED_TREES);
        assert!((capacity + 1) * src.len() < MAX_CACHED_SRC_BYTES);
        for i in 0..=capacity {
            lru.insert(([i as u8; 32], AstLang::Rust), src.len(), tree.clone());
        }
        assert_eq!(lru.entries.len(), capacity);
        assert_eq!(lru.total_nodes, nodes * capacity);
        assert!(!lru.entries.contains_key(&([0; 32], AstLang::Rust)));
        lru.clear();
        assert_eq!(lru.total_nodes, 0);
    }

    #[test]
    fn default_limits_cap_c_cst_budget() {
        let lru = TreeLru::new();
        assert_eq!(MAX_CACHED_TREES, 16);
        assert_eq!(MAX_CACHED_CST_NODES, 32_000);
        assert_eq!(MAX_CACHED_SRC_BYTES, 1024 * 1024);
        assert_eq!(lru.max_trees, 16);
        assert_eq!(lru.max_src_bytes, 1024 * 1024);
    }

    #[test]
    fn tree_lru_clear_drops_entries_and_resets_bytes() {
        let a = "pub fn clear_test_a() {}\n";
        let b = "pub fn clear_test_b() {}\n";
        let ka = (sha256_bytes(a.as_bytes()), AstLang::Rust);
        let kb = (sha256_bytes(b.as_bytes()), AstLang::Rust);
        let mut lru = TreeLru::with_limits(8, 1024, 1024);
        lru.insert(ka, a.len(), parse_rust(a));
        lru.insert(kb, b.len(), parse_rust(b));
        assert_eq!(lru.entries.len(), 2);
        assert_eq!(lru.total_src_bytes, a.len() + b.len());

        lru.clear();
        assert!(lru.entries.is_empty());
        assert_eq!(lru.total_src_bytes, 0);
        assert!(lru.get(&ka).is_none());
        assert!(lru.get(&kb).is_none());
    }

    #[test]
    fn clear_caller_parse_cache_empties_global_cache() {
        let _guard = test_exclusive_guard();
        let src = "pub fn unique_clear_global_parse_cache_9921() -> usize { 1 }\n";
        let parsed = parse_cached(AstLang::Rust, src, || Some(parse_rust(src)));
        assert!(parsed.is_some());
        assert_eq!(entry_hits_for_test(AstLang::Rust, src), Some(0));

        clear_caller_parse_cache();
        assert_eq!(entry_hits_for_test(AstLang::Rust, src), None);
    }
}
