//! on-disk parse cache, immutable shard store, shard lineage,
//! git index / co-change history providers, `DiskFs`, and background pre-warming pool for
//! `code_search`, decoupled from the kernel and unrelated plugins.

pub mod code_search_prewarm;
pub mod disk_fs;
pub mod freshness;
pub mod git_history;
pub mod git_index;
pub mod git_snapshot;
pub mod parse_cache;
mod safe_fs;
mod shard_lineage;
pub mod shard_store;

use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};

use crate::workspace::code_search::{PrewarmCoordinator, WorkspaceCodeSearch};
use crate::workspace::git_history::GitHistoryProvider;
use crate::workspace::parse_cache::{LayeredParseBlobStore, ParseBlobStore};
use crate::workspace::shard_store::IndexShardStore;

pub use disk_fs::DiskFs;
pub(crate) use disk_fs::{OPEN_FILE, OPEN_FOLDER, open_at};

/// Look up an already-created shared code index for canonical `real` without creating one.
pub fn existing_shared_code_search(real: &Path) -> Option<Arc<RwLock<WorkspaceCodeSearch>>> {
    code_search_prewarm::shared_pool().lookup(real)
}

/// Every host uses the pooled index of its startup root; the first ask starts its pre-warm when
/// `code_search_enabled()` is true.
pub fn shared_code_search(
    root: &Path,
    code_search_enabled: fn() -> bool,
) -> Option<Arc<RwLock<WorkspaceCodeSearch>>> {
    let real = std::fs::canonicalize(root).ok()?;
    if let Some(search) = existing_shared_code_search(&real) {
        return Some(search);
    }
    let root = real.to_str()?;
    let (search, inserted) =
        code_search_prewarm::shared_pool().startup(&real, root, new_code_search(root).ok()?);
    if inserted {
        code_search_prewarm::ensure_idle_reaper(new_code_search);
        code_search_prewarm::enqueue_prewarm_when_enabled(root, code_search_enabled);
    }
    Some(search)
}

/// A code index of `root` over the process's one on-disk parse cache and shard store, where present.
pub fn new_code_search(root: &str) -> Result<WorkspaceCodeSearch, String> {
    let mut search = WorkspaceCodeSearch::new(root)?.with_git_history(shared_git_history());
    if let Some(store) = shared_shard_store() {
        search = search.with_shard_store(store);
    }
    Ok(match shared_parse_cache() {
        Some(store) => search.with_parse_cache(store),
        None => search,
    })
}

/// The process's one layered parse cache, shared by every index it builds: a small bounded RAM
/// front-cache over the on-disk store where one is named; none in tests, which never write the
/// real home folder.
pub fn shared_parse_cache() -> Option<Arc<dyn ParseBlobStore>> {
    static STORE: OnceLock<Arc<dyn ParseBlobStore>> = OnceLock::new();
    if cfg!(test) {
        return None;
    }
    Some(
        STORE
            .get_or_init(|| -> Arc<dyn ParseBlobStore> {
                let disk = parse_cache::DiskParseBlobStore::from_env()
                    .map(|s| Arc::new(s) as Arc<dyn ParseBlobStore>);
                Arc::new(LayeredParseBlobStore::new(disk))
            })
            .clone(),
    )
}

/// The process's one on-disk shard store, or `None` in tests.
pub fn shared_shard_store() -> Option<Arc<dyn IndexShardStore>> {
    shard_store::shared_shard_store()
}

/// The shared git commit-history provider for co-change signals.
pub fn shared_git_history() -> Arc<dyn GitHistoryProvider> {
    git_history::shared_git_history()
}

/// The shared background pre-warm coordinator for `code_search`.
pub fn shared_prewarm_coordinator() -> Arc<dyn PrewarmCoordinator> {
    code_search_prewarm::shared_prewarm_coordinator()
}

/// Non-blocking `CreateSession(cwd)` observer that pre-warms `code_search` caches in the
/// background when `code_search_enabled()` is true.
pub fn session_cwd_prewarm_hook(
    code_search_enabled: fn() -> bool,
) -> Arc<dyn Fn(&str) + Send + Sync> {
    code_search_prewarm::session_cwd_prewarm_hook_with(code_search_enabled)
}

/// Number of background pre-warm jobs currently active in this process.
pub fn prewarm_in_flight() -> usize {
    code_search_prewarm::prewarm_in_flight()
}

/// Stop background pre-warming and idle reapers without starting unused services.
pub fn shutdown_if_started() {
    code_search_prewarm::shutdown_if_started();
}

/// Apply the process-wide shared pool capacity and pre-warm byte ceiling.
pub(crate) fn configure_limits(pool_capacity: usize, prewarm_max_bytes: usize) {
    code_search_prewarm::configure_limits(pool_capacity, prewarm_max_bytes);
}

/// Serialize unit tests that inspect the process-wide shared workspace pool so concurrent
/// test threads do not evict each other's temporary roots under the bounded default capacity.
#[cfg(test)]
pub(crate) fn shared_pool_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::PoisonError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "toshi-agent-code-search-disk-{}-{n}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("a temporary folder");
            Folder(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn always_enabled() -> bool {
        true
    }

    #[test]
    fn one_index_serves_each_real_root_however_it_is_named() {
        let _pool_lock = shared_pool_test_lock();
        let (one, two) = (Folder::new(), Folder::new());
        let first = shared_code_search(&one.0, always_enabled).expect("an index of the first root");
        let again = shared_code_search(&one.0.join("."), always_enabled).expect("the same index");
        let other =
            shared_code_search(&two.0, always_enabled).expect("an index of the second root");
        assert!(Arc::ptr_eq(&first, &again));
        assert!(!Arc::ptr_eq(&first, &other));
    }

    #[test]
    fn a_linked_root_is_indexed_under_its_real_place_so_deny_rules_on_it_match() {
        let _pool_lock = shared_pool_test_lock();
        let folder = Folder::new();
        let real = folder.0.join("real");
        std::fs::create_dir_all(real.join("secrets")).expect("a real root");
        std::fs::write(real.join("secrets/key.rs"), "fn needle() {}\n").expect("a source file");
        std::os::unix::fs::symlink(&real, folder.0.join("link")).expect("a root link");
        let canonical = std::fs::canonicalize(&real)
            .expect("a real place")
            .to_string_lossy()
            .into_owned();
        let search = shared_code_search(&folder.0.join("link"), always_enabled).expect("an index");
        let mut search = search.write().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(search.workspace_root(), canonical);
        search
            .index_workspace(&DiskFs::new(&canonical).expect("the root"), None)
            .expect("the walk");
        let policy = crate::workspace::ReadPolicy {
            read_denies: vec![format!("{canonical}/secrets")],
            ..Default::default()
        };
        let hits = search.search("needle", 10);
        assert_eq!(hits.len(), 1);
        assert!(
            search.readable_hits(hits, Some(&policy)).is_empty(),
            "the deny rule on the real path matches"
        );
        assert!(
            shared_code_search(&folder.0.join("missing"), always_enabled).is_none(),
            "an unresolved root gets no index"
        );
    }
}
