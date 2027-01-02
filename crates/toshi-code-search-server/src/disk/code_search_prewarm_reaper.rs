//! Process-wide idle reclamation of shared indexes, parse caches and shard buffers.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use crate::workspace::code_search::{CodeSearchCache, WorkspaceCodeSearch};
use crate::workspace::parse_cache::ParseBlobStore;
use crate::workspace::shard_store::IndexShardStore;

use super::{
    BackgroundThread, SHUTDOWN_JOIN_TIMEOUT, SessionPrewarmer, is_serve_process, session_prewarmer,
};

/// The live shared indexes, by root, held weakly: the idle reaper resets them, never keeps them alive.
pub(super) type SharedIndexes = Mutex<Vec<(String, Weak<RwLock<WorkspaceCodeSearch>>)>>;
static SHARED_INDEXES: SharedIndexes = Mutex::new(Vec::new());

/// How many pre-warm walks are under way.
pub(super) static PREWARM_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Held by a pre-warm walk: counts it as under way, and on drop counts as activity so a fresh index stays for the
/// full idle time.
pub(crate) struct PrewarmGuard(());

pub(crate) fn begin_prewarm_guard() -> PrewarmGuard {
    PREWARM_IN_FLIGHT.fetch_add(1, Ordering::AcqRel);
    PrewarmGuard(())
}

/// How many pre-warm jobs are active right now.
pub(crate) fn prewarm_in_flight() -> usize {
    PREWARM_IN_FLIGHT.load(Ordering::Acquire)
}

impl Drop for PrewarmGuard {
    fn drop(&mut self) {
        CodeSearchCache::record_activity();
        PREWARM_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Let the idle reaper reset the shared index `search` of `root`.
pub(crate) fn register_shared_index(root: String, search: Weak<RwLock<WorkspaceCodeSearch>>) {
    let mut shared = SHARED_INDEXES
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    shared.retain(|(_, entry)| entry.strong_count() > 0);
    shared.push((root, search));
}

/// Idle duration after which the shard store forgets buffers no reader holds, before full `ttl` eviction.
///
/// Mapped immutable shards release resident pages when unmapped or advised cold; owned buffers drop with their
/// last reader, and free heap pages return to the OS with [`release_allocator_memory`].
pub(crate) fn idle_advise_threshold(ttl: Duration) -> Duration {
    (ttl / 4).min(Duration::from_secs(60))
}

/// Snapshot of idle timing and in-flight pre-warm count evaluated by [`reap_once_with`].
#[derive(Clone, Copy, Debug)]
pub(super) struct ReapWindow {
    pub(super) in_flight: usize,
    pub(super) idle: Duration,
    pub(super) ttl: Duration,
}

impl ReapWindow {
    pub(super) fn current(ttl: Duration) -> Self {
        let before = PREWARM_IN_FLIGHT.load(Ordering::Acquire);
        let idle = CodeSearchCache::idle_since_last_activity();
        let after = PREWARM_IN_FLIGHT.load(Ordering::Acquire);
        Self {
            in_flight: before.max(after),
            idle,
            ttl,
        }
    }

    fn expired(self) -> bool {
        self.in_flight == 0 && self.idle >= self.ttl
    }
}

/// One pass of the idle reaper: always drop every per-entry index of every [`CodeSearchCache`] idle for `ttl`
/// (each entry checks its own last use and skips active flights), advise the shard store once idle past
/// [`idle_advise_threshold`], and, only when no pre-warm is under way and the process asked for code search no more
/// recently than `ttl` ago, reset each shared index that holds text to an empty one from `factory`.
pub(crate) fn reap_idle_once(
    ttl: Duration,
    factory: impl Fn(&str) -> Result<WorkspaceCodeSearch, String>,
) -> (usize, usize) {
    let window = || ReapWindow::current(ttl);
    let parse_cache = crate::disk::shared_parse_cache();
    let shard_store = crate::disk::shard_store::shared_shard_store();
    let (cache_evicted, shared_evicted, _, _) = reap_once_with(
        &SHARED_INDEXES,
        session_prewarmer(),
        window,
        factory,
        parse_cache.as_deref(),
        shard_store.as_deref(),
    );
    (cache_evicted, shared_evicted)
}

/// Core of [`reap_idle_once`], parameterized for deterministic tests: advises the shard store past
/// [`idle_advise_threshold`] and reclaims idle session-prewarm memory once `in_flight == 0 && idle >= ttl`.
pub(super) fn reap_once_with(
    shared: &SharedIndexes,
    prewarmer: &SessionPrewarmer,
    sample: impl Fn() -> ReapWindow,
    factory: impl Fn(&str) -> Result<WorkspaceCodeSearch, String>,
    parse_cache: Option<&dyn ParseBlobStore>,
    shard_store: Option<&dyn IndexShardStore>,
) -> (usize, usize, bool, usize) {
    let window = sample();
    let evicted = reap_checked(shared, window, factory, &sample);
    let current = sample();
    let session_reaped = window.expired()
        && current.expired()
        && prewarmer.runner.dirty.swap(false, Ordering::AcqRel);
    if evicted.1 > 0 || session_reaped {
        prewarmer.clear_recent();
    }
    let ready = |w: ReapWindow| w.in_flight == 0 && w.idle >= idle_advise_threshold(w.ttl);
    let idle = ready(window) && ready(current);
    let first_idle = !prewarmer.idle_advised.swap(idle, Ordering::AcqRel) && idle;
    let advised = if first_idle {
        shard_store.map_or(0, IndexShardStore::advise_idle)
    } else {
        0
    };
    if first_idle || evicted.0 > 0 || evicted.1 > 0 || session_reaped {
        if let Some(cache) = parse_cache {
            cache.clear_memory();
        }
        toshi_code_search::clear_caller_parse_cache();
        toshi_code_search::clear_shared_caller_check_cache();
        toshi_code_search::clear_shared_content_cache();
        crate::disk::disk_fs::clear_idle_caches();
        crate::disk::compact_path_map::clear_interned_path_tables();
        crate::workspace::pack::code_search::clear_lazy_scan_scratch();
        crate::workspace::pack::code_search::clear_skeleton_file_cache();
        crate::workspace::code_search::clear_cochange_cache();
        crate::workspace::test_reports::clear_verify_manifest_cache();
        CodeSearchCache::clear_all_cold_discovery_caches();
        release_allocator_memory();
    } else {
        crate::disk::disk_fs::prune_stale_root_fds();
        crate::disk::compact_path_map::clear_interned_path_tables();
    }
    (evicted.0, evicted.1, session_reaped, advised)
}

/// Return free allocator pages to the OS after pre-warm bursts, heavy traces, or idle cache reclamation.
pub(crate) fn release_allocator_memory() {
    let hook = *crate::ALLOCATOR_PURGE
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(purge) = hook {
        purge();
        return;
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `malloc_trim(0)` is thread-safe in glibc and releases free heap pages to the OS.
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        // SAFETY: a null zone asks macOS libmalloc to relieve pressure across all zones; thread-safe.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

#[test]
fn allocator_hook_runs_on_the_calling_worker() {
    thread_local! { static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    crate::set_allocator_purge_hook(|| CALLS.set(CALLS.get() + 1));
    release_allocator_memory();
    *crate::ALLOCATOR_PURGE.write().unwrap() = None;
    assert_eq!(CALLS.get(), 1);
}

#[test]
fn thread_idle_hook_runs_on_the_calling_worker() {
    let _guard = crate::THREAD_IDLE_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    thread_local! { static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    CALLS.set(0);
    crate::set_thread_idle_hook(|| CALLS.set(CALLS.get() + 1));
    crate::notify_worker_thread_idle();
    *crate::THREAD_IDLE_HOOK.write().unwrap() = None;
    assert_eq!(CALLS.get(), 1);
}

#[test]
fn first_idle_clears_parse_cache_memory_and_cold_discovery_without_evicting_indexes() {
    struct ClearSpy(AtomicUsize);
    impl ParseBlobStore for ClearSpy {
        fn get_blob(
            &self,
            _key: &crate::workspace::parse_cache::BlobKey,
        ) -> Option<crate::workspace::code_search::AstFileAnalysis> {
            None
        }
        fn put_blob(
            &self,
            _key: &crate::workspace::parse_cache::BlobKey,
            _analysis: &crate::workspace::code_search::AstFileAnalysis,
        ) {
        }
        fn load_manifest(
            &self,
            _workspace_id: &str,
        ) -> Option<crate::workspace::parse_cache::MerkleManifest> {
            None
        }
        fn save_manifest(
            &self,
            _workspace_id: &str,
            _manifest: &crate::workspace::parse_cache::MerkleManifest,
        ) {
        }
        fn clear_memory(&self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let shared = SharedIndexes::default();
    let pool = Arc::new(super::SharedWorkspacePool::with_capacity(1));
    let prewarmer = SessionPrewarmer::new(
        Duration::ZERO,
        1,
        1,
        1,
        Arc::new(|_, _| false),
        pool,
        Arc::new(WorkspaceCodeSearch::new),
    );
    let spy = ClearSpy(AtomicUsize::new(0));
    let ttl = Duration::from_secs(60);
    // Idle past advise threshold (15s) but strictly below full eviction TTL (60s).
    let window = ReapWindow {
        in_flight: 0,
        idle: idle_advise_threshold(ttl),
        ttl,
    };
    let (cache_evicted, shared_evicted, session_reaped, _) = reap_once_with(
        &shared,
        &prewarmer,
        || window,
        WorkspaceCodeSearch::new,
        Some(&spy),
        None,
    );
    assert_eq!((cache_evicted, shared_evicted, session_reaped), (0, 0, false));
    assert_eq!(spy.0.load(Ordering::Relaxed), 1);

    // Repeating while already idle does not re-trigger first_idle.
    reap_once_with(
        &shared,
        &prewarmer,
        || window,
        WorkspaceCodeSearch::new,
        Some(&spy),
        None,
    );
    assert_eq!(spy.0.load(Ordering::Relaxed), 1);
}

#[cfg(test)]
pub(super) fn reap_in(
    shared: &SharedIndexes,
    in_flight: usize,
    idle: Duration,
    ttl: Duration,
    factory: impl Fn(&str) -> Result<WorkspaceCodeSearch, String>,
) -> (usize, usize) {
    let window = ReapWindow {
        in_flight,
        idle,
        ttl,
    };
    reap_checked(shared, window, factory, || window)
}

pub(super) fn reap_checked(
    shared: &SharedIndexes,
    window: ReapWindow,
    factory: impl Fn(&str) -> Result<WorkspaceCodeSearch, String>,
    sample: impl Fn() -> ReapWindow,
) -> (usize, usize) {
    // Per-entry sweep first and unconditionally: each `CacheEntry` checks its own `last_used.elapsed() >= ttl`
    // and skips active flights, so neither process-wide `idle` nor a pre-warm in flight may gate it.
    let cache_evicted = CodeSearchCache::evict_all_idle(window.ttl);
    // Only the shared reset is gated, on no pre-warm under way and process-wide idleness.
    if !window.expired() {
        return (cache_evicted, 0);
    }
    let live: Vec<_> = {
        let mut shared = shared.lock().unwrap_or_else(PoisonError::into_inner);
        shared.retain(|(_, search)| search.strong_count() > 0);
        shared
            .iter()
            .filter_map(|(root, search)| Some((root.clone(), search.upgrade()?)))
            .collect()
    };
    let mut shared_evicted = 0;
    for (root, search) in live {
        // An index someone searches right now is not idle.
        let Ok(mut held) = search.try_write() else {
            continue;
        };
        if held.has_indexed_data()
            && let Ok(fresh) = factory(&root)
            // Both the sweep and construction can race with a walk or a new search.
            && sample().expired()
        {
            *held = fresh;
            shared_evicted += 1;
        }
    }
    (cache_evicted, shared_evicted)
}

static REAPER: OnceLock<ReaperHandle> = OnceLock::new();

pub(super) struct ReaperHandle {
    stop: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    handle: Mutex<Option<BackgroundThread>>,
}

impl ReaperHandle {
    pub(super) fn start(interval: Duration, reap: impl Fn() + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let signal = Arc::clone(&wake);
        let handle = BackgroundThread::spawn("code-search-idle-reaper", move || {
            let (lock, cv) = &*signal;
            while !stopped.load(Ordering::Acquire) {
                let ready = lock.lock().unwrap_or_else(PoisonError::into_inner);
                let (ready, _) = cv
                    .wait_timeout_while(ready, interval, |ready| !*ready)
                    .unwrap_or_else(PoisonError::into_inner);
                if *ready {
                    break;
                }
                drop(ready);
                reap();
            }
        })
        .ok();
        Self {
            stop,
            wake,
            handle: Mutex::new(handle),
        }
    }

    pub(super) fn shutdown(&self) {
        self.shutdown_timeout(SHUTDOWN_JOIN_TIMEOUT);
    }

    /// Stop the reaper and wait up to `timeout` for a pass under way; `false` where it was left behind.
    pub(super) fn shutdown_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        self.stop.store(true, Ordering::Release);
        let (lock, cv) = &*self.wake;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cv.notify_all();
        let handle = self
            .handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        handle.is_none_or(|handle| handle.join_by(deadline))
    }
}

impl Drop for ReaperHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(super) fn shutdown_if_started(timeout: Duration) {
    if let Some(reaper) = REAPER.get() {
        reaper.shutdown_timeout(timeout);
    }
}

pub(crate) fn ensure_idle_reaper(factory: fn(&str) -> Result<WorkspaceCodeSearch, String>) {
    let Some(ttl) = CodeSearchCache::idle_ttl_from_env() else {
        return;
    };
    if !is_serve_process() {
        return;
    }
    REAPER.get_or_init(|| {
        let interval = (ttl / 2)
            .min(Duration::from_secs(30))
            .max(Duration::from_millis(250));
        ReaperHandle::start(interval, move || {
            reap_idle_once(ttl, factory);
        })
    });
}
