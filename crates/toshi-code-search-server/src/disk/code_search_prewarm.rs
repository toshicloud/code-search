//! Bounded background code-search walks for daemon startup and CreateSession.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::OwnedFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::disk::read_policy::effective_policy;
use crate::disk::repo_seed::{self, SeedRole};
use crate::protocol::SandboxReadPolicyWire;
use crate::workspace::ReadPolicy;
use crate::workspace::code_search::{WorkspaceCodeSearch, manifest_id};

#[path = "code_search_prewarm_guard.rs"]
mod guard;
#[path = "code_search_pool.rs"]
mod pool;
#[path = "code_search_prewarm_reaper.rs"]
mod reaper;

pub(crate) use guard::*;
use pool::SharedWorkspacePool;
pub(in crate::disk) use pool::resolve_existing_prefix;
pub use pool::{
    DEFAULT_SHARED_POOL_CAPACITY, DEFAULT_SHARED_POOL_MAX_BYTES, MAX_SHARED_POOL_CAPACITY,
    MIN_SHARED_POOL_CAPACITY, POOL_CAPACITY_ENV, POOL_MAX_BYTES_ENV, normalize_pool_capacity,
    parse_pool_capacity_env, parse_pool_max_bytes_env, pool_capacity_from_env,
    pool_max_bytes_from_env,
};
pub(crate) use pool::{PoolKey, shared_prewarm_coordinator};
pub(crate) use reaper::release_allocator_memory;
pub(crate) use reaper::*;

/// The most files a pre-warm walk indexes; past it the walk is dropped, not installed.
pub(crate) const PREWARM_MAX_FILES: usize = 25_000;
/// Default maximum bytes of text a pre-warm walk indexes (`64 MiB`); past it the walk is dropped, not installed.
pub const DEFAULT_PREWARM_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Minimum configurable pre-warm index byte ceiling (`1 MiB`).
pub const MIN_PREWARM_MAX_BYTES: usize = 1024 * 1024;
/// Maximum configurable pre-warm index byte ceiling (`512 MiB`).
pub const MAX_PREWARM_MAX_BYTES: usize = 512 * 1024 * 1024;
/// Environment variable overriding [`DEFAULT_PREWARM_MAX_BYTES`].
pub const PREWARM_MAX_BYTES_ENV: &str = "TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES";
/// Default byte ceiling used by background pre-warm walks (`64 MiB`).
#[cfg(test)]
pub(crate) const PREWARM_MAX_BYTES: usize = DEFAULT_PREWARM_MAX_BYTES;

/// Bound a pre-warm index byte ceiling to `[1 MiB, 512 MiB]`, falling back to
/// [`DEFAULT_PREWARM_MAX_BYTES`] (`64 MiB`) when `max_bytes == 0`.
pub fn normalize_prewarm_max_bytes(max_bytes: usize) -> usize {
    if max_bytes == 0 {
        DEFAULT_PREWARM_MAX_BYTES
    } else {
        max_bytes.clamp(MIN_PREWARM_MAX_BYTES, MAX_PREWARM_MAX_BYTES)
    }
}

/// Parse a raw `TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES` value into a bounded byte ceiling.
///
/// Missing, empty, invalid, or `0` values fall back to [`DEFAULT_PREWARM_MAX_BYTES`] (`64 MiB`);
/// values below [`MIN_PREWARM_MAX_BYTES`] (`1 MiB`) clamp to `1 MiB` and values above
/// [`MAX_PREWARM_MAX_BYTES`] (`512 MiB`) clamp to `512 MiB`.
pub fn parse_prewarm_max_bytes_env(raw: Option<&str>) -> usize {
    raw.map(str::trim)
        .and_then(|value| value.parse::<usize>().ok())
        .map_or(DEFAULT_PREWARM_MAX_BYTES, normalize_prewarm_max_bytes)
}

/// Resolve the pre-warm index byte ceiling from `TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES`.
pub fn prewarm_max_bytes_from_env() -> usize {
    parse_prewarm_max_bytes_env(std::env::var(PREWARM_MAX_BYTES_ENV).ok().as_deref())
}
/// Minimum interval between repeated pre-warm walks of the same canonical root.
pub(crate) const SESSION_PREWARM_DEBOUNCE: Duration = Duration::from_secs(60);
/// Maximum number of concurrent pre-warm walks across startup and session roots combined.
pub(crate) const SESSION_PREWARM_MAX_CONCURRENT: usize = 2;
/// Maximum number of queued `cwd` paths awaiting off-thread canonicalization and walking.
const SESSION_PREWARM_MAX_PENDING: usize = 16;
/// Maximum number of recent canonical roots retained in the debounce map.
const SESSION_PREWARM_MAX_RECENT: usize = 64;
/// How long a shutdown waits for its threads to notice it before it leaves them behind.
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(1);

/// A background thread that can be joined with a time limit.
struct BackgroundThread {
    handle: JoinHandle<()>,
    /// Disconnected once the thread's work is over, however it ended.
    done: mpsc::Receiver<()>,
}

impl BackgroundThread {
    fn spawn(name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<Self> {
        let (running, done) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                let _running = running;
                work();
            })?;
        Ok(Self { handle, done })
    }

    /// Join the thread if it ends by `deadline`; one that doesn't is left to run detached, and answers `false`.
    fn join_by(self, deadline: Instant) -> bool {
        let left = deadline.saturating_duration_since(Instant::now());
        if self.done.recv_timeout(left) == Err(mpsc::RecvTimeoutError::Timeout) {
            return false;
        }
        let _ = self.handle.join();
        true
    }
}

/// Outcome of a non-blocking pre-warm enqueue request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnqueueOutcome {
    Queued,
    SkippedDisabled,
    SkippedInvalid,
    SkippedDuplicate,
    SkippedFull,
    SpawnFailed,
}

type EligibleFn = Arc<dyn Fn(&Path, &OwnedFd) -> bool + Send + Sync>;
type FactoryFn = Arc<dyn Fn(&str) -> Result<WorkspaceCodeSearch, String> + Send + Sync>;

#[derive(Default)]
struct Flight {
    cancel: Arc<AtomicBool>,
    waiters: usize,
    requested_cwd: Option<PathBuf>,
    requested_policy: Option<Arc<SandboxReadPolicyWire>>,
}

struct Pending {
    cwd: PathBuf,
    /// As asked: links are resolved off the request thread, with the cwd.
    policy: Arc<SandboxReadPolicyWire>,
    resolving: bool,
    flight: Flight,
}

#[derive(Default)]
struct SessionPrewarmState {
    pending: VecDeque<Pending>,
    in_flight: HashMap<PoolKey, Flight>,
    recent: HashMap<PoolKey, Instant>,
    runners: usize,
}

impl SessionPrewarmState {
    fn flight_mut(&mut self, cancel: &Arc<AtomicBool>) -> Option<&mut Flight> {
        self.in_flight
            .values_mut()
            .chain(self.pending.iter_mut().map(|p| &mut p.flight))
            .find(|f| Arc::ptr_eq(&f.cancel, cancel))
    }
}

/// Ownership of join handles stays outside the runner so its last owner can always stop it, and join it unless it is stuck.
pub(crate) struct SessionPrewarmer {
    runner: Arc<WalkRunner>,
    idle_advised: AtomicBool,
    handles: Mutex<Vec<BackgroundThread>>,
    max_concurrent: usize,
    max_pending: usize,
}

impl SessionPrewarmer {
    pub(crate) fn new(
        debounce: Duration,
        max_concurrent: usize,
        max_pending: usize,
        max_recent: usize,
        eligible: EligibleFn,
        pool: Arc<SharedWorkspacePool>,
        factory: FactoryFn,
    ) -> Self {
        Self {
            idle_advised: AtomicBool::new(false),
            runner: Arc::new(WalkRunner {
                state: Mutex::default(),
                idle_cv: Condvar::new(),
                dirty: AtomicBool::new(false),
                shutdown: AtomicBool::new(false),
                debounce,
                max_recent: max_recent.max(1),
                max_files: PREWARM_MAX_FILES,
                max_bytes: AtomicUsize::new(DEFAULT_PREWARM_MAX_BYTES),
                eligible,
                pool,
                factory,
            }),
            handles: Mutex::default(),
            max_concurrent: max_concurrent.max(1),
            max_pending: max_pending.max(1),
        }
    }

    pub(crate) fn set_max_bytes(&self, max_bytes: usize) {
        self.runner
            .max_bytes
            .store(normalize_prewarm_max_bytes(max_bytes), Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn max_bytes(&self) -> usize {
        self.runner.max_bytes.load(Ordering::Acquire)
    }

    fn clear_recent(&self) {
        self.runner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recent
            .clear();
    }

    pub(crate) fn wait_idle(&self) {
        let mut state = self
            .runner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while state.runners > 0 || !state.pending.is_empty() {
            state = self
                .runner
                .idle_cv
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// [`SessionPrewarmer::enqueue_scoped`] under a policy that denies nothing.
    #[cfg(test)]
    pub(crate) fn enqueue(&self, cwd: &str, enabled: bool) -> EnqueueOutcome {
        if !enabled {
            return EnqueueOutcome::SkippedDisabled;
        }
        self.enqueue_scoped(cwd, SandboxReadPolicyWire::default())
    }

    /// Queue a walk of `cwd` that reads only what `policy` lets it. There is no walk without a policy.
    ///
    /// Enqueue performs no filesystem I/O. The state lock serializes spawning and handle registration
    /// with shutdown, so even the last runner started is stopped and waited for.
    pub(crate) fn enqueue_scoped(
        &self,
        cwd: &str,
        policy: SandboxReadPolicyWire,
    ) -> EnqueueOutcome {
        let cwd = Path::new(cwd.trim());
        if !cwd.is_absolute() {
            return EnqueueOutcome::SkippedInvalid;
        }
        let mut state = self
            .runner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.runner.shutdown.load(Ordering::Acquire) {
            return EnqueueOutcome::SkippedDisabled;
        }
        // A walk under way is keyed by its resolved policy, so one of the same root is only found a duplicate once
        // this one is resolved too.
        if state
            .pending
            .iter()
            .any(|p| p.cwd == cwd && *p.policy == policy)
            || state.in_flight.values().any(|f| {
                !f.cancel.load(Ordering::Acquire)
                    && f.requested_cwd.as_deref() == Some(cwd)
                    && f.requested_policy.as_deref() == Some(&policy)
            })
        {
            return EnqueueOutcome::SkippedDuplicate;
        }
        if state.pending.iter().filter(|p| !p.resolving).count() >= self.max_pending {
            return EnqueueOutcome::SkippedFull;
        }
        let policy = Arc::new(policy);
        state.pending.push_back(Pending {
            cwd: cwd.to_owned(),
            policy: Arc::clone(&policy),
            resolving: false,
            flight: Flight {
                requested_cwd: Some(cwd.to_owned()),
                requested_policy: Some(policy),
                ..Flight::default()
            },
        });
        if state.runners < self.max_concurrent {
            let runner = Arc::clone(&self.runner);
            let Ok(handle) = BackgroundThread::spawn("code-search-prewarm", move || runner.run())
            else {
                if state.runners == 0 {
                    state.pending.clear();
                    self.runner.idle_cv.notify_all();
                }
                return EnqueueOutcome::SpawnFailed;
            };
            state.runners += 1;
            let mut handles = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
            for done in handles.extract_if(.., |h| h.handle.is_finished()) {
                let _ = done.handle.join();
            }
            handles.push(handle);
        }
        EnqueueOutcome::Queued
    }

    fn shutdown(&self) {
        self.shutdown_timeout(SHUTDOWN_JOIN_TIMEOUT);
    }

    /// Cancel every walk and wait up to `timeout` for the runners; `false` where one was still busy and left behind.
    fn shutdown_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        {
            let mut state = self
                .runner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.runner.shutdown.store(true, Ordering::Release);
            state.pending.clear();
            for flight in state.in_flight.values() {
                flight.cancel.store(true, Ordering::Release);
            }
            self.runner.idle_cv.notify_all();
        }
        let handles =
            std::mem::take(&mut *self.handles.lock().unwrap_or_else(PoisonError::into_inner));
        // The first one still busy at the deadline has used up the others' time too.
        handles.into_iter().all(|handle| handle.join_by(deadline))
    }
}

impl Drop for SessionPrewarmer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct WalkRunner {
    state: Mutex<SessionPrewarmState>,
    idle_cv: Condvar,
    dirty: AtomicBool,
    shutdown: AtomicBool,
    debounce: Duration,
    max_recent: usize,
    max_files: usize,
    max_bytes: AtomicUsize,
    eligible: EligibleFn,
    pool: Arc<SharedWorkspacePool>,
    factory: FactoryFn,
}

#[path = "code_search_walk_runner.rs"]
mod runner;

/// Process-wide singleton holder synchronizing runtime limit updates with lazy initialization
/// so a concurrent `configure_limits` call can never miss an in-flight `OnceLock` initializer.
struct RuntimeSingletons {
    sync: Mutex<()>,
    configured_pool_capacity: AtomicUsize,
    configured_prewarm_max_bytes: AtomicUsize,
    pool: OnceLock<Arc<SharedWorkspacePool>>,
    prewarmer: OnceLock<Arc<SessionPrewarmer>>,
}

impl RuntimeSingletons {
    const fn new() -> Self {
        Self {
            sync: Mutex::new(()),
            configured_pool_capacity: AtomicUsize::new(0),
            configured_prewarm_max_bytes: AtomicUsize::new(0),
            pool: OnceLock::new(),
            prewarmer: OnceLock::new(),
        }
    }

    fn effective_pool_capacity(&self) -> usize {
        match self.configured_pool_capacity.load(Ordering::Acquire) {
            0 => pool_capacity_from_env(),
            configured => configured,
        }
    }

    fn effective_prewarm_max_bytes(&self) -> usize {
        match self.configured_prewarm_max_bytes.load(Ordering::Acquire) {
            0 => prewarm_max_bytes_from_env(),
            configured => configured,
        }
    }

    fn pool_locked_with(&self, before_publish: impl FnOnce()) -> &Arc<SharedWorkspacePool> {
        if let Some(pool) = self.pool.get() {
            return pool;
        }
        let capacity = self.effective_pool_capacity();
        before_publish();
        let max_bytes = pool_max_bytes_from_env();
        let pool = Arc::new(SharedWorkspacePool::with_capacity_and_max_bytes(
            capacity, max_bytes,
        ));
        self.pool.get_or_init(|| pool)
    }

    fn shared_pool_with(&self, before_publish: impl FnOnce()) -> &Arc<SharedWorkspacePool> {
        if let Some(pool) = self.pool.get() {
            return pool;
        }
        let _guard = self.sync.lock().unwrap_or_else(PoisonError::into_inner);
        self.pool_locked_with(before_publish)
    }

    fn shared_pool(&self) -> &Arc<SharedWorkspacePool> {
        self.shared_pool_with(|| {})
    }

    fn session_prewarmer_with(&self, before_publish: impl FnOnce()) -> &Arc<SessionPrewarmer> {
        if let Some(prewarmer) = self.prewarmer.get() {
            return prewarmer;
        }
        let _guard = self.sync.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(prewarmer) = self.prewarmer.get() {
            return prewarmer;
        }
        let pool = Arc::clone(self.pool_locked_with(|| {}));
        let max_bytes = self.effective_prewarm_max_bytes();
        before_publish();
        let prewarmer = SessionPrewarmer::new(
            SESSION_PREWARM_DEBOUNCE,
            SESSION_PREWARM_MAX_CONCURRENT,
            SESSION_PREWARM_MAX_PENDING,
            SESSION_PREWARM_MAX_RECENT,
            Arc::new(is_prewarm_eligible_dir),
            pool,
            Arc::new(crate::disk::new_code_search),
        );
        prewarmer.set_max_bytes(max_bytes);
        self.prewarmer.get_or_init(|| Arc::new(prewarmer))
    }

    fn session_prewarmer(&self) -> &Arc<SessionPrewarmer> {
        self.session_prewarmer_with(|| {})
    }

    fn configure_limits(&self, pool_capacity: usize, prewarm_max_bytes: usize) {
        let pool_capacity = normalize_pool_capacity(pool_capacity);
        let prewarm_max_bytes = normalize_prewarm_max_bytes(prewarm_max_bytes);
        let _guard = self.sync.lock().unwrap_or_else(PoisonError::into_inner);
        self.configured_pool_capacity
            .store(pool_capacity, Ordering::Release);
        self.configured_prewarm_max_bytes
            .store(prewarm_max_bytes, Ordering::Release);
        if let Some(pool) = self.pool.get() {
            pool.set_capacity(pool_capacity);
        }
        if let Some(prewarmer) = self.prewarmer.get() {
            prewarmer.set_max_bytes(prewarm_max_bytes);
        }
    }

    fn shutdown_if_started(&self, timeout: Duration) {
        if let Some(prewarmer) = self.prewarmer.get() {
            prewarmer.shutdown_timeout(timeout);
        }
    }

    fn cancel_prewarms_and_evict_other_roots(&self, keep_root: &Path, paths: &[&str]) {
        let resolved: Vec<_> = paths
            .iter()
            .filter_map(|path| resolve_existing_prefix(Path::new(path)))
            .collect();
        let covers = |root: &Path| {
            paths.iter().any(|path| Path::new(path).starts_with(root))
                || resolved.iter().any(|path| path.starts_with(root))
        };
        if let Some(prewarmer) = self.prewarmer.get() {
            prewarmer.runner.cancel_covering(&covers);
        }
        if let Some(pool) = self.pool.get() {
            pool.evict_other_roots(keep_root, &covers);
        }
    }
}

static RUNTIME: RuntimeSingletons = RuntimeSingletons::new();

/// Apply the process-wide shared pool capacity and pre-warm byte ceiling.
pub(crate) fn configure_limits(pool_capacity: usize, prewarm_max_bytes: usize) {
    RUNTIME.configure_limits(pool_capacity, prewarm_max_bytes);
}

pub(crate) fn cancel_prewarms_and_evict_other_roots(keep_root: &Path, paths: &[&str]) {
    RUNTIME.cancel_prewarms_and_evict_other_roots(keep_root, paths);
}

pub(crate) fn shared_pool() -> &'static Arc<SharedWorkspacePool> {
    RUNTIME.shared_pool()
}

fn session_prewarmer() -> &'static Arc<SessionPrewarmer> {
    RUNTIME.session_prewarmer()
}

/// A one-shot process must finish its explicit walk before exiting. Automatic
/// background walks remain restricted to daemon processes.
pub(crate) fn prewarm_once(cwd: &str, policy: SandboxReadPolicyWire) -> Result<(), String> {
    let worker = session_prewarmer();
    match worker.enqueue_scoped(cwd, policy) {
        EnqueueOutcome::Queued | EnqueueOutcome::SkippedDuplicate => {
            worker.wait_idle();
            Ok(())
        }
        outcome => Err(format!("cannot start prewarm: {outcome:?}")),
    }
}

pub(super) fn is_global_prewarmer(prewarmer: &Arc<SessionPrewarmer>) -> bool {
    RUNTIME
        .prewarmer
        .get()
        .is_some_and(|global| Arc::ptr_eq(global, prewarmer))
}

/// Stop the prewarmer and the idle reaper, waiting [`SHUTDOWN_JOIN_TIMEOUT`] for both together.
pub(crate) fn shutdown_if_started() {
    let deadline = Instant::now() + SHUTDOWN_JOIN_TIMEOUT;
    RUNTIME.shutdown_if_started(SHUTDOWN_JOIN_TIMEOUT);
    reaper::shutdown_if_started(deadline.saturating_duration_since(Instant::now()));
}

/// Unified non-blocking entry point used by both startup [`crate::disk::shared_code_search`] and `CreateSession(cwd)`.
pub(crate) fn enqueue_prewarm_when_enabled(
    cwd: &str,
    policy: SandboxReadPolicyWire,
    code_search_enabled: impl Fn() -> bool,
) {
    if !prewarm_enabled() || !code_search_enabled() || !is_serve_process() {
        return;
    }
    ensure_idle_reaper(crate::disk::new_code_search);
    let _ = session_prewarmer().enqueue_scoped(cwd, policy);
}

#[cfg(test)]
#[path = "code_search_prewarm_tests.rs"]
mod session_tests;

#[cfg(test)]
#[path = "prewarm_seed_tests.rs"]
mod seed_tests;

#[cfg(test)]
mod cochange_prewarm_tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    use crate::workspace::git_history::{CommitRecord, GitHistoryProvider};

    use super::*;

    #[derive(Default)]
    struct SpyGitHistoryProvider {
        heads: AtomicUsize,
        logs: AtomicUsize,
        pause_first_log: OnceLock<mpsc::Sender<mpsc::Sender<()>>>,
    }

    impl GitHistoryProvider for SpyGitHistoryProvider {
        fn head_fingerprint(&self, _: &str) -> Option<String> {
            self.heads.fetch_add(1, Ordering::Relaxed);
            Some("head".into())
        }

        fn recent_commits(&self, _: &str, max_commits: usize) -> Option<Vec<CommitRecord>> {
            if self.logs.fetch_add(1, Ordering::Relaxed) == 0
                && let Some(entered) = self.pause_first_log.get()
            {
                let (resume, paused) = mpsc::channel();
                entered.send(resume).unwrap();
                paused.recv().unwrap();
            }
            Some(
                (0..3.min(max_commits))
                    .map(|i| CommitRecord {
                        oid: format!("commit-{i}"),
                        subject: String::new(),
                        body: String::new(),
                        files: vec!["a.rs".into(), "b.rs".into()],
                    })
                    .collect(),
            )
        }
    }

    struct Project(PathBuf);

    impl Project {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "toshi-cochange-prewarm-{}-{id}",
                std::process::id()
            ));
            std::fs::create_dir(&path).unwrap();
            let repo = Self(path.canonicalize().unwrap());
            std::fs::create_dir(repo.0.join(".git")).unwrap();
            std::fs::write(repo.0.join("a.rs"), "fn a() {}").unwrap();
            std::fs::write(repo.0.join("b.rs"), "fn b() {}").unwrap();
            repo
        }

        fn prewarmer(
            &self,
            eligible: EligibleFn,
        ) -> (SessionPrewarmer, Arc<SpyGitHistoryProvider>) {
            let history = Arc::new(SpyGitHistoryProvider::default());
            let provider = history.clone();
            let factory: FactoryFn = Arc::new(move |root| {
                Ok(WorkspaceCodeSearch::new(root)?.with_git_history(provider.clone()))
            });
            let pool = Arc::new(SharedWorkspacePool::default());
            let root = self.0.to_str().unwrap();
            // Force publication into an existing slot so warming only the temporary walk would miss.
            pool.startup(&self.0, root, factory(root).unwrap());
            (
                SessionPrewarmer::new(Duration::ZERO, 1, 1, 1, eligible, pool, factory),
                history,
            )
        }
    }

    impl Drop for Project {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn prewarm_leaves_cochange_lazy_until_first_cochange_query() {
        let repo = Project::new();
        let (prewarmer, history) = repo.prewarmer(Arc::new(|_, _| true));
        assert_eq!(
            prewarmer.enqueue(repo.0.to_str().unwrap(), true),
            EnqueueOutcome::Queued
        );
        prewarmer.wait_idle();
        // Cold prewarm must NOT eagerly run git log for co-change history.
        assert_eq!(history.logs.load(Ordering::Relaxed), 0);
        let search = prewarmer.runner.pool.lookup_ready(&repo.0).unwrap();
        let peers = search.read().unwrap().also_changed_readable(
            "a.rs",
            5,
            Some(&ReadPolicy::default()),
            |_| true,
        );
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].path, "b.rs");
        assert_eq!(history.logs.load(Ordering::Relaxed), 1);

        // Subsequent queries and ready prewarms reuse the lazily built cache.
        assert_eq!(
            prewarmer.enqueue(repo.0.to_str().unwrap(), true),
            EnqueueOutcome::Queued
        );
        prewarmer.wait_idle();
        assert_eq!(history.logs.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn cochange_prewarm_does_not_hold_index_lock_during_git_history() {
        let repo = Project::new();
        let (prewarmer, history) = repo.prewarmer(Arc::new(|_, _| true));
        assert_eq!(
            prewarmer.enqueue(repo.0.to_str().unwrap(), true),
            EnqueueOutcome::Queued
        );
        prewarmer.wait_idle();
        assert_eq!(history.logs.load(Ordering::Relaxed), 0);
        let search = prewarmer.runner.pool.lookup(&repo.0).unwrap();
        let (entered, wait) = mpsc::channel();
        history.pause_first_log.set(entered).unwrap();
        std::thread::scope(|scope| {
            let runner = &prewarmer.runner;
            let root = &repo.0;
            scope.spawn(move || {
                runner.prewarm_cochange(root, &ReadPolicy::default());
            });
            let resume = wait.recv_timeout(Duration::from_secs(5)).unwrap();
            let writable = search.try_write().is_ok();
            resume.send(()).unwrap();
            assert!(writable, "git history blocked an index writer");
        });
        assert_eq!(history.logs.load(Ordering::Relaxed), 1);
        let peers = search.read().unwrap().also_changed_readable(
            "a.rs",
            5,
            Some(&ReadPolicy::default()),
            |_| true,
        );
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].path, "b.rs");
        assert_eq!(
            history.logs.load(Ordering::Relaxed),
            1,
            "published slot must adopt the warm cache"
        );
    }

    #[test]
    fn cancelled_or_shutdown_prewarm_skips_cochange() {
        let repo = Project::new();
        let (entered, wait) = mpsc::channel();
        let (prewarmer, history) = repo.prewarmer(Arc::new(move |_, _| {
            let (resume, paused) = mpsc::channel();
            entered.send(resume).unwrap();
            paused.recv().is_ok()
        }));
        assert_eq!(
            prewarmer.enqueue(repo.0.to_str().unwrap(), true),
            EnqueueOutcome::Queued
        );
        let resume = wait.recv_timeout(Duration::from_secs(5)).unwrap();
        prewarmer.runner.cancel_covering(&|root| root == repo.0);
        resume.send(()).unwrap();
        prewarmer.wait_idle();
        prewarmer.shutdown();
        prewarmer
            .runner
            .prewarm_cochange(&repo.0, &ReadPolicy::default());
        assert_eq!(history.heads.load(Ordering::Relaxed), 0);
        assert_eq!(history.logs.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn prewarm_cochange_skips_when_write_lock_is_held() {
        let repo = Project::new();
        let (prewarmer, history) = repo.prewarmer(Arc::new(|_, _| true));
        let search = prewarmer.runner.pool.lookup(&repo.0).unwrap();
        std::thread::scope(|scope| {
            let writer = search.write().unwrap();
            let (done, wait) = mpsc::channel();
            scope.spawn(move || {
                prewarmer
                    .runner
                    .prewarm_cochange(&repo.0, &ReadPolicy::default());
                let _ = done.send(());
            });
            let result = wait.recv_timeout(Duration::from_secs(5));
            drop(writer);
            result.expect("co-change prewarm must not wait for a writer");
        });
        assert_eq!(history.heads.load(Ordering::Relaxed), 0);
        assert_eq!(history.logs.load(Ordering::Relaxed), 0);
    }
}
