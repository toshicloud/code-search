//! Bounded process-wide workspaces and the tool runtime's foreground join seam.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use crate::workspace::code_search::{PrewarmCoordinator, WorkspaceCodeSearch};

use super::{SessionPrewarmer, reaper::register_shared_index, session_prewarmer};

/// Default maximum number of workspace indexes kept warm in the shared pool.
pub const DEFAULT_SHARED_POOL_CAPACITY: usize = 2;
/// Minimum configurable shared workspace pool capacity.
pub const MIN_SHARED_POOL_CAPACITY: usize = 1;
/// Maximum configurable shared workspace pool capacity.
pub const MAX_SHARED_POOL_CAPACITY: usize = 16;
/// Environment variable overriding [`DEFAULT_SHARED_POOL_CAPACITY`].
pub const POOL_CAPACITY_ENV: &str = "TOSHI_CODE_SEARCH_POOL_CAPACITY";

pub(super) const SHARED_POOL_CAPACITY: usize = DEFAULT_SHARED_POOL_CAPACITY;
type Workspace = Arc<RwLock<WorkspaceCodeSearch>>;
type Entries = VecDeque<(PathBuf, Workspace)>;

/// Bound a workspace pool capacity to `[1, 16]`, falling back to
/// [`DEFAULT_SHARED_POOL_CAPACITY`] (`2`) when `capacity == 0`.
pub fn normalize_pool_capacity(capacity: usize) -> usize {
    if capacity == 0 {
        DEFAULT_SHARED_POOL_CAPACITY
    } else {
        capacity.clamp(MIN_SHARED_POOL_CAPACITY, MAX_SHARED_POOL_CAPACITY)
    }
}

/// Parse a raw `TOSHI_CODE_SEARCH_POOL_CAPACITY` value into a bounded pool capacity.
///
/// Missing, empty, invalid, or `0` values fall back to [`DEFAULT_SHARED_POOL_CAPACITY`] (`2`);
/// values above [`MAX_SHARED_POOL_CAPACITY`] (`16`) clamp to `16`.
pub fn parse_pool_capacity_env(raw: Option<&str>) -> usize {
    raw.map(str::trim)
        .and_then(|value| value.parse::<usize>().ok())
        .map_or(DEFAULT_SHARED_POOL_CAPACITY, normalize_pool_capacity)
}

/// Resolve the shared workspace pool capacity from `TOSHI_CODE_SEARCH_POOL_CAPACITY`.
pub fn pool_capacity_from_env() -> usize {
    parse_pool_capacity_env(std::env::var(POOL_CAPACITY_ENV).ok().as_deref())
}

/// Most recently used last. Only clone or move Arcs under the pool lock: callers
/// may hold a workspace lock while asking for another root.
pub(crate) struct SharedWorkspacePool {
    entries: Mutex<Entries>,
    capacity: AtomicUsize,
}

impl Default for SharedWorkspacePool {
    fn default() -> Self {
        Self::with_capacity(SHARED_POOL_CAPACITY)
    }
}

impl SharedWorkspacePool {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Mutex::default(),
            capacity: AtomicUsize::new(normalize_pool_capacity(capacity)),
        }
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity.load(Ordering::Acquire)
    }

    pub(crate) fn set_capacity(&self, capacity: usize) {
        let bounded = normalize_pool_capacity(capacity);
        self.capacity.store(bounded, Ordering::Release);
        let evicted: Vec<_> = {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            let overflow = entries.len().saturating_sub(bounded);
            entries.drain(..overflow).collect()
        };
        drop(evicted);
    }

    fn touch(entries: &mut Entries, real: &Path) -> Option<Workspace> {
        let index = entries.iter().position(|(root, _)| root == real)?;
        let entry = entries.remove(index)?;
        let search = Arc::clone(&entry.1);
        entries.push_back(entry);
        Some(search)
    }

    pub(crate) fn lookup(&self, real: &Path) -> Option<Workspace> {
        Self::touch(
            &mut self.entries.lock().unwrap_or_else(PoisonError::into_inner),
            real,
        )
    }

    pub(super) fn lookup_ready(&self, real: &Path) -> Option<Workspace> {
        let search = self.lookup(real)?;
        let ready = search
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_workspace_indexed();
        ready.then_some(search)
    }

    /// Serialize insertion with startup. The loser gets its candidate back so it can
    /// install a completed walk into the winning slot after releasing the pool lock.
    fn insert(
        mut entries: MutexGuard<'_, Entries>,
        capacity: usize,
        real: &Path,
        root: &str,
        candidate: WorkspaceCodeSearch,
    ) -> (Workspace, Option<WorkspaceCodeSearch>) {
        if let Some(search) = Self::touch(&mut entries, real) {
            return (search, Some(candidate));
        }
        let search = Arc::new(RwLock::new(candidate));
        entries.push_back((real.to_owned(), Arc::clone(&search)));
        let overflow = entries
            .len()
            .saturating_sub(capacity.max(MIN_SHARED_POOL_CAPACITY));
        let evicted: Vec<_> = entries.drain(..overflow).collect();
        drop(entries);
        drop(evicted);
        register_shared_index(root.to_owned(), Arc::downgrade(&search));
        (search, None)
    }

    pub(crate) fn startup(
        &self,
        real: &Path,
        root: &str,
        empty: WorkspaceCodeSearch,
    ) -> (Workspace, bool) {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let capacity = self.capacity();
        let (search, unused) = Self::insert(entries, capacity, real, root, empty);
        (search, unused.is_none())
    }

    pub(super) fn publish_prewarmed(
        &self,
        real: &Path,
        root: &str,
        built: WorkspaceCodeSearch,
        cancelled: &dyn Fn() -> bool,
    ) {
        // Invalidation cancels before evicting under this same lock. A walk
        // that just finished either loses its slot or never inserts it.
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if cancelled() {
            return;
        }
        let capacity = self.capacity();
        let (search, unused) = Self::insert(entries, capacity, real, root, built);
        if let Some(built) = unused {
            let mut held = search.write().unwrap_or_else(PoisonError::into_inner);
            if !cancelled() {
                held.install_prewarmed(built);
            }
        }
    }
}

/// Resolve aliases even when the changed file or a parent has been deleted.
pub(super) fn resolve_existing_prefix(path: &Path) -> Option<PathBuf> {
    path.ancestors().find_map(|ancestor| {
        let real = std::fs::canonicalize(ancestor).ok()?;
        Some(real.join(path.strip_prefix(ancestor).ok()?))
    })
}

pub(super) struct BundlePrewarmCoordinator(pub(super) Arc<SessionPrewarmer>);

impl PrewarmCoordinator for BundlePrewarmCoordinator {
    fn invalidate_paths(&self, paths: &[&str]) {
        let resolved: Vec<_> = paths
            .iter()
            .filter_map(|path| resolve_existing_prefix(Path::new(path)))
            .collect();
        let covers = |root: &Path| {
            paths.iter().any(|path| Path::new(path).starts_with(root))
                || resolved.iter().any(|path| path.starts_with(root))
        };
        let runner = &self.0.runner;
        runner.cancel_covering(&covers);
        let mut entries = runner
            .pool
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        entries.retain(|(root, _)| !covers(root));
    }

    fn lookup_ready(&self, root: &str) -> Option<Workspace> {
        self.0
            .runner
            .pool
            .lookup_ready(&std::fs::canonicalize(root).ok()?)
    }

    fn wait_or_cancel_in_flight(&self, root: &str, cancel: &dyn Fn() -> bool) -> Option<Workspace> {
        let real = std::fs::canonicalize(root).ok()?;
        let runner = &self.0.runner;
        if let Some(search) = runner.pool.lookup_ready(&real) {
            return Some(search);
        }
        if !runner.wait_for_walk(root, &real, cancel) {
            return None;
        }
        // Also closes the race where publication finished between the fast path
        // and our first acquisition of the flight mutex.
        runner.pool.lookup_ready(&real)
    }
}

pub(crate) fn shared_prewarm_coordinator() -> Arc<dyn PrewarmCoordinator> {
    Arc::new(BundlePrewarmCoordinator(Arc::clone(session_prewarmer())))
}
