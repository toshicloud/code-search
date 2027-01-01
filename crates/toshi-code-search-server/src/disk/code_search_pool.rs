//! Bounded process-wide workspaces and the tool runtime's foreground join seam.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use crate::disk::repo_seed::{self, SeedRole};
use crate::protocol::SandboxReadPolicyWire;
use crate::workspace::code_search::{PrewarmCoordinator, WorkspaceCodeSearch};
use crate::workspace::{ReadPolicy, policy_partition};

use super::{
    SessionPrewarmer, ensure_idle_reaper, is_global_prewarmer, is_serve_process, prewarm_enabled,
    reaper::register_shared_index, session_prewarmer,
};

/// Default maximum number of workspace indexes kept warm in the shared pool.
pub const DEFAULT_SHARED_POOL_CAPACITY: usize = 2;
/// Minimum configurable shared workspace pool capacity.
pub const MIN_SHARED_POOL_CAPACITY: usize = 1;
/// Maximum configurable shared workspace pool capacity.
pub const MAX_SHARED_POOL_CAPACITY: usize = 16;
/// Environment variable overriding [`DEFAULT_SHARED_POOL_CAPACITY`].
pub const POOL_CAPACITY_ENV: &str = "TOSHI_CODE_SEARCH_POOL_CAPACITY";
/// Default retained-byte budget across pooled workspaces (counting shared shard mappings once).
pub const DEFAULT_SHARED_POOL_MAX_BYTES: usize = 128 * 1024 * 1024;
/// Environment variable overriding [`DEFAULT_SHARED_POOL_MAX_BYTES`].
pub const POOL_MAX_BYTES_ENV: &str = "TOSHI_CODE_SEARCH_POOL_MAX_BYTES";

pub(super) const SHARED_POOL_CAPACITY: usize = DEFAULT_SHARED_POOL_CAPACITY;
type Workspace = Arc<RwLock<WorkspaceCodeSearch>>;
type Entries = VecDeque<(PoolKey, Workspace)>;

/// What a shared index is held under: the canonical root and the partition of the effective policy it was walked with.
/// Sessions share an index only where both agree.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PoolKey {
    pub(super) root: PathBuf,
    partition: String,
}

impl PoolKey {
    /// `policy` is the effective one ([`crate::disk::read_policy::effective_policy`]).
    pub(crate) fn new(root: &Path, policy: &ReadPolicy) -> Self {
        Self {
            root: root.to_owned(),
            partition: policy_partition(Some(policy)).unwrap_or_default(),
        }
    }

    pub(super) fn partition(&self) -> &str {
        &self.partition
    }
}

/// Fixtures that don't care for the policy use the one that denies nothing.
#[cfg(test)]
impl<P: AsRef<Path> + ?Sized> From<&P> for PoolKey {
    fn from(root: &P) -> Self {
        Self::new(root.as_ref(), &ReadPolicy::default())
    }
}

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

/// Parse a raw `TOSHI_CODE_SEARCH_POOL_MAX_BYTES` value; missing, invalid, or zero falls back to
/// [`DEFAULT_SHARED_POOL_MAX_BYTES`] (`128 MiB`).
pub fn parse_pool_max_bytes_env(raw: Option<&str>) -> usize {
    raw.map(str::trim)
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&bytes| bytes > 0)
        .unwrap_or(DEFAULT_SHARED_POOL_MAX_BYTES)
}

/// Resolve the shared workspace pool byte budget from `TOSHI_CODE_SEARCH_POOL_MAX_BYTES`.
pub fn pool_max_bytes_from_env() -> usize {
    parse_pool_max_bytes_env(std::env::var(POOL_MAX_BYTES_ENV).ok().as_deref())
}

#[derive(Clone, Copy, Default)]
struct PoolFootprint {
    heap_bytes: usize,
    shard: Option<(usize, usize)>,
    idle: bool,
}

impl PoolFootprint {
    fn of(ws: &Workspace) -> Self {
        let idle_ref = Arc::strong_count(ws) == 1;
        match ws.try_read() {
            Ok(guard) => Self {
                heap_bytes: guard.estimated_heap_bytes(),
                shard: guard.base_shard_identity().filter(|&(_, len)| len > 0),
                idle: idle_ref,
            },
            Err(_) => Self {
                heap_bytes: 0,
                shard: None,
                idle: false,
            },
        }
    }
}

/// Counts every workspace's owned heap plus each unique base shard mapping only once.
#[derive(Default)]
struct PoolBudgetTracker {
    heap_bytes: usize,
    shared_bytes: usize,
    shards: HashMap<usize, (usize, usize)>,
}

impl PoolBudgetTracker {
    fn of(prints: &[PoolFootprint]) -> Self {
        let mut tracker = Self::default();
        for &print in prints {
            tracker.heap_bytes = tracker.heap_bytes.saturating_add(print.heap_bytes);
            if let Some((addr, len)) = print.shard {
                let (_, readers) = tracker.shards.entry(addr).or_insert((len, 0));
                if *readers == 0 {
                    tracker.shared_bytes = tracker.shared_bytes.saturating_add(len);
                }
                *readers += 1;
            }
        }
        tracker
    }

    fn remove(&mut self, print: PoolFootprint) {
        self.heap_bytes = self.heap_bytes.saturating_sub(print.heap_bytes);
        let Some((addr, _)) = print.shard else { return };
        if let Some((len, readers)) = self.shards.get_mut(&addr) {
            *readers = readers.saturating_sub(1);
            if *readers == 0 {
                self.shared_bytes = self.shared_bytes.saturating_sub(*len);
                self.shards.remove(&addr);
            }
        }
    }

    fn total(&self) -> usize {
        self.heap_bytes.saturating_add(self.shared_bytes)
    }
}

fn evict_entries(entries: &mut Entries, capacity: usize, max_bytes: usize) -> Vec<(PoolKey, Workspace)> {
    let mut evicted = Vec::new();
    let cap = capacity.max(MIN_SHARED_POOL_CAPACITY);
    let overflow = entries.len().saturating_sub(cap);
    evicted.extend(entries.drain(..overflow));

    if entries.len() <= 1 {
        return evicted;
    }
    let mut prints: Vec<PoolFootprint> = entries.iter().map(|(_, ws)| PoolFootprint::of(ws)).collect();
    let mut budget = PoolBudgetTracker::of(&prints);
    while entries.len() > 1 && budget.total() > max_bytes {
        // Never evict the most-recently-used/inserted entry, and skip in-flight entries.
        let victim = prints[..prints.len() - 1].iter().position(|p| p.idle);
        let Some(idx) = victim else {
            break;
        };
        if let Some(entry) = entries.remove(idx) {
            evicted.push(entry);
        }
        budget.remove(prints.remove(idx));
    }
    evicted
}

/// Most recently used last. Only clone or move Arcs under the pool lock: callers
/// may hold a workspace lock while asking for another root.
pub(crate) struct SharedWorkspacePool {
    entries: Mutex<Entries>,
    capacity: AtomicUsize,
    max_bytes: AtomicUsize,
}

impl Default for SharedWorkspacePool {
    fn default() -> Self {
        Self::with_capacity(SHARED_POOL_CAPACITY)
    }
}

impl SharedWorkspacePool {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self::with_capacity_and_max_bytes(capacity, DEFAULT_SHARED_POOL_MAX_BYTES)
    }

    pub(crate) fn with_capacity_and_max_bytes(capacity: usize, max_bytes: usize) -> Self {
        Self {
            entries: Mutex::default(),
            capacity: AtomicUsize::new(normalize_pool_capacity(capacity)),
            max_bytes: AtomicUsize::new(max_bytes.max(1)),
        }
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity.load(Ordering::Acquire)
    }

    pub(crate) fn max_bytes(&self) -> usize {
        self.max_bytes.load(Ordering::Acquire)
    }

    pub(crate) fn set_capacity(&self, capacity: usize) {
        let bounded = normalize_pool_capacity(capacity);
        self.capacity.store(bounded, Ordering::Release);
        let max_bytes = self.max_bytes();
        let evicted = {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            evict_entries(&mut entries, bounded, max_bytes)
        };
        drop(evicted);
    }

    #[allow(dead_code)]
    pub(crate) fn set_max_bytes(&self, max_bytes: usize) {
        let bounded = max_bytes.max(1);
        self.max_bytes.store(bounded, Ordering::Release);
        let capacity = self.capacity();
        let evicted = {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            evict_entries(&mut entries, capacity, bounded)
        };
        drop(evicted);
    }

    /// Deduplicated estimated bytes currently retained by pooled workspaces.
    #[cfg(test)]
    pub(crate) fn estimated_total_bytes(&self) -> usize {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let prints: Vec<PoolFootprint> = entries.iter().map(|(_, ws)| PoolFootprint::of(ws)).collect();
        PoolBudgetTracker::of(&prints).total()
    }

    fn touch(entries: &mut Entries, key: &PoolKey) -> Option<Workspace> {
        let index = entries.iter().position(|(held, _)| held == key)?;
        let entry = entries.remove(index)?;
        let search = Arc::clone(&entry.1);
        entries.push_back(entry);
        Some(search)
    }

    pub(crate) fn lookup(&self, key: impl Into<PoolKey>) -> Option<Workspace> {
        Self::touch(
            &mut self.entries.lock().unwrap_or_else(PoisonError::into_inner),
            &key.into(),
        )
    }

    /// Every policy's index of the canonical root `real`, in no set order and without counting as a use.
    pub(crate) fn all_of(&self, real: &Path) -> Vec<Workspace> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(key, _)| key.root == real)
            .map(|(_, search)| Arc::clone(search))
            .collect()
    }

    pub(crate) fn lookup_ready(&self, key: impl Into<PoolKey>) -> Option<Workspace> {
        let search = self.lookup(key)?;
        let ready = search
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_workspace_indexed();
        ready.then_some(search)
    }

    /// Evict every pooled entry overlapping `covers`, keeping entries rooted at `keep_root`.
    pub(super) fn evict_other_roots(&self, keep_root: &Path, covers: &dyn Fn(&Path) -> bool) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|(key, _)| key.root == keep_root || !covers(&key.root));
    }

    /// Serialize insertion with startup. The loser gets its candidate back so it can
    /// install a completed walk into the winning slot after releasing the pool lock.
    fn insert(
        mut entries: MutexGuard<'_, Entries>,
        capacity: usize,
        max_bytes: usize,
        key: PoolKey,
        root: &str,
        candidate: WorkspaceCodeSearch,
    ) -> (Workspace, Option<WorkspaceCodeSearch>) {
        if let Some(search) = Self::touch(&mut entries, &key) {
            return (search, Some(candidate));
        }
        let search = Arc::new(RwLock::new(candidate));
        entries.push_back((key, Arc::clone(&search)));
        let evicted = evict_entries(&mut entries, capacity, max_bytes);
        drop(entries);
        drop(evicted);
        register_shared_index(root.to_owned(), Arc::downgrade(&search));
        (search, None)
    }

    pub(crate) fn startup(
        &self,
        key: impl Into<PoolKey>,
        root: &str,
        empty: WorkspaceCodeSearch,
    ) -> (Workspace, bool) {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let capacity = self.capacity();
        let max_bytes = self.max_bytes();
        let (search, unused) = Self::insert(entries, capacity, max_bytes, key.into(), root, empty);
        (search, unused.is_none())
    }

    pub(super) fn publish_prewarmed(
        &self,
        key: PoolKey,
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
        let max_bytes = self.max_bytes();
        let (search, unused) = Self::insert(entries, capacity, max_bytes, key, root, built);
        if let Some(built) = unused {
            let mut held = search.write().unwrap_or_else(PoisonError::into_inner);
            if !cancelled() {
                held.install_prewarmed(built);
            }
            drop(held);
            drop(search);
            let evicted = {
                let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
                evict_entries(&mut entries, self.capacity(), self.max_bytes())
            };
            drop(evicted);
        }
    }
}

/// Resolve aliases even when the changed file or a parent has been deleted.
pub(in crate::disk) fn resolve_existing_prefix(path: &Path) -> Option<PathBuf> {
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
        entries.retain(|(key, _)| !covers(&key.root));
    }

    fn lookup_ready(&self, root: &str, policy: Option<&ReadPolicy>) -> Option<Workspace> {
        let real = std::fs::canonicalize(root).ok()?;
        self.0
            .runner
            .pool
            .lookup_ready(PoolKey::new(&real, policy?))
    }

    fn wait_or_cancel_in_flight(
        &self,
        root: &str,
        policy: Option<&ReadPolicy>,
        cancel: &dyn Fn() -> bool,
    ) -> Option<Workspace> {
        let key = PoolKey::new(&std::fs::canonicalize(root).ok()?, policy?);
        let runner = &self.0.runner;
        if let Some(search) = runner.pool.lookup_ready(key.clone()) {
            return Some(search);
        }
        if !runner.wait_for_walk(&key, cancel) {
            return None;
        }
        // Also closes the race where publication finished between the fast path
        // and our first acquisition of the flight mutex.
        runner.pool.lookup_ready(key)
    }

    fn walk_foreground(
        &self,
        index: &mut WorkspaceCodeSearch,
        fs: &dyn crate::workspace::pack::fs::Fs,
        policy: Option<&ReadPolicy>,
        subtree: Option<&str>,
        cancel: &dyn Fn() -> bool,
    ) -> Result<crate::workspace::code_search::IndexStats, String> {
        // Never hold the repository gate while joining a prewarm of this root.
        let guard = if subtree.is_none() {
            match repo_seed::enter_walk(index, policy_partition(policy), cancel) {
                Some(SeedRole::Leader(guard)) => Some(guard),
                Some(SeedRole::Proceed) | None => None,
                Some(SeedRole::Cancelled) => {
                    return Err(crate::workspace::code_search::WALK_CANCELLED.into());
                }
            }
        } else {
            None
        };
        let result = index.walk_cold(fs, policy, subtree, cancel);
        drop(guard);
        toshi_code_search::engine::ast::clear_thread_parsers();
        crate::notify_worker_thread_idle();
        super::release_allocator_memory();
        result
    }

    fn start_background_prewarm(&self, canonical_root: &str, policy: Option<&ReadPolicy>) {
        let Some(policy) = policy else {
            return;
        };
        if !prewarm_enabled() {
            return;
        }
        if is_global_prewarmer(&self.0) {
            if !is_serve_process() {
                return;
            }
            ensure_idle_reaper(crate::disk::new_code_search);
        }
        let asked = SandboxReadPolicyWire {
            read_denies: policy.read_denies.clone(),
            read_exceptions: policy.read_exceptions.clone(),
        };
        let _ = self.0.enqueue_scoped(canonical_root, asked);
    }
}

pub(crate) fn shared_prewarm_coordinator() -> Arc<dyn PrewarmCoordinator> {
    Arc::new(BundlePrewarmCoordinator(Arc::clone(session_prewarmer())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::FsError;
    use crate::workspace::pack::fs::{Contents, Fs, Stat};
    use toshi_code_search::sha256::sha256_hex;
    use toshi_code_search::shard_store::InMemoryShardStore;

    struct TestFs {
        files: Vec<(String, String)>,
    }
    impl Fs for TestFs {
        fn list(&self, dir: &str) -> Result<Vec<Stat>, FsError> {
            let prefix = if dir == "/" { "/".to_owned() } else { format!("{dir}/") };
            let mut seen = std::collections::BTreeSet::new();
            let mut out = Vec::new();
            for (path, body) in &self.files {
                let Some(rest) = path.strip_prefix(&prefix) else { continue };
                let name = rest.split('/').next().unwrap_or(rest);
                if !seen.insert(name.to_owned()) { continue; }
                let is_dir = rest.contains('/');
                out.push(Stat {
                    path: format!("{prefix}{name}"),
                    dir: is_dir,
                    size: if is_dir { 0 } else { body.len() as u64 },
                    digest: if is_dir { String::new() } else { format!("sha256:{}", sha256_hex(body.as_bytes())) },
                });
            }
            Ok(out)
        }
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            if let Some((_, body)) = self.files.iter().find(|(p, _)| p == path) {
                return Ok(Some(Stat {
                    path: path.to_owned(),
                    dir: false,
                    size: body.len() as u64,
                    digest: format!("sha256:{}", sha256_hex(body.as_bytes())),
                }));
            }
            let prefix = format!("{path}/");
            if self.files.iter().any(|(p, _)| p.starts_with(&prefix)) {
                return Ok(Some(Stat { path: path.to_owned(), dir: true, size: 0, digest: String::new() }));
            }
            Ok(None)
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            let (_, body) = self
                .files
                .iter()
                .find(|(p, _)| p == path)
                .ok_or_else(|| FsError::new(crate::workspace::FsErrorKind::NotFound, path))?;
            Ok(Contents {
                bytes: body.as_bytes().to_vec(),
                digest: format!("sha256:{}", sha256_hex(body.as_bytes())),
                media_type: String::new(),
            })
        }
        fn write(&self, path: &str, _bytes: &[u8], _digest: &str) -> Result<String, FsError> {
            Err(FsError::new(crate::workspace::FsErrorKind::NotFound, path))
        }
        fn delete(&self, path: &str, _digest: &str) -> Result<(), FsError> {
            Err(FsError::new(crate::workspace::FsErrorKind::NotFound, path))
        }
    }

    fn indexed_workspace(root: &str, files: usize, store: Option<Arc<InMemoryShardStore>>) -> WorkspaceCodeSearch {
        let mut entries = Vec::with_capacity(files);
        for i in 0..files {
            entries.push((
                format!("{root}/src/f{i:03}.rs"),
                format!("pub fn alpha_{i:03}(x: usize) -> usize {{ x + {i} }}\n"),
            ));
        }
        let fs = TestFs { files: entries };
        let mut ws = WorkspaceCodeSearch::new(root).expect("workspace");
        if let Some(s) = store {
            ws = ws.with_shard_store(s);
        }
        ws.index_workspace(&fs, None).expect("index");
        ws
    }

    #[test]
    fn byte_budget_evicts_lru_idle_before_count_cap_and_keeps_one() {
        let ws_a = indexed_workspace("/repo-a", 20, None);
        let one_size = ws_a.estimated_heap_bytes();
        assert!(one_size > 0);

        // Allow 8 slots by count, but only ~1.5 workspaces by byte budget.
        let pool = SharedWorkspacePool::with_capacity_and_max_bytes(8, one_size + one_size / 2);
        let (a_arc, _) = pool.startup(Path::new("/repo-a"), "/repo-a", ws_a);
        drop(a_arc); // idle now

        let (b_arc, _) = pool.startup(Path::new("/repo-b"), "/repo-b", indexed_workspace("/repo-b", 20, None));
        drop(b_arc);

        assert!(pool.lookup(Path::new("/repo-a")).is_none(), "LRU idle workspace should be evicted by byte budget");
        assert!(pool.lookup(Path::new("/repo-b")).is_some(), "newest workspace must stay resident");

        // Even a single workspace larger than max_bytes must never be evicted immediately.
        let tiny = SharedWorkspacePool::with_capacity_and_max_bytes(8, 1);
        let (only, _) = tiny.startup(Path::new("/repo-only"), "/repo-only", indexed_workspace("/repo-only", 20, None));
        drop(only);
        assert!(tiny.lookup(Path::new("/repo-only")).is_some());
    }

    #[test]
    fn byte_budget_respects_in_flight_workspaces() {
        let ws_a = indexed_workspace("/wt-a", 20, None);
        let one_size = ws_a.estimated_heap_bytes();
        let pool = SharedWorkspacePool::with_capacity_and_max_bytes(8, one_size + one_size / 2);

        // Hold an external Arc on /wt-a so it is in-flight.
        let (in_flight_a, _) = pool.startup(Path::new("/wt-a"), "/wt-a", ws_a);
        let (idle_b, _) = pool.startup(Path::new("/wt-b"), "/wt-b", indexed_workspace("/wt-b", 20, None));
        drop(idle_b);
        let (new_c, _) = pool.startup(Path::new("/wt-c"), "/wt-c", indexed_workspace("/wt-c", 20, None));
        drop(new_c);

        assert!(pool.all_of(Path::new("/wt-a")).len() == 1, "in-flight workspace must not be evicted");
        assert!(pool.all_of(Path::new("/wt-b")).is_empty(), "oldest idle workspace must be evicted instead");
        assert!(pool.all_of(Path::new("/wt-c")).len() == 1, "newest workspace must remain");
        drop(in_flight_a);
    }

    #[test]
    fn byte_budget_counts_shared_mapping_identity_once_across_siblings() {
        let store = Arc::new(InMemoryShardStore::new());
        let repo_id = "a".repeat(64);
        store.set_repo_lineage("/sib-1", &repo_id);
        store.set_repo_lineage("/sib-2", &repo_id);

        // 70 files >= SHARD_MIN_FILES (64) so both seal/reopen the shared v12 shard.
        let ws1 = indexed_workspace("/sib-1", 70, Some(Arc::clone(&store)));
        let id1 = ws1.base_shard_identity().expect("sealed shard");
        let heap1 = ws1.estimated_heap_bytes();

        let ws2 = indexed_workspace("/sib-2", 70, Some(Arc::clone(&store)));
        let id2 = ws2.base_shard_identity().expect("shared shard");
        let heap2 = ws2.estimated_heap_bytes();
        assert_eq!(id1, id2, "sibling worktrees must share the same shard mapping identity");

        let pool = SharedWorkspacePool::with_capacity_and_max_bytes(8, 256 * 1024 * 1024);
        let (a1, _) = pool.startup(Path::new("/sib-1"), "/sib-1", ws1);
        let (a2, _) = pool.startup(Path::new("/sib-2"), "/sib-2", ws2);
        drop((a1, a2));

        let total = pool.estimated_total_bytes();
        assert_eq!(total, heap1 + heap2 + id1.1, "shared shard bytes must be counted only once");
        assert!(total < heap1 + heap2 + id1.1 * 2);
    }

    #[test]
    fn enqueue_scoped_dedupes_in_flight_walk_and_promotes_to_ready() {
        use std::sync::mpsc;
        use std::time::Duration;

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "toshi-prewarm-dedupe-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.canonicalize().unwrap();
        std::fs::write(root.join("lib.rs"), "pub fn promoted_symbol() {}\n").unwrap();
        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"p\"\n").unwrap();
        let root_str = root.to_str().unwrap();

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let walks = Arc::new(AtomicUsize::new(0));
        let walks_bg = Arc::clone(&walks);

        let pool = Arc::new(SharedWorkspacePool::with_capacity(2));
        let prewarmer = Arc::new(SessionPrewarmer::new(
            Duration::from_secs(60),
            2,
            8,
            8,
            Arc::new(|_, _| true),
            Arc::clone(&pool),
            Arc::new(move |r| {
                walks_bg.fetch_add(1, Ordering::AcqRel);
                let _ = entered_tx.send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
                WorkspaceCodeSearch::new(r)
            }),
        ));

        let policy = SandboxReadPolicyWire::default();
        assert_eq!(
            prewarmer.enqueue_scoped(root_str, policy.clone()),
            crate::disk::code_search_prewarm::EnqueueOutcome::Queued
        );
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // While the first walk is actively in flight, duplicate requests must not queue another walk.
        assert_eq!(
            prewarmer.enqueue_scoped(root_str, policy.clone()),
            crate::disk::code_search_prewarm::EnqueueOutcome::SkippedDuplicate
        );
        let _ = release_tx.send(());
        prewarmer.wait_idle();

        assert_eq!(walks.load(Ordering::Acquire), 1);
        let eff = crate::disk::read_policy::effective_policy(&policy, root_str, &root).unwrap();
        let ready = pool
            .lookup_ready(PoolKey::new(&root, &eff))
            .expect("background prewarm promoted workspace to ready");
        assert!(ready.read().unwrap().is_workspace_indexed());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
