//! The live indexes of the workspaces sessions search outside the startup root ([`CodeSearchCache`]), and the
//! single flight that keeps two calls of one session, policy and root from walking the same folder at once
//! ([`CodeSearchCache::begin_cold_walk`]).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use crate::ReadPolicy;

use super::WorkspaceCodeSearch;
use crate::git_history::GitHistoryProvider;
use crate::pack::path;
use crate::parse_cache::ParseBlobStore;
use crate::shard_store::IndexShardStore;

#[path = "single_flight.rs"]
mod single_flight;
pub(crate) use single_flight::{ColdWalkFlight, ColdWalkGuard, CoveringWait, FlightTarget};
use single_flight::{Flight, Flights, Request};

/// How many workspaces a [`CodeSearchCache`] holds at once.
pub const CODE_SEARCH_CACHE_WORKSPACES: usize = 8;

/// The bytes of text a [`CodeSearchCache`] holds across its indexes before it drops the least recently asked.
pub const CODE_SEARCH_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;

/// OS-free coordination between foreground searches and a background workspace pool.
pub trait PrewarmCoordinator: Send + Sync {
    /// Invalidate pooled workspaces and in-flight prewarms covering any of
    /// `paths` after a successful Write, Edit or Patch.
    fn invalidate_paths(&self, _paths: &[&str]) {}

    /// Resolve the root and return an already-indexed workspace walked under exactly `policy`, if ready. `None` for
    /// `policy` means the caller named no policy, not that it may read everything: a shared walk is never joined then.
    fn lookup_ready(
        &self,
        canonical_root: &str,
        policy: Option<&ReadPolicy>,
    ) -> Option<Arc<RwLock<WorkspaceCodeSearch>>>;

    /// Join a queued or active prewarm until publication or cancellation. A missing,
    /// failed, capped or cancelled prewarm, or one under another policy, returns `None`.
    fn wait_or_cancel_in_flight(
        &self,
        canonical_root: &str,
        policy: Option<&ReadPolicy>,
        cancel: &dyn Fn() -> bool,
    ) -> Option<Arc<RwLock<WorkspaceCodeSearch>>>;

    /// Run an actual foreground walk after all prewarm joins and lazy fast paths.
    /// Hosts may coalesce full walks across sibling roots and reclaim scratch memory.
    fn walk_foreground(
        &self,
        index: &mut WorkspaceCodeSearch,
        fs: &dyn crate::pack::fs::Fs,
        policy: Option<&ReadPolicy>,
        subtree: Option<&str>,
        cancel: &dyn Fn() -> bool,
    ) -> Result<super::IndexStats, String> {
        index.walk_cold(fs, policy, subtree, cancel)
    }

    /// Trigger a best-effort asynchronous background prewarm of `canonical_root` under `policy`
    /// without blocking the caller. Defaults to a no-op.
    fn start_background_prewarm(&self, _canonical_root: &str, _policy: Option<&ReadPolicy>) {}
}

/// The live indexes of the workspaces sessions search outside the startup root, one per session, sandbox policy
/// and folded folder, the most recently asked first and at most [`CODE_SEARCH_CACHE_WORKSPACES`] of them: asking
/// for one more drops the one asked least recently. An index is walked through the asking session's backend and
/// held to its rules, so no other session, nor the same one under another policy, is answered from it. Each index
/// has a lock of its own, so the cache's own lock is held only while an entry is found or made, never while a
/// workspace is walked or searched.
pub struct CodeSearchCache {
    capacity: usize,
    /// The most bytes of indexed text its indexes hold together; the newest index stays whatever its size.
    max_bytes: usize,
    entries: Arc<Mutex<VecDeque<CacheEntry>>>,
    /// Where every index it makes keeps its parses, by content.
    parse_cache: Option<Arc<dyn ParseBlobStore>>,
    /// Where every index it makes keeps its immutable base shards, by key.
    shard_store: Option<Arc<dyn IndexShardStore>>,
    git_history: Option<Arc<dyn GitHistoryProvider>>,
    prewarm: Option<Arc<dyn PrewarmCoordinator>>,
    /// Short-lived candidate file lists shared across repeated cold Lazy-AST queries while prewarm runs.
    cold_discovery: Arc<Mutex<super::cold_discovery::ColdDiscoveryCache>>,
    /// The cold walks under way, by session, policy, root and folder.
    flights: Arc<Mutex<Flights>>,
    /// Notified each time a cold walk ends, however it ends.
    landed: Condvar,
}

/// One [`CodeSearchCache`] index: the session that asked, the policy it asked under, the folded root, the index.
struct CacheEntry {
    session: String,
    policy: Option<ReadPolicy>,
    root: String,
    index: Arc<RwLock<WorkspaceCodeSearch>>,
    /// When it was last asked, or last filled by a cold walk; the idle clock of [`CodeSearchCache::evict_idle`].
    last_used: Instant,
}

/// The entries, flights, and cold-discovery cache of one live [`CodeSearchCache`], held weakly.
type WeakCache = (
    Weak<Mutex<VecDeque<CacheEntry>>>,
    Weak<Mutex<Flights>>,
    Weak<Mutex<super::cold_discovery::ColdDiscoveryCache>>,
);

/// Every live [`CodeSearchCache`], for [`CodeSearchCache::evict_all_idle`].
static LIVE_CACHES: OnceLock<Mutex<Vec<WeakCache>>> = OnceLock::new();

/// The process's monotonic clock zero for [`CodeSearchCache::record_activity`].
static EPOCH: OnceLock<Instant> = OnceLock::new();

/// Milliseconds after [`EPOCH`] of the last [`CodeSearchCache::record_activity`].
static LAST_ACTIVITY_MS: AtomicU64 = AtomicU64::new(0);

fn live_caches() -> std::sync::MutexGuard<'static, Vec<WeakCache>> {
    LIVE_CACHES
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Drop every entry idle for `ttl` or more that no cold walk of its session, policy and root is filling, however
/// few are left. Locks `flights` and then `entries`, the one order every holder of both keeps.
fn evict_idle_in(
    entries: &Mutex<VecDeque<CacheEntry>>,
    flights: &Mutex<Flights>,
    ttl: Duration,
) -> usize {
    let flights = flights.lock().unwrap_or_else(PoisonError::into_inner);
    let mut entries = entries.lock().unwrap_or_else(PoisonError::into_inner);
    let before = entries.len();
    entries.retain(|entry| {
        entry.last_used.elapsed() < ttl || flights.active.iter().any(|flight| flight.fills(entry))
    });
    before - entries.len()
}

/// What one entry holds: its estimated heap bytes, and where its base shard's bytes lie and how many there are.
/// An index someone holds locked counts as empty rather than making the cache wait on it.
#[derive(Clone, Copy, Default)]
struct Footprint {
    heap_bytes: usize,
    shard: Option<(usize, usize)>,
}

impl Footprint {
    fn of(entry: &CacheEntry) -> Self {
        entry.index.try_read().map_or_else(
            |_| Self::default(),
            |index| Footprint {
                heap_bytes: index.estimated_heap_bytes(),
                shard: index
                    .index
                    .base_shard_identity()
                    .filter(|&(_, len)| len > 0),
            },
        )
    }
}

/// The bytes a set of entries holds: every heap, plus each shard mapping once however many entries share it.
#[derive(Default)]
struct BudgetTracker {
    heap_bytes: usize,
    mapped_bytes: usize,
    /// Each shard's length and how many of the entries counted read from it, by where its bytes lie.
    shards: HashMap<usize, (usize, usize)>,
}

impl BudgetTracker {
    fn of(prints: &[Footprint]) -> Self {
        let mut tracker = Self::default();
        for &print in prints {
            tracker.heap_bytes = tracker.heap_bytes.saturating_add(print.heap_bytes);
            if let Some((at, len)) = print.shard {
                let (_, readers) = tracker.shards.entry(at).or_insert_with(|| (len, 0));
                if *readers == 0 {
                    tracker.mapped_bytes = tracker.mapped_bytes.saturating_add(len);
                }
                *readers += 1;
            }
        }
        tracker
    }

    /// Stop counting `print`: its shard's bytes go only with the last entry reading from it.
    fn remove(&mut self, print: Footprint) {
        self.heap_bytes = self.heap_bytes.saturating_sub(print.heap_bytes);
        let Some((at, _)) = print.shard else { return };
        if let Some((len, readers)) = self.shards.get_mut(&at) {
            *readers = readers.saturating_sub(1);
            if *readers == 0 {
                self.mapped_bytes = self.mapped_bytes.saturating_sub(*len);
                self.shards.remove(&at);
            }
        }
    }

    fn total(&self) -> usize {
        self.heap_bytes.saturating_add(self.mapped_bytes)
    }
}

/// Pop the least recently asked entries while the bytes all of them hold ([`BudgetTracker`]) pass `max_bytes`,
/// never the first.
fn evict_over_budget_locked(entries: &mut VecDeque<CacheEntry>, max_bytes: usize) {
    let mut prints: Vec<Footprint> = entries.iter().map(Footprint::of).collect();
    let mut budget = BudgetTracker::of(&prints);
    while entries.len() > 1 && budget.total() > max_bytes {
        entries.pop_back();
        budget.remove(prints.pop().unwrap_or_default());
    }
}

/// Before a cold walk fills an index, pop the least recently asked entries while the bytes all of them hold
/// ([`BudgetTracker`]) plus the estimate for the walk (the largest entry held, with its shard) pass `max_bytes`, so
/// the old indexes are gone before the new one allocates. Never the index of `session`, `policy` and `root`, nor one a cold walk under way fills.
/// Answers how many it dropped.
fn evict_for_incoming_walk_locked(
    entries: &mut VecDeque<CacheEntry>,
    active: &[Flight],
    max_bytes: usize,
) -> usize {
    let mut prints: Vec<Footprint> = entries.iter().map(Footprint::of).collect();
    // Heap only: whether the walk's index will share a shard already held isn't known before it seals, and the
    // guard's end enforces the whole budget once it has.
    let incoming_estimate = prints
        .iter()
        .map(|print| print.heap_bytes)
        .max()
        .unwrap_or(0);
    let mut budget = BudgetTracker::of(&prints);
    let (mut at, mut dropped) = (entries.len(), 0);
    while at > 0 && budget.total().saturating_add(incoming_estimate) > max_bytes {
        at -= 1;
        let entry = &entries[at];
        if active.iter().any(|flight| flight.fills(entry)) {
            continue;
        }
        entries.remove(at);
        budget.remove(prints.remove(at));
        dropped += 1;
    }
    dropped
}

impl Default for CodeSearchCache {
    fn default() -> Self {
        CodeSearchCache::with_capacity(CODE_SEARCH_CACHE_WORKSPACES)
    }
}

impl CodeSearchCache {
    /// An empty cache of at most `capacity` workspaces, and at least one.
    pub fn with_capacity(capacity: usize) -> Self {
        let entries = Arc::new(Mutex::new(VecDeque::new()));
        let flights = Arc::new(Mutex::new(Flights::default()));
        let cold_discovery = Arc::new(Mutex::new(
            super::cold_discovery::ColdDiscoveryCache::default(),
        ));
        let mut live = live_caches();
        live.retain(|(entries, flights, cold)| {
            entries.strong_count() > 0 && flights.strong_count() > 0 && cold.strong_count() > 0
        });
        live.push((
            Arc::downgrade(&entries),
            Arc::downgrade(&flights),
            Arc::downgrade(&cold_discovery),
        ));
        drop(live);
        CodeSearchCache {
            capacity: capacity.max(1),
            max_bytes: CODE_SEARCH_CACHE_MAX_BYTES,
            entries,
            parse_cache: None,
            shard_store: None,
            git_history: None,
            prewarm: None,
            cold_discovery,
            flights,
            landed: Condvar::new(),
        }
    }

    /// How long an index may sit unasked, in seconds, before the idle sweep drops it, unless the environment says
    /// otherwise.
    pub const DEFAULT_IDLE_TTL_SECS: u64 = 600;

    /// The environment variable that sets the idle time in seconds; `0` turns the idle sweep off.
    pub const IDLE_TTL_ENV: &'static str = "TOSHI_CODE_SEARCH_IDLE_TTL_SECS";

    /// The idle time the environment asks for: `None` for `0` (no sweep), the seconds given for a positive whole
    /// number, else [`CodeSearchCache::DEFAULT_IDLE_TTL_SECS`] for an unset, empty or unreadable value.
    pub fn idle_ttl_from_env() -> Option<Duration> {
        Self::parse_idle_ttl(std::env::var(Self::IDLE_TTL_ENV).ok().as_deref())
    }

    pub(crate) fn parse_idle_ttl(raw: Option<&str>) -> Option<Duration> {
        match raw.map(str::trim).and_then(|raw| raw.parse::<u64>().ok()) {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => Some(Duration::from_secs(Self::DEFAULT_IDLE_TTL_SECS)),
        }
    }

    /// Note that a code search was asked or a walk ended just now, anywhere in this process, on a monotonic clock.
    pub fn record_activity() {
        let now = EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64;
        LAST_ACTIVITY_MS.store(now, Ordering::Relaxed);
    }

    /// How long ago [`CodeSearchCache::record_activity`] last ran, or since the process first asked when it never
    /// has.
    pub fn idle_since_last_activity() -> Duration {
        let now = EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64;
        Duration::from_millis(now.saturating_sub(LAST_ACTIVITY_MS.load(Ordering::Relaxed)))
    }

    /// Drop every index not asked for `ttl` or more, and not being filled by a cold walk, even the last one.
    /// Answers how many it dropped.
    pub fn evict_idle(&self, ttl: Duration) -> usize {
        evict_idle_in(&self.entries, &self.flights, ttl)
    }

    /// [`CodeSearchCache::evict_idle`] on every live cache in the process, forgetting the dropped ones. Answers how
    /// many indexes it dropped in all.
    pub fn evict_all_idle(ttl: Duration) -> usize {
        let live: Vec<_> = {
            let mut live = live_caches();
            live.retain(|(entries, flights, cold)| {
                entries.strong_count() > 0
                    && flights.strong_count() > 0
                    && cold.strong_count() > 0
            });
            live.iter()
                .filter_map(|(entries, flights, _)| Some((entries.upgrade()?, flights.upgrade()?)))
                .collect()
        };
        live.iter()
            .map(|(entries, flights)| evict_idle_in(entries, flights, ttl))
            .sum()
    }

    /// Look up a fresh cached cold-discovery file list for `(root, policy, max_files)`.
    pub(crate) fn get_cold_discovery(
        &self,
        root: &str,
        policy: Option<&ReadPolicy>,
        max_files: usize,
    ) -> Option<Arc<Vec<(String, String)>>> {
        self.cold_discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(root, policy, max_files)
    }

    /// Store a discovered cold-query file list for `(root, policy, max_files)`.
    pub(crate) fn put_cold_discovery(
        &self,
        root: &str,
        policy: Option<&ReadPolicy>,
        max_files: usize,
        files: Arc<Vec<(String, String)>>,
    ) {
        self.cold_discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put(root, policy, max_files, files);
    }

    /// Drop any cached cold-discovery entries for `root` (for example once the workspace is warm).
    pub fn invalidate_cold_discovery(&self, root: &str) {
        self.cold_discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invalidate_root(root);
    }

    /// Clear all cached cold-discovery entries held by this cache.
    pub fn clear_cold_discovery(&self) {
        self.cold_discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Clear all cached cold-discovery entries across every live [`CodeSearchCache`].
    pub fn clear_all_cold_discovery_caches() {
        let live: Vec<_> = {
            let mut live = live_caches();
            live.retain(|(entries, flights, cold)| {
                entries.strong_count() > 0
                    && flights.strong_count() > 0
                    && cold.strong_count() > 0
            });
            live.iter().filter_map(|(_, _, cold)| cold.upgrade()).collect()
        };
        for cold in live {
            cold.lock().unwrap_or_else(PoisonError::into_inner).clear();
        }
    }

    /// Number of live cold-discovery entries currently retained (for tests).
    #[cfg(test)]
    pub(crate) fn cold_discovery_len(&self) -> usize {
        self.cold_discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Backdate all cold-discovery entries by `by` (for TTL unit tests).
    #[cfg(test)]
    pub(crate) fn backdate_cold_discovery(&self, by: Duration) {
        self.cold_discovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .backdate(by);
    }

    /// Where the entries live, to tell whether a cache is still registered.
    #[cfg(test)]
    pub(crate) fn registry_id(&self) -> usize {
        Arc::as_ptr(&self.entries) as *const () as usize
    }

    /// Whether the cache with `registry_id` is still in the registry.
    #[cfg(test)]
    pub(crate) fn is_registered(registry_id: usize) -> bool {
        live_caches()
            .iter()
            .any(|(entries, _, _)| entries.as_ptr() as *const () as usize == registry_id)
    }

    /// Make every entry look `by` older than it is.
    #[cfg(test)]
    pub(crate) fn backdate(&self, by: Duration) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        for entry in entries.iter_mut() {
            entry.last_used = entry
                .last_used
                .checked_sub(by)
                .expect("a clock that far along");
        }
    }

    /// How many entries it holds.
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Hold at most `max_bytes` of indexed text across the indexes, dropping the least recently asked past it.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// The bytes its indexes hold together: every heap, and each mapped base shard once however many share it. An
    /// index someone holds locked counts as empty.
    pub fn total_bytes(&self) -> usize {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let prints: Vec<Footprint> = entries.iter().map(Footprint::of).collect();
        BudgetTracker::of(&prints).total()
    }

    /// Drop the least recently asked indexes while together they hold more than the byte budget, keeping the most
    /// recently asked. Indexes fill after [`CodeSearchCache::workspace`] hands them out, so a caller that has just
    /// walked one calls this again.
    pub fn evict_over_budget(&self) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        evict_over_budget_locked(&mut entries, self.max_bytes);
    }

    /// Keep the parses of every index this cache makes in `store`, by content
    /// ([`WorkspaceCodeSearch::with_parse_cache`]).
    #[must_use]
    pub fn with_parse_cache(mut self, store: Arc<dyn ParseBlobStore>) -> Self {
        self.parse_cache = Some(store);
        self
    }

    /// The store the indexes this cache makes keep their parses in, where there is one.
    pub fn parse_cache(&self) -> Option<Arc<dyn ParseBlobStore>> {
        self.parse_cache.clone()
    }

    /// Keep the base shards of every index this cache makes in `store` ([`WorkspaceCodeSearch::with_shard_store`]).
    #[must_use]
    pub fn with_shard_store(mut self, store: Arc<dyn IndexShardStore>) -> Self {
        self.shard_store = Some(store);
        self
    }

    /// The store the indexes this cache makes keep their base shards in, where there is one.
    pub fn shard_store(&self) -> Option<Arc<dyn IndexShardStore>> {
        self.shard_store.clone()
    }

    /// Supply history to each new workspace index. No history is loaded until queried.
    #[must_use]
    pub fn with_git_history(mut self, provider: Arc<dyn GitHistoryProvider>) -> Self {
        self.git_history = Some(provider);
        self
    }

    pub fn git_history(&self) -> Option<Arc<dyn GitHistoryProvider>> {
        self.git_history.clone()
    }

    #[must_use]
    pub fn with_prewarm_coordinator(mut self, coordinator: Arc<dyn PrewarmCoordinator>) -> Self {
        self.prewarm = Some(coordinator);
        self
    }

    pub fn prewarm_coordinator(&self) -> Option<&Arc<dyn PrewarmCoordinator>> {
        self.prewarm.as_ref()
    }

    /// Reconfigure a router without sharing live workspaces or losing its other providers.
    pub fn empty_like(&self) -> Self {
        Self {
            capacity: self.capacity,
            max_bytes: self.max_bytes,
            parse_cache: self.parse_cache(),
            shard_store: self.shard_store(),
            git_history: self.git_history(),
            prewarm: self.prewarm.clone(),
            ..Self::default()
        }
    }

    /// `session`'s index of the workspace at `folder` under `policy`, `folder` folded lexically (a plugin reaches
    /// no file system to resolve links), made empty where the cache doesn't hold it yet, and now the most recently
    /// asked. `Err` where `folder` can't be a workspace root.
    pub fn workspace(
        &self,
        session: &str,
        policy: Option<&ReadPolicy>,
        folder: &str,
    ) -> Result<Arc<RwLock<WorkspaceCodeSearch>>, String> {
        let root = path::absolute(folder)?;
        Self::record_activity();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let held = |entry: &CacheEntry| {
            entry.session == session && entry.policy.as_ref() == policy && entry.root == root
        };
        if let Some(at) = entries.iter().position(held) {
            let mut entry = entries.remove(at).expect("the position is in range");
            entry.last_used = Instant::now();
            let index = Arc::clone(&entry.index);
            entries.push_front(entry);
            evict_over_budget_locked(&mut entries, self.max_bytes);
            return Ok(index);
        }
        let mut made = WorkspaceCodeSearch::new(&root)?;
        if let Some(store) = self.parse_cache.clone() {
            made = made.with_parse_cache(store);
        }
        if let Some(store) = self.shard_store.clone() {
            made = made.with_shard_store(store);
        }
        if let Some(provider) = &self.git_history {
            made = made.with_git_history(Arc::clone(provider));
        }
        let index = Arc::new(RwLock::new(made));
        entries.push_front(CacheEntry {
            session: session.to_owned(),
            policy: policy.cloned(),
            root,
            index: Arc::clone(&index),
            last_used: Instant::now(),
        });
        entries.truncate(self.capacity);
        evict_over_budget_locked(&mut entries, self.max_bytes);
        Ok(index)
    }

    /// The deepest held warm index covering `folder` under this session and policy (excluding
    /// unindexed cold placeholders). Never wait for the cache, create a cold entry, refresh
    /// recency or start a walk.
    pub fn warm_covering(
        &self,
        session: &str,
        policy: Option<&ReadPolicy>,
        folder: &str,
    ) -> Option<Arc<RwLock<WorkspaceCodeSearch>>> {
        let at = path::absolute(folder).ok()?;
        let entries = self.entries.try_lock().ok()?;
        entries
            .iter()
            .filter(|entry| {
                entry.session == session
                    && entry.policy.as_ref() == policy
                    && (at == entry.root || path::below(&entry.root, &at).is_some())
                    && entry.index.try_read().is_ok_and(|index| {
                        let prefix = path::below(&entry.root, &at).filter(|rel| !rel.is_empty());
                        index.covers_indexed_prefix(prefix)
                    })
            })
            .max_by_key(|entry| entry.root.len())
            .map(|entry| Arc::clone(&entry.index))
    }

    /// `session`'s held indexes, under any policy, whose root is `path` or lies above it, for any of `paths`,
    /// without touching their order. Another session's indexes are never among them, so its edits stay its own.
    pub fn covering<'a>(
        &self,
        session: &str,
        paths: impl IntoIterator<Item = &'a str>,
    ) -> Vec<Arc<RwLock<WorkspaceCodeSearch>>> {
        let paths: Vec<String> = paths
            .into_iter()
            .filter_map(|raw| path::absolute(raw).ok())
            .collect();
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .filter(|entry| {
                entry.session == session
                    && paths
                        .iter()
                        .any(|at| *at == entry.root || path::below(&entry.root, at).is_some())
            })
            .map(|entry| Arc::clone(&entry.index))
            .collect()
    }

    /// Drop every index another session than `session` holds whose root is one of `paths`, lies above one or below
    /// one, so an edit by `session` is never missed by a session that walked the same folder before it: that session
    /// walks it again, through its own backend and under its own policy, the next time it asks. Nothing of the edit
    /// is copied into another session's index. Answers how many it dropped.
    pub fn evict_other_sessions<'a>(
        &self,
        session: &str,
        paths: impl IntoIterator<Item = &'a str>,
    ) -> usize {
        let paths: Vec<_> = paths.into_iter().collect();
        if let Some(coord) = &self.prewarm {
            coord.invalidate_paths(&paths);
        }
        self.evict_other_sessions_local(session, paths)
    }

    /// Like [`Self::evict_other_sessions`], but only evicts this cache's per-session entries
    /// without invalidating the shared [`PrewarmCoordinator`] pool.
    pub fn evict_other_sessions_local<'a>(
        &self,
        session: &str,
        paths: impl IntoIterator<Item = &'a str>,
    ) -> usize {
        let paths: Vec<String> = paths
            .into_iter()
            .filter_map(|raw| path::absolute(raw).ok())
            .collect();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let before = entries.len();
        entries.retain(|entry| {
            entry.session == session
                || !paths.iter().any(|at| {
                    *at == entry.root
                        || path::below(&entry.root, at).is_some()
                        || path::below(at, &entry.root).is_some()
                })
        });
        before - entries.len()
    }

    /// The folded roots it holds, the most recently asked first, one for each session and policy holding it.
    pub fn roots(&self) -> Vec<String> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.iter().map(|entry| entry.root.clone()).collect()
    }

    /// Begin a cold walk of `prefix` (relative to `root`, `None` for the root itself) into `session`'s index of
    /// `root` under `policy`. Where a walk of the same session, policy and root is under way over a folder that holds
    /// `prefix`, this waits, holding no index lock, until no such walk is left, and answers
    /// [`ColdWalkFlight::Waited`]: the caller asks the index again. Else it answers [`ColdWalkFlight::Lead`], and
    /// the walk lasts until its guard is dropped. Another session, policy or root never waits on this one.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn begin_cold_walk(
        &self,
        session: &str,
        policy: Option<&ReadPolicy>,
        root: &str,
        prefix: Option<&str>,
    ) -> ColdWalkFlight<'_> {
        self.begin_cold_walk_with_cancel(
            FlightTarget::Session(session.to_owned()),
            policy,
            root,
            prefix,
            &|| false,
        )
    }

    pub(crate) fn begin_cold_walk_with_cancel(
        &self,
        target: FlightTarget,
        policy: Option<&ReadPolicy>,
        root: &str,
        prefix: Option<&str>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> ColdWalkFlight<'_> {
        Request::new(target, policy, root, prefix).begin(self, is_cancelled)
    }

    /// Wait only: a scoped caller may reuse a shared walk, never start one outside its lease.
    pub(crate) fn wait_for_covering_cold_walk(
        &self,
        target: FlightTarget,
        policy: Option<&ReadPolicy>,
        root: &str,
        prefix: Option<&str>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> CoveringWait {
        Request::new(target, policy, root, prefix).wait(self, is_cancelled)
    }

    /// How many callers wait in [`CodeSearchCache::begin_cold_walk`] for a walk to end.
    #[cfg(test)]
    pub(crate) fn cold_walk_waiters(&self) -> usize {
        self.flights
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waiting
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cache_budget_is_32_mib_and_keeps_newest_workspace_live() {
        assert_eq!(CODE_SEARCH_CACHE_MAX_BYTES, 32 * 1024 * 1024);
        let cache = CodeSearchCache::default();
        assert_eq!(cache.max_bytes, 32 * 1024 * 1024);
        // Eviction past budget drops stale workspaces while keeping the newest workspace live even if it alone exceeds cap.
        let tight = CodeSearchCache::default().with_max_bytes(1);
        for root in ["/ws-old", "/ws-new"] {
            let idx = tight.workspace("s", None, root).expect("root");
            let mut guard = idx.write().expect("lock");
            assert!(
                guard
                    .index
                    .upsert_file("src/lib.rs", "pub fn budgeted() -> usize { 1 }\n")
            );
        }
        tight.evict_over_budget();
        assert_eq!(
            tight.roots(),
            ["/ws-new"],
            "older workspace evicted; newest stays live even over budget"
        );
        // Verify BudgetTracker against the 32 MiB constant directly.
        let twenty_mib = 20 * 1024 * 1024;
        let prints = [
            Footprint {
                heap_bytes: twenty_mib,
                shard: None,
            },
            Footprint {
                heap_bytes: twenty_mib,
                shard: None,
            },
        ];
        let mut budget = BudgetTracker::of(&prints);
        assert!(budget.total() > CODE_SEARCH_CACHE_MAX_BYTES);
        budget.remove(prints[1]);
        assert!(budget.total() <= CODE_SEARCH_CACHE_MAX_BYTES);
    }
}
