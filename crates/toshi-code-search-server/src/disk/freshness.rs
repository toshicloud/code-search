//! Zero-dependency incremental disk freshness sync for warm [`WorkspaceCodeSearch`] indexes.
//!
//! All filesystem metadata probes, directory listings, and file reads run outside the index lock.
//! When nothing changed on disk outside the racy-timestamp window, sync performs zero file reads,
//! zero directory listings, zero parses, and zero write locks.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use toshi_code_search::engine::is_denied_secret_path;

use crate::disk::DiskFs;
use crate::disk::compact_path_map::CompactPathMap;
use crate::disk::freshness_watch::{WatchDelta, WorkspaceWatcher};
use crate::workspace::code_search::WorkspaceCodeSearch;
use crate::workspace::pack::fs::{DigestStatus, Fs};
use crate::workspace::pack::sandbox_fs;
use crate::workspace::{FsErrorKind, ReadPolicy};

/// Filesystem mtime granularity fence (matches git's racy-git protection).
const RACY_WINDOW_NS: i128 = 2_000_000_000;
/// Above this many changed files, reset the index so the next search does one clean walk.
const MAX_FRESHNESS_CHANGES: usize = 128;
/// Bounded retry attempts when a concurrent writer advances generation during sync.
const MAX_SYNC_RETRIES: usize = 3;
/// Maximum distinct dirty files accumulated in memory before promoting to a full parallel rescan.
const MAX_PENDING_DIRTY_FILES: usize = 64;
/// Minimum tracked entries before spawning parallel stat workers.
const PARALLEL_STAT_THRESHOLD: usize = 256;
/// Maximum parallel stat workers during fallback sweeps and initial snapshot capture.
const MAX_STAT_WORKERS: usize = 8;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum PendingWatch {
    #[default]
    Clean,
    Dirty {
        touched_dirs: BTreeSet<String>,
        touched_files: BTreeSet<String>,
    },
    FullRescan,
}

#[derive(Debug)]
struct WatchState {
    watcher: Option<WorkspaceWatcher>,
    pending: PendingWatch,
    event_seq: u64,
    needs_rearm: bool,
}

impl WatchState {
    fn new(watcher: WorkspaceWatcher) -> Self {
        Self {
            watcher: Some(watcher),
            pending: PendingWatch::Clean,
            event_seq: 0,
            needs_rearm: false,
        }
    }

    #[cfg(test)]
    fn is_active(&self) -> bool {
        self.watcher.is_some()
    }

    fn poll_delta(&mut self) -> Option<(PendingWatch, u64, bool)> {
        let watcher = self.watcher.as_mut()?;
        let fresh = watcher.drain_events();
        if watcher.take_needs_rearm() {
            self.needs_rearm = true;
        }
        match fresh {
            WatchDelta::Clean => {}
            WatchDelta::FullRescan => {
                self.pending = PendingWatch::FullRescan;
                self.event_seq = self.event_seq.wrapping_add(1);
            }
            WatchDelta::Dirty {
                touched_dirs,
                touched_files,
            } => {
                self.event_seq = self.event_seq.wrapping_add(1);
                match &mut self.pending {
                    PendingWatch::Clean => {
                        self.pending = PendingWatch::Dirty {
                            touched_dirs,
                            touched_files,
                        };
                    }
                    PendingWatch::Dirty {
                        touched_dirs: dirs,
                        touched_files: files,
                    } => {
                        dirs.extend(touched_dirs);
                        files.extend(touched_files);
                        if files.len() > MAX_PENDING_DIRTY_FILES {
                            self.pending = PendingWatch::FullRescan;
                        }
                    }
                    PendingWatch::FullRescan => {}
                }
            }
        }
        Some((self.pending.clone(), self.event_seq, self.needs_rearm))
    }

    fn rearm_if_needed<'a>(
        &mut self,
        real_root: &Path,
        dirs: impl IntoIterator<Item = &'a str>,
        policy: Option<&ReadPolicy>,
        force: bool,
    ) -> Option<u64> {
        let watcher = self.watcher.as_mut()?;
        if !force && !self.needs_rearm {
            return Some(self.event_seq);
        }
        if watcher.rearm(real_root, dirs, |path| {
            allowed(policy, &path.to_string_lossy())
        }) {
            self.needs_rearm = false;
            self.event_seq = self.event_seq.wrapping_add(1);
            Some(self.event_seq)
        } else {
            self.watcher = None;
            self.needs_rearm = false;
            None
        }
    }

    fn add_dir(&mut self, dir_rel: &str) -> bool {
        if let Some(watcher) = self.watcher.as_mut() {
            if watcher.add_dir(dir_rel) {
                return true;
            }
            self.watcher = None;
        }
        false
    }

    fn mark_consumed(&mut self, seen_seq: u64) -> bool {
        if self.event_seq == seen_seq {
            let had_pending = !matches!(self.pending, PendingWatch::Clean);
            self.pending = PendingWatch::Clean;
            had_pending
        } else {
            false
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileSig {
    mtime_ns: i64,
    ctime_ns: i64,
    len: u64,
    ino: u64,
}

const _: () = assert!(std::mem::size_of::<FileSig>() == 32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MetaSig {
    sig: FileSig,
    hash: u64,
}

#[derive(Clone, Debug)]
struct Snapshot {
    real_root: PathBuf,
    generation: u64,
    snapshot_seq: u64,
    captured_at_ns: i128,
    captured_policy: Option<ReadPolicy>,
    baseline_verified: bool,
    files: CompactPathMap<FileSig>,
    dirs: CompactPathMap<FileSig>,
    meta_files: CompactPathMap<Option<MetaSig>>,
    pending_paths: BTreeSet<String>,
    force_sync: bool,
    force_sync_seq: u64,
    watcher: Option<Arc<Mutex<WatchState>>>,
}

type SnapshotEntry = (Weak<RwLock<WorkspaceCodeSearch>>, Arc<Snapshot>);

#[cfg(test)]
#[derive(Default)]
struct FreshnessMetrics {
    watch_clean_hits: AtomicUsize,
    watch_dirty_hits: AtomicUsize,
    full_scans: AtomicUsize,
}

#[cfg(test)]
#[derive(Clone)]
struct TestWatchBudget {
    counter: Arc<AtomicUsize>,
    max_workspaces: usize,
    max_watch_dirs: usize,
}

#[derive(Default)]
pub struct DiskFreshnessStore {
    entries: Mutex<HashMap<usize, SnapshotEntry>>,
    #[cfg(test)]
    metrics: FreshnessMetrics,
    #[cfg(test)]
    watch_budget: Option<TestWatchBudget>,
}

#[cfg(test)]
impl DiskFreshnessStore {
    pub(crate) fn with_isolated_watch_budget(max_workspaces: usize, max_watch_dirs: usize) -> Self {
        Self {
            entries: Mutex::default(),
            metrics: FreshnessMetrics::default(),
            watch_budget: Some(TestWatchBudget {
                counter: Arc::new(AtomicUsize::new(0)),
                max_workspaces,
                max_watch_dirs,
            }),
        }
    }

    pub(crate) fn watch_clean_hits(&self) -> usize {
        self.metrics.watch_clean_hits.load(Ordering::Acquire)
    }

    pub(crate) fn watch_dirty_hits(&self) -> usize {
        self.metrics.watch_dirty_hits.load(Ordering::Acquire)
    }

    pub(crate) fn full_scans(&self) -> usize {
        self.metrics.full_scans.load(Ordering::Acquire)
    }

    pub(crate) fn active_budget_watchers(&self) -> usize {
        self.watch_budget
            .as_ref()
            .map_or(0, |budget| budget.counter.load(Ordering::Acquire))
    }

    pub(crate) fn has_active_watcher(&self, search: &Arc<RwLock<WorkspaceCodeSearch>>) -> bool {
        let key = Arc::as_ptr(search) as usize;
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .get(&key)
            .and_then(|(weak, snap)| {
                weak.upgrade()
                    .filter(|w| Arc::ptr_eq(w, search))
                    .and(snap.watcher.as_ref())
            })
            .is_some_and(|w| w.lock().unwrap_or_else(PoisonError::into_inner).is_active())
    }
}

impl DiskFreshnessStore {
    /// Drop dead `Weak` snapshot entries and shrink excess table capacity.
    pub fn prune_dead(&self) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        if entries.is_empty() || entries.capacity() > entries.len().saturating_mul(2) + 8 {
            entries.shrink_to_fit();
        }
    }

    /// Drop any freshness snapshots for `real_root`.
    pub fn clear_root(&self, real_root: &Path) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, snap)| weak.strong_count() > 0 && snap.real_root != real_root);
    }

    /// Mark explicit `paths` invalidated for `search` at `real_root` so the next search
    /// re-checks and re-indexes them if they still exist on disk.
    /// Returns `true` if a matching snapshot was updated, or `false` if the caller must reset.
    pub fn mark_invalidated(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        paths: &[PathBuf],
        expected_generation: u64,
        new_generation: u64,
    ) -> bool {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        let Some((weak, snap)) = entries.get_mut(&key) else {
            return false;
        };
        if weak.upgrade().is_none_or(|w| !Arc::ptr_eq(&w, search))
            || snap.real_root != real_root
            || snap.generation != expected_generation
        {
            return false;
        }
        let snap = Arc::make_mut(snap);
        snap.generation = new_generation;
        snap.snapshot_seq = snap.snapshot_seq.wrapping_add(1);
        for path in paths {
            let Ok(rel) = path.strip_prefix(real_root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().into_owned();
            if rel_str.is_empty() || rel_str.ends_with(".gitignore") {
                entries.remove(&key);
                return false;
            }
            snap.files.remove(&rel_str);
            snap.pending_paths.insert(rel_str);
        }
        true
    }

    /// Mark an already-indexed snapshot for `search` at `real_root` to run a full metadata
    /// and racy-window verification pass on the next [`Self::sync_if_indexed`], preserving
    /// the warm index instead of resetting it.
    /// Returns `true` only if an up-to-date snapshot exists for `(search, real_root, generation)`.
    pub fn mark_force_sync(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        generation: u64,
    ) -> bool {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        let Some((weak, snap)) = entries.get_mut(&key) else {
            return false;
        };
        if weak.upgrade().is_none_or(|w| !Arc::ptr_eq(&w, search))
            || snap.real_root != real_root
            || snap.generation != generation
        {
            return false;
        }
        let snap = Arc::make_mut(snap);
        snap.force_sync = true;
        snap.force_sync_seq = snap.force_sync_seq.wrapping_add(1);
        snap.snapshot_seq = snap.snapshot_seq.wrapping_add(1);
        true
    }

    /// Drop any freshness snapshot for `search` alone.
    pub fn remove_search(&self, search: &Arc<RwLock<WorkspaceCodeSearch>>) {
        self.remove(search);
    }

    /// Synchronize an already-indexed `WorkspaceCodeSearch` with on-disk edits, creations,
    /// deletions, and `.gitignore` / `.git/HEAD` changes before answering a warm search.
    pub fn sync_if_indexed(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        disk: &DiskFs,
        policy: Option<&ReadPolicy>,
    ) {
        let _ = self.sync_if_indexed_with_hook(search, real_root, disk, policy, &mut || {});
    }

    /// Reconcile freshness and return the index generation only when confirmed clean against disk
    /// under `policy` with a verified baseline and no pending drift.
    pub(crate) fn sync_if_indexed_verified(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        disk: &DiskFs,
        policy: Option<&ReadPolicy>,
    ) -> Option<u64> {
        self.sync_if_indexed_with_hook(search, real_root, disk, policy, &mut || {})
    }

    fn verified_clean_generation(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        policy: Option<&ReadPolicy>,
    ) -> Option<u64> {
        let (generation, indexed) = index_state(search)?;
        if !indexed {
            return None;
        }
        let snap = self.get_matching(search, generation)?;
        (snap.baseline_verified
            && !snap.force_sync
            && snap.pending_paths.is_empty()
            && policy == snap.captured_policy.as_ref())
        .then_some(generation)
    }

    fn sync_if_indexed_with_hook(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        disk: &DiskFs,
        policy: Option<&ReadPolicy>,
        before_apply: &mut dyn FnMut(),
    ) -> Option<u64> {
        for attempt in 0..MAX_SYNC_RETRIES {
            let (generation, indexed) = index_state(search)?;
            if !indexed {
                return None;
            }
            let snapshot = match self.lookup_snapshot(search, generation) {
                SnapshotLookup::Matched(snap) => snap,
                SnapshotLookup::Absent if attempt == 0 => {
                    // No snapshot yet (e.g. background prewarm finished before the first search):
                    // capture one with digest & untracked-file checks, and immediately reconcile
                    // if any pre-watch drift was detected.
                    if self.capture(search, real_root, Some(disk), policy)
                        == CaptureOutcome::HasPending
                    {
                        continue;
                    }
                    return self.verified_clean_generation(search, policy);
                }
                SnapshotLookup::Absent | SnapshotLookup::StaleForced => {
                    // A forced invalidation was pending or a concurrent non-freshness writer moved
                    // generation past our baseline; fail closed with reset rather than baselining
                    // over missed creations.
                    self.reset_and_remove(search);
                    return None;
                }
                SnapshotLookup::Stale if attempt == 0 => {
                    if self.capture(search, real_root, Some(disk), policy)
                        == CaptureOutcome::HasPending
                    {
                        continue;
                    }
                    return self.verified_clean_generation(search, policy);
                }
                SnapshotLookup::Stale => {
                    self.reset_and_remove(search);
                    return None;
                }
            };
            let sync_now_ns = now_ns();
            let seen_seq = snapshot.force_sync_seq;
            let expected_snapshot_seq = snapshot.snapshot_seq;
            let was_force_sync = snapshot.force_sync;
            let same_policy = policy == snapshot.captured_policy.as_ref();
            let can_use_watch_fast_path = !was_force_sync
                && snapshot.baseline_verified
                && snapshot.pending_paths.is_empty()
                && same_policy;

            let polled = snapshot.watcher.as_ref().and_then(|w| {
                w.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .poll_delta()
            });

            if can_use_watch_fast_path && matches!(polled, Some((PendingWatch::Clean, _, false))) {
                #[cfg(test)]
                self.metrics
                    .watch_clean_hits
                    .fetch_add(1, Ordering::Relaxed);
                return Some(generation);
            }

            let (outcome, watch_seq, ran_full_scan) = if can_use_watch_fast_path
                && let Some((
                    PendingWatch::Dirty {
                        ref touched_dirs,
                        ref touched_files,
                    },
                    wseq,
                    false,
                )) = polled
            {
                #[cfg(test)]
                self.metrics
                    .watch_dirty_hits
                    .fetch_add(1, Ordering::Relaxed);
                match check_dirty_subset(
                    search,
                    &snapshot,
                    real_root,
                    disk,
                    policy,
                    touched_dirs,
                    touched_files,
                ) {
                    DirtyCheckOutcome::Resolved(outcome) => (outcome, Some(wseq), false),
                    DirtyCheckOutcome::FallbackFullRescan => {
                        #[cfg(test)]
                        self.metrics.full_scans.fetch_add(1, Ordering::Relaxed);
                        let wseq = snapshot.watcher.as_ref().and_then(|w| {
                            w.lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .rearm_if_needed(
                                    real_root,
                                    snapshot.dirs.keys(),
                                    policy,
                                    true,
                                )
                        });
                        let outcome = check_changes(
                            search,
                            &snapshot,
                            real_root,
                            disk,
                            policy,
                            same_policy,
                            snapshot.watcher.as_ref(),
                            true,
                        );
                        (outcome, wseq, true)
                    }
                }
            } else {
                #[cfg(test)]
                self.metrics.full_scans.fetch_add(1, Ordering::Relaxed);
                let was_watch_full_rescan =
                    matches!(polled, Some((PendingWatch::FullRescan, _, _)));
                let needs_rearm =
                    !same_policy || polled.as_ref().is_some_and(|(_, _, rearm)| *rearm);
                let wseq = if let Some(w) = snapshot.watcher.as_ref() {
                    if needs_rearm {
                        w.lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .rearm_if_needed(
                                real_root,
                                snapshot.dirs.keys(),
                                policy,
                                !same_policy,
                            )
                    } else {
                        polled.as_ref().map(|(_, seq, _)| *seq)
                    }
                } else {
                    None
                };
                let outcome = check_changes(
                    search,
                    &snapshot,
                    real_root,
                    disk,
                    policy,
                    same_policy,
                    snapshot.watcher.as_ref(),
                    was_watch_full_rescan,
                );
                (outcome, wseq, true)
            };

            match outcome {
                CheckOutcome::Clean => {
                    self.finish_sync_clean(
                        search,
                        generation,
                        expected_snapshot_seq,
                        seen_seq,
                        sync_now_ns,
                        policy,
                        snapshot.watcher.as_ref(),
                        watch_seq,
                        was_force_sync,
                        !same_policy,
                        ran_full_scan,
                    );
                    return self.verified_clean_generation(search, policy);
                }
                CheckOutcome::Reset => {
                    self.reset_and_remove(search);
                    return None;
                }
                CheckOutcome::Apply(plan) => {
                    before_apply();
                    match self.apply_and_commit(
                        search,
                        &snapshot,
                        plan,
                        real_root,
                        sync_now_ns,
                        seen_seq,
                        policy,
                        watch_seq,
                        ran_full_scan,
                    ) {
                        ApplyOutcome::Committed => {
                            return self.verified_clean_generation(search, policy);
                        }
                        ApplyOutcome::NotIndexed => {
                            self.remove(search);
                            return None;
                        }
                        ApplyOutcome::GenerationMismatch => {
                            // Another writer or peer sync advanced generation, snapshot_seq, or
                            // watch event_seq before we locked `search`; retry cleanly against the
                            // latest snapshot without applying a stale plan.
                            continue;
                        }
                    }
                }
            }
        }
        // Retry budget exhausted under sustained concurrent mutation: fail closed so the caller
        // walks cleanly rather than returning stale results or baselining over missed creations.
        self.reset_and_remove(search);
        None
    }

    fn reset_and_remove(&self, search: &Arc<RwLock<WorkspaceCodeSearch>>) {
        let mut index = search.write().unwrap_or_else(PoisonError::into_inner);
        index.reset();
        self.remove(search);
    }

    /// Capture an initial snapshot when an index just became indexed (or its generation moved).
    pub fn capture_if_stale(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        policy: Option<&ReadPolicy>,
    ) {
        let Some((generation, indexed)) = index_state(search) else {
            return;
        };
        if !indexed || self.get_matching(search, generation).is_some() {
            return;
        }
        let _ = self.capture(search, real_root, None, policy);
    }

    /// Capture an initial snapshot with fast parallel digest verification against `disk`.
    /// When all indexed digests match and no untracked source files exist on disk, the snapshot
    /// is immediately marked baseline-verified so the very next warm search uses the O(1) watch
    /// clean fast path.
    pub(crate) fn capture_if_stale_with_disk(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        disk: &DiskFs,
        policy: Option<&ReadPolicy>,
    ) {
        let Some((generation, indexed)) = index_state(search) else {
            return;
        };
        if !indexed || self.get_matching(search, generation).is_some() {
            return;
        }
        let _ = self.capture(search, real_root, Some(disk), policy);
    }

    fn new_watcher(&self, real_root: &Path) -> Option<WorkspaceWatcher> {
        #[cfg(test)]
        if let Some(budget) = &self.watch_budget {
            return WorkspaceWatcher::try_new_with_budget(
                real_root,
                Arc::clone(&budget.counter),
                budget.max_workspaces,
                budget.max_watch_dirs,
            );
        }
        WorkspaceWatcher::try_new(real_root)
    }

    fn prune_before_capture(&self, search: &Arc<RwLock<WorkspaceCodeSearch>>, generation: u64) {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|k, (weak, snap)| {
            let Some(alive) = weak.upgrade() else {
                return false;
            };
            if *k == key && Arc::ptr_eq(&alive, search) {
                // Keep a matching or force-synced snapshot; drop stale ones to free watcher slots.
                snap.generation == generation || snap.force_sync
            } else {
                true
            }
        });
    }

    fn capture(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        disk: Option<&DiskFs>,
        policy: Option<&ReadPolicy>,
    ) -> CaptureOutcome {
        let captured_at_ns = now_ns();
        let (generation, indexed, max_file_bytes, indexed_files) = {
            let index = search.read().unwrap_or_else(PoisonError::into_inner);
            if !index.is_workspace_indexed() {
                return CaptureOutcome::Skipped;
            }
            let entries: Vec<(String, Option<String>)> = index
                .indexed_paths(|_| true)
                .into_iter()
                .map(|rel| {
                    let sha = index.file_sha256(&rel).map(str::to_owned);
                    (rel, sha)
                })
                .collect();
            (index.generation(), true, index.max_file_bytes(), entries)
        };
        if !indexed {
            return CaptureOutcome::Skipped;
        }

        // Release dead/stale watcher slots before attempting to open a new inotify fd.
        self.prune_before_capture(search, generation);

        // Phase 1: Collect candidate directories and arm `inotify` watches BEFORE stat'ing
        // files, dirs, meta files, or verifying digests so any concurrent write queues an event.
        let mut watcher = self.new_watcher(real_root);
        let mut candidate_dirs: BTreeSet<String> = BTreeSet::new();

        // Always track the root directory so creating the very first file in an empty repo is caught.
        let root_str = real_root.to_string_lossy();
        if allowed(policy, &root_str) {
            candidate_dirs.insert(String::new());
        }

        let mut indexed_set = HashSet::with_capacity(indexed_files.len());
        let mut allowed_files = Vec::with_capacity(indexed_files.len());
        for (rel, sha) in indexed_files {
            indexed_set.insert(rel.clone());
            let abs = real_root.join(&rel);
            if !allowed(policy, &abs.to_string_lossy()) {
                continue;
            }
            let mut parent = Path::new(&rel).parent();
            while let Some(dir) = parent {
                let dir_rel = dir.to_string_lossy().into_owned();
                if candidate_dirs.contains(&dir_rel) {
                    break;
                }
                let dir_abs = if dir_rel.is_empty() {
                    real_root.to_path_buf()
                } else {
                    real_root.join(&dir_rel)
                };
                if allowed(policy, &dir_abs.to_string_lossy()) {
                    candidate_dirs.insert(dir_rel);
                }
                parent = dir.parent();
            }
            allowed_files.push((rel, sha));
        }

        // Record subdirectories (including previously empty ones nested under populated parents)
        // without holding the index lock, arming each directory's watch BEFORE `stat_dir` and
        // `read_dir`. While listing each directory, also record any untracked regular source file
        // into `pending_paths` so pre-watch creations older than `RACY_WINDOW_NS` are reconciled.
        let mut seen_dirs: BTreeSet<String> = candidate_dirs.clone();
        let mut queue: Vec<String> = candidate_dirs.into_iter().collect();
        let mut dirs: BTreeMap<String, FileSig> = BTreeMap::new();
        let mut pending_paths: BTreeSet<String> = BTreeSet::new();
        while let Some(dir_rel) = queue.pop() {
            let dir_abs = if dir_rel.is_empty() {
                real_root.to_path_buf()
            } else {
                real_root.join(&dir_rel)
            };
            if !allowed(policy, &dir_abs.to_string_lossy()) {
                continue;
            }
            if let Some(w) = watcher.as_mut()
                && !w.add_dir(&dir_rel)
            {
                watcher = None;
            }
            if let Some(sig) = stat_dir(&dir_abs) {
                dirs.insert(dir_rel.clone(), sig);
            }
            let Ok(read_dir) = fs::read_dir(&dir_abs) else {
                continue;
            };
            for entry in read_dir.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str == ".git" {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let child_rel = join_rel(&dir_rel, &name_str);
                if ft.is_dir() {
                    if is_junk_dir(&name_str) {
                        continue;
                    }
                    let ignored = search
                        .read()
                        .unwrap_or_else(PoisonError::into_inner)
                        .is_ignored_path(&child_rel, true);
                    if ignored {
                        continue;
                    }
                    let child_abs = real_root.join(&child_rel);
                    if !allowed(policy, &child_abs.to_string_lossy()) {
                        continue;
                    }
                    if seen_dirs.insert(child_rel.clone()) {
                        queue.push(child_rel);
                    }
                } else if ft.is_file()
                    && !indexed_set.contains(&child_rel)
                    && name_str != ".gitignore"
                    && !is_denied_secret_path(&child_rel)
                    && !is_obvious_binary_ext(&child_rel)
                    && pending_paths.len() <= MAX_FRESHNESS_CHANGES
                {
                    let child_abs = real_root.join(&child_rel);
                    if !allowed(policy, &child_abs.to_string_lossy()) {
                        continue;
                    }
                    if entry
                        .metadata()
                        .is_ok_and(|meta| meta.len() > max_file_bytes as u64)
                    {
                        continue;
                    }
                    let ignored = search
                        .read()
                        .unwrap_or_else(PoisonError::into_inner)
                        .is_ignored_path(&child_rel, false);
                    if !ignored {
                        pending_paths.insert(child_rel);
                    }
                }
            }
        }

        if dirs.is_empty() {
            watcher = None;
        } else if let Some(w) = watcher.as_mut() {
            let git_abs = real_root.join(".git");
            if allowed(policy, &git_abs.to_string_lossy())
                && stat_dir(&git_abs).is_some()
                && !w.add_dir(".git")
            {
                watcher = None;
            }
        }

        // Phase 2: Stat tracked files and meta files AFTER all directory watches are armed.
        // Record any already-indexed file that disappeared or drifted before capture into
        // `pending_paths` so pre-watch edits/deletes older than `RACY_WINDOW_NS` are reconciled.
        let file_rels: Vec<String> = allowed_files.iter().map(|(rel, _)| rel.clone()).collect();
        let files = stat_files_parallel(real_root, &file_rels);
        drop(file_rels);
        for (rel, _) in &allowed_files {
            if !files.contains_key(rel) {
                pending_paths.insert(rel.clone());
            }
        }

        let digest_verified = if let Some(disk) = disk {
            let mut checks: Vec<(&str, String, &str)> = Vec::with_capacity(allowed_files.len());
            for (rel, sha) in &allowed_files {
                if !files.contains_key(rel) {
                    continue;
                }
                match sha.as_deref() {
                    Some(expected) if !expected.is_empty() => {
                        checks.push((
                            rel.as_str(),
                            real_root.join(rel).to_string_lossy().into_owned(),
                            expected,
                        ));
                    }
                    _ => {
                        pending_paths.insert(rel.clone());
                    }
                }
            }
            if !checks.is_empty() {
                let check_refs: Vec<(&str, &str)> = checks
                    .iter()
                    .map(|(_, abs, expected)| (abs.as_str(), *expected))
                    .collect();
                for ((rel, _, _), status) in checks.iter().zip(disk.verify_digests(&check_refs)) {
                    if status != DigestStatus::Same {
                        pending_paths.insert((*rel).to_owned());
                    }
                }
            }
            true
        } else {
            false
        };

        let mut meta_files = BTreeMap::new();
        for meta_rel in [".gitignore", ".git/HEAD", ".git/index"] {
            let abs = real_root.join(meta_rel);
            let hash = meta_rel != ".git/index";
            meta_files.insert(meta_rel.to_owned(), read_meta_sig(&abs, policy, hash));
        }
        for dir_rel in dirs.keys() {
            if dir_rel.is_empty() {
                continue;
            }
            let meta_rel = format!("{dir_rel}/.gitignore");
            let abs = real_root.join(&meta_rel);
            meta_files.insert(meta_rel, read_meta_sig(&abs, policy, true));
        }

        let has_pending = !pending_paths.is_empty();
        // Verify the generation did not advance while we walked stats outside the lock.
        if index_state(search).is_some_and(|(gen_now, idx_now)| idx_now && gen_now == generation) {
            let watch_state = watcher.map(|w| Arc::new(Mutex::new(WatchState::new(w))));
            self.put(
                search,
                Snapshot {
                    real_root: real_root.to_path_buf(),
                    generation,
                    snapshot_seq: 0,
                    captured_at_ns,
                    captured_policy: policy.cloned(),
                    baseline_verified: digest_verified && !has_pending,
                    files,
                    dirs: CompactPathMap::from_sorted(dirs),
                    meta_files: CompactPathMap::from_sorted(meta_files),
                    pending_paths,
                    force_sync: false,
                    force_sync_seq: 0,
                    watcher: watch_state,
                },
            );
            if has_pending {
                CaptureOutcome::HasPending
            } else {
                CaptureOutcome::VerifiedClean
            }
        } else {
            CaptureOutcome::Skipped
        }
    }

    fn lookup_snapshot(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        generation: u64,
    ) -> SnapshotLookup {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        let Some((weak, snap)) = entries.get(&key) else {
            return SnapshotLookup::Absent;
        };
        if weak
            .upgrade()
            .is_none_or(|alive| !Arc::ptr_eq(&alive, search))
        {
            return SnapshotLookup::Absent;
        }
        if snap.generation == generation {
            SnapshotLookup::Matched(Arc::clone(snap))
        } else if snap.force_sync {
            SnapshotLookup::StaleForced
        } else {
            SnapshotLookup::Stale
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_sync_clean(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        expected_generation: u64,
        expected_snapshot_seq: u64,
        seen_seq: u64,
        synced_at_ns: i128,
        policy: Option<&ReadPolicy>,
        expected_watcher: Option<&Arc<Mutex<WatchState>>>,
        watch_seq: Option<u64>,
        was_force_sync: bool,
        policy_changed: bool,
        verify_baseline: bool,
    ) {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        let Some((weak, snap)) = entries.get_mut(&key) else {
            return;
        };
        if weak.upgrade().is_none_or(|w| !Arc::ptr_eq(&w, search)) {
            return;
        }
        if snap.generation != expected_generation || snap.snapshot_seq != expected_snapshot_seq {
            return;
        }
        let mut consumed_events = false;
        let mut watcher_degraded = false;
        if let (Some(cur_w), Some(exp_w)) = (snap.watcher.as_ref(), expected_watcher)
            && Arc::ptr_eq(cur_w, exp_w)
        {
            let mut guard = cur_w.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(wseq) = watch_seq {
                consumed_events = guard.mark_consumed(wseq);
            }
            watcher_degraded = guard.watcher.is_none();
        }
        let needs_baseline_flip = verify_baseline && !snap.baseline_verified;
        let has_pending_to_clear = verify_baseline && !snap.pending_paths.is_empty();
        if consumed_events
            || was_force_sync
            || policy_changed
            || watcher_degraded
            || needs_baseline_flip
            || has_pending_to_clear
        {
            let snap_mut = Arc::make_mut(snap);
            if was_force_sync && snap_mut.force_sync_seq == seen_seq {
                snap_mut.force_sync = false;
                snap_mut.captured_at_ns = synced_at_ns;
            }
            snap_mut.captured_policy = policy.cloned();
            if verify_baseline {
                snap_mut.baseline_verified = true;
                snap_mut.pending_paths.clear();
            }
            if watcher_degraded {
                snap_mut.watcher = None;
            }
            snap_mut.snapshot_seq = snap_mut.snapshot_seq.wrapping_add(1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_and_commit(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        base_snap: &Arc<Snapshot>,
        plan: RefreshPlan,
        real_root: &Path,
        captured_at_ns: i128,
        seen_seq: u64,
        policy: Option<&ReadPolicy>,
        watch_seq: Option<u64>,
        verify_baseline: bool,
    ) -> ApplyOutcome {
        let mut index = search.write().unwrap_or_else(PoisonError::into_inner);
        if !index.is_workspace_indexed() {
            return ApplyOutcome::NotIndexed;
        }
        if index.generation() != base_snap.generation {
            return ApplyOutcome::GenerationMismatch;
        }

        // Verify snapshot_seq and watch event_seq under `entries` (lock order: search -> entries
        // -> watch_state) BEFORE mutating `index`, then release `entries` before tree-sitter
        // parsing so concurrent readers of other workspaces are never blocked.
        let key = Arc::as_ptr(search) as usize;
        {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            entries.retain(|_, (weak, _)| weak.strong_count() > 0);
            let Some((weak, current)) = entries.get(&key) else {
                return ApplyOutcome::GenerationMismatch;
            };
            if weak.upgrade().is_none_or(|w| !Arc::ptr_eq(&w, search))
                || current.generation != base_snap.generation
                || current.snapshot_seq != base_snap.snapshot_seq
            {
                return ApplyOutcome::GenerationMismatch;
            }
            if let Some(exp_wseq) = watch_seq {
                let Some((cur_w, exp_w)) = current.watcher.as_ref().zip(base_snap.watcher.as_ref())
                else {
                    return ApplyOutcome::GenerationMismatch;
                };
                if !Arc::ptr_eq(cur_w, exp_w) {
                    return ApplyOutcome::GenerationMismatch;
                }
                let guard = cur_w.lock().unwrap_or_else(PoisonError::into_inner);
                if guard.event_seq != exp_wseq {
                    return ApplyOutcome::GenerationMismatch;
                }
            }
        }

        let mut snap = (**base_snap).clone();
        for rel in &plan.deletes {
            let abs = real_root.join(rel).to_string_lossy().into_owned();
            index.remove_path(&abs);
            snap.files.remove(rel);
        }
        for (rel, text, sig) in plan.upserts {
            let abs = real_root.join(&rel).to_string_lossy().into_owned();
            match index.upsert_on_edit(&abs, &text, policy) {
                Ok(true) => {
                    snap.files.insert(rel, sig);
                }
                Ok(false) | Err(_) => {
                    snap.files.remove(&rel);
                }
            }
        }
        let new_generation = index.generation();
        for dir_rel in plan.removed_dirs {
            snap.dirs.remove(&dir_rel);
            snap.meta_files.remove(&format!("{dir_rel}/.gitignore"));
        }
        for (dir_rel, sig) in plan.new_dirs {
            snap.dirs.insert(dir_rel, sig);
        }
        for (meta_rel, meta_sig) in plan.meta_updates {
            snap.meta_files.insert(meta_rel, meta_sig);
        }
        snap.pending_paths.clear();
        snap.generation = new_generation;
        snap.captured_at_ns = captured_at_ns;
        snap.captured_policy = policy.cloned();
        if verify_baseline {
            snap.baseline_verified = true;
        }
        // Commit the snapshot while still holding `search.write()` so no concurrent reader or
        // retrying sync can observe `new_generation` before `self.entries` reflects it.
        self.put_synced(search, snap, seen_seq, watch_seq);
        ApplyOutcome::Committed
    }

    fn put_synced(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        mut snap: Snapshot,
        seen_seq: u64,
        watch_seq: Option<u64>,
    ) {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        let mut next_snapshot_seq = snap.snapshot_seq.wrapping_add(1);
        let mut force_resync_needed = false;
        if let Some((weak, existing)) = entries.get(&key)
            && weak.upgrade().is_some_and(|w| Arc::ptr_eq(&w, search))
        {
            next_snapshot_seq = existing.snapshot_seq.wrapping_add(1);
            if existing.force_sync && existing.force_sync_seq != seen_seq {
                snap.force_sync = true;
                snap.force_sync_seq = existing.force_sync_seq;
            } else {
                snap.force_sync = false;
                snap.force_sync_seq = seen_seq;
            }
        } else {
            snap.force_sync = false;
            snap.force_sync_seq = seen_seq;
        }
        if let Some(w) = &snap.watcher {
            let mut guard = w.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(wseq) = watch_seq {
                if guard.event_seq == wseq {
                    let _ = guard.mark_consumed(wseq);
                } else {
                    // A concurrent thread drained newer events while we applied edits; force one
                    // verification pass on the next sync so no concurrent deletion is ever missed.
                    force_resync_needed = true;
                }
            }
            let degraded = guard.watcher.is_none();
            drop(guard);
            if degraded {
                snap.watcher = None;
            }
        }
        if force_resync_needed {
            snap.force_sync = true;
            snap.force_sync_seq = snap.force_sync_seq.wrapping_add(1);
        }
        snap.snapshot_seq = next_snapshot_seq;
        entries.insert(key, (Arc::downgrade(search), Arc::new(snap)));
    }

    fn get_matching(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        generation: u64,
    ) -> Option<Arc<Snapshot>> {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        let (weak, snap) = entries.get(&key)?;
        let alive = weak.upgrade()?;
        if !Arc::ptr_eq(&alive, search) || snap.generation != generation {
            return None;
        }
        Some(Arc::clone(snap))
    }

    fn put(&self, search: &Arc<RwLock<WorkspaceCodeSearch>>, snap: Snapshot) {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        entries.insert(key, (Arc::downgrade(search), Arc::new(snap)));
    }

    fn remove(&self, search: &Arc<RwLock<WorkspaceCodeSearch>>) {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|k, (weak, _)| *k != key && weak.strong_count() > 0);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaptureOutcome {
    VerifiedClean,
    HasPending,
    Skipped,
}

enum SnapshotLookup {
    Matched(Arc<Snapshot>),
    Absent,
    Stale,
    StaleForced,
}

enum ApplyOutcome {
    Committed,
    NotIndexed,
    GenerationMismatch,
}

enum CheckOutcome {
    Clean,
    Reset,
    Apply(RefreshPlan),
}

struct RefreshPlan {
    upserts: Vec<(String, String, FileSig)>,
    deletes: Vec<String>,
    new_dirs: BTreeMap<String, FileSig>,
    removed_dirs: Vec<String>,
    meta_updates: BTreeMap<String, Option<MetaSig>>,
}

enum DirtyCheckOutcome {
    Resolved(CheckOutcome),
    FallbackFullRescan,
}

fn check_dirty_subset(
    search: &Arc<RwLock<WorkspaceCodeSearch>>,
    snap: &Snapshot,
    real_root: &Path,
    disk: &DiskFs,
    policy: Option<&ReadPolicy>,
    touched_dirs: &BTreeSet<String>,
    touched_files: &BTreeSet<String>,
) -> DirtyCheckOutcome {
    let mut meta_updates = BTreeMap::new();
    if let Some(old_meta) = snap.meta_files.get(".git/index") {
        let abs = real_root.join(".git/index");
        let cur_sig = stat_file(&abs);
        let changed = match (old_meta, cur_sig) {
            (None, None) => false,
            (Some(_), None) | (None, Some(_)) => true,
            (Some(old), Some(sig)) => old.sig != sig,
        };
        if changed {
            meta_updates.insert(".git/index".to_owned(), read_meta_sig(&abs, policy, false));
        }
    }

    let mut dirty_files: BTreeSet<String> = BTreeSet::new();
    let mut discovered_files: BTreeMap<String, FileSig> = BTreeMap::new();
    let mut deletes: Vec<String> = Vec::new();
    let mut new_dirs: BTreeMap<String, FileSig> = BTreeMap::new();
    let removed_dirs: Vec<String> = Vec::new();

    for dir_rel in touched_dirs {
        if dir_rel == ".git" {
            continue;
        }
        let Some(old_sig) = snap.dirs.get(dir_rel) else {
            return DirtyCheckOutcome::FallbackFullRescan;
        };
        let dir_abs = if dir_rel.is_empty() {
            real_root.to_path_buf()
        } else {
            real_root.join(dir_rel)
        };
        let Some(cur_sig) = stat_dir(&dir_abs) else {
            return DirtyCheckOutcome::FallbackFullRescan;
        };
        if cur_sig != *old_sig {
            new_dirs.insert(dir_rel.clone(), cur_sig);
        }
    }

    for rel in touched_files {
        if rel == ".git/index" {
            continue;
        }
        if rel == ".gitignore" || rel.ends_with("/.gitignore") || rel == ".git/HEAD" {
            return DirtyCheckOutcome::Resolved(CheckOutcome::Reset);
        }
        let abs = real_root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&abs)
            && meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
        {
            return DirtyCheckOutcome::FallbackFullRescan;
        }
        if snap.files.contains_key(rel) {
            if stat_file(&abs).is_none() {
                deletes.push(rel.clone());
            } else {
                // Always verify bytes for watched dirty files so same-millisecond racy writes
                // and writes racing with initial capture are never missed.
                dirty_files.insert(rel.clone());
            }
        } else {
            let Some(sig) = stat_file(&abs) else {
                continue;
            };
            if is_denied_secret_path(rel) {
                continue;
            }
            if !allowed(policy, &abs.to_string_lossy()) {
                continue;
            }
            let ignored = search
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .is_ignored_path(rel, false);
            if ignored {
                continue;
            }
            discovered_files.insert(rel.clone(), sig);
        }
        if dirty_files.len() + discovered_files.len() + deletes.len() > MAX_FRESHNESS_CHANGES {
            return DirtyCheckOutcome::Resolved(CheckOutcome::Reset);
        }
    }

    DirtyCheckOutcome::Resolved(build_refresh_plan(
        search,
        snap,
        real_root,
        disk,
        dirty_files,
        discovered_files,
        deletes,
        new_dirs,
        removed_dirs,
        meta_updates,
    ))
}

#[allow(clippy::too_many_arguments)]
fn check_changes(
    search: &Arc<RwLock<WorkspaceCodeSearch>>,
    snap: &Snapshot,
    real_root: &Path,
    disk: &DiskFs,
    policy: Option<&ReadPolicy>,
    same_policy: bool,
    watch: Option<&Arc<Mutex<WatchState>>>,
    force_meta_hash: bool,
) -> CheckOutcome {
    let mut meta_updates = BTreeMap::new();
    // 1. Check .gitignore files, .git/HEAD, and .git/index.
    for (meta_rel, old_meta) in snap.meta_files.iter() {
        let track_hash = meta_rel != ".git/index";
        let abs = real_root.join(meta_rel);
        if !same_policy && !allowed(policy, &abs.to_string_lossy()) {
            if old_meta.is_some() && meta_rel.ends_with(".gitignore") {
                return CheckOutcome::Reset;
            }
            continue;
        }
        let cur_sig = stat_file(&abs);
        let changed = match (old_meta, cur_sig) {
            (None, None) => false,
            (Some(_), None) | (None, Some(_)) => true,
            (Some(old), Some(sig)) if old.sig != sig => true,
            (Some(old), Some(sig))
                if track_hash
                    && (snap.force_sync
                        || force_meta_hash
                        || is_racy(sig, snap.captured_at_ns)) =>
            {
                hash_file(&abs) != Some(old.hash)
            }
            (Some(_), Some(_)) => false,
        };
        if changed {
            if meta_rel.ends_with(".gitignore") || meta_rel == ".git/HEAD" {
                return CheckOutcome::Reset;
            }
            meta_updates.insert(meta_rel.to_owned(), read_meta_sig(&abs, policy, false));
        }
    }

    // 2. Check every tracked file's (len, mtime, ino) + racy content verification in parallel.
    let (mut deletes, mut dirty_files) = check_tracked_files(
        &snap.files,
        real_root,
        policy,
        same_policy,
        snap.captured_at_ns,
    );

    // If this snapshot was captured without disk digest verification (i.e. `baseline_verified` is
    // still false), verify indexed digests once via `disk.verify_digests` so delayed pre-watch
    // edits older than `RACY_WINDOW_NS` are caught even when stat signatures match.
    if !snap.baseline_verified {
        let deleted_set: HashSet<&str> = deletes.iter().map(String::as_str).collect();
        let checks: Vec<(String, String, String)> = {
            let index = search.read().unwrap_or_else(PoisonError::into_inner);
            snap.files
                .keys()
                .filter(|rel| !deleted_set.contains(*rel) && !dirty_files.contains(*rel))
                .filter_map(|rel| {
                    let expected = index.file_sha256(rel)?;
                    if expected.is_empty() {
                        return None;
                    }
                    Some((
                        rel.to_owned(),
                        real_root.join(rel).to_string_lossy().into_owned(),
                        expected.to_owned(),
                    ))
                })
                .collect()
        };
        if !checks.is_empty() {
            let check_refs: Vec<(&str, &str)> = checks
                .iter()
                .map(|(_, abs, expected)| (abs.as_str(), expected.as_str()))
                .collect();
            for ((rel, _, _), status) in checks.iter().zip(disk.verify_digests(&check_refs)) {
                match status {
                    DigestStatus::Same => {}
                    DigestStatus::Missing | DigestStatus::Denied => deletes.push(rel.clone()),
                    DigestStatus::Drifted => {
                        dirty_files.insert(rel.clone());
                    }
                }
            }
        }
    }

    let mut discovered_files: BTreeMap<String, FileSig> = BTreeMap::new();
    for rel in &snap.pending_paths {
        let abs = real_root.join(rel);
        let abs_str = abs.to_string_lossy();
        let is_tracked = snap.files.contains_key(rel)
            || search
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .file_sha256(rel)
                .is_some();
        if is_tracked {
            if file_allowed(policy, &abs_str) && stat_file(&abs).is_some() {
                dirty_files.insert(rel.clone());
            } else {
                deletes.push(rel.clone());
            }
        } else if file_allowed(policy, &abs_str)
            && !is_obvious_binary_ext(rel)
            && let Some(sig) = stat_file(&abs)
        {
            let ignored = search
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .is_ignored_path(rel, false);
            if !ignored {
                discovered_files.insert(rel.clone(), sig);
            }
        }
    }

    // 3. Check tracked directories in parallel for mtime change or racy window; re-list only those.
    let scan_all_dirs = !same_policy
        && snap
            .captured_policy
            .as_ref()
            .is_some_and(|old| !old.read_denies.is_empty());
    let (removed_dirs, mut new_dirs, dirs_to_scan) = check_tracked_dirs(
        &snap.dirs,
        real_root,
        policy,
        same_policy,
        snap.captured_at_ns,
        scan_all_dirs,
    );

    let mut scan_queue = dirs_to_scan;
    let mut scanned = BTreeSet::new();
    while let Some(dir_rel) = scan_queue.pop() {
        if !scanned.insert(dir_rel.clone()) {
            continue;
        }
        let dir_abs = if dir_rel.is_empty() {
            real_root.to_path_buf()
        } else {
            real_root.join(&dir_rel)
        };
        if !same_policy && !allowed(policy, &dir_abs.to_string_lossy()) {
            continue;
        }
        let Ok(read_dir) = fs::read_dir(&dir_abs) else {
            continue;
        };
        for entry in read_dir.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == ".git" {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let child_rel = join_rel(&dir_rel, &name_str);
            if name_str == ".gitignore" {
                if !snap.meta_files.contains_key(&child_rel) {
                    return CheckOutcome::Reset;
                }
                continue;
            }
            let child_abs = real_root.join(&child_rel);
            if !allowed(policy, &child_abs.to_string_lossy()) {
                continue;
            }
            if ft.is_dir() {
                if is_junk_dir(&name_str) {
                    continue;
                }
                let ignored = search
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_ignored_path(&child_rel, true);
                if ignored {
                    continue;
                }
                if !snap.dirs.contains_key(&child_rel) {
                    // Arm watch on newly discovered directory BEFORE scanning its entries.
                    if let Some(w) = watch {
                        let _ = w
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .add_dir(&child_rel);
                    }
                    if let Some(sig) = stat_dir(&child_abs) {
                        new_dirs.insert(child_rel.clone(), sig);
                        scan_queue.push(child_rel);
                    }
                }
            } else if ft.is_file()
                && !snap.files.contains_key(&child_rel)
                && !is_denied_secret_path(&child_rel)
            {
                let ignored = search
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_ignored_path(&child_rel, false);
                if ignored {
                    continue;
                }
                if let Some(sig) = stat_file(&child_abs) {
                    discovered_files.insert(child_rel, sig);
                    if discovered_files.len() + dirty_files.len() + deletes.len()
                        > MAX_FRESHNESS_CHANGES
                    {
                        return CheckOutcome::Reset;
                    }
                }
            }
        }
    }

    build_refresh_plan(
        search,
        snap,
        real_root,
        disk,
        dirty_files,
        discovered_files,
        deletes,
        new_dirs,
        removed_dirs,
        meta_updates,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_refresh_plan(
    search: &Arc<RwLock<WorkspaceCodeSearch>>,
    snap: &Snapshot,
    real_root: &Path,
    disk: &DiskFs,
    dirty_files: BTreeSet<String>,
    discovered_files: BTreeMap<String, FileSig>,
    mut deletes: Vec<String>,
    new_dirs: BTreeMap<String, FileSig>,
    removed_dirs: Vec<String>,
    meta_updates: BTreeMap<String, Option<MetaSig>>,
) -> CheckOutcome {
    if dirty_files.is_empty()
        && discovered_files.is_empty()
        && deletes.is_empty()
        && new_dirs.is_empty()
        && removed_dirs.is_empty()
        && meta_updates.is_empty()
        && snap.pending_paths.is_empty()
    {
        return CheckOutcome::Clean;
    }

    if dirty_files.len() + discovered_files.len() + deletes.len() > MAX_FRESHNESS_CHANGES {
        return CheckOutcome::Reset;
    }

    // 4. Read modified/new files outside the index lock via DiskFs (O_NOFOLLOW + size cap).
    let mut upserts = Vec::new();
    let mut actual_changes = deletes.len();
    for rel in dirty_files {
        let abs = real_root.join(&rel);
        let abs_str = abs.to_string_lossy().into_owned();
        let old_sig = snap.files.get(&rel).copied();
        let cur_sig = match stat_file(&abs) {
            Some(sig) => sig,
            None => {
                deletes.push(rel);
                actual_changes += 1;
                continue;
            }
        };
        let bytes = match disk.read(&abs_str) {
            Ok(contents) => contents.bytes,
            Err(err) if err.kind == FsErrorKind::NotFound => {
                deletes.push(rel);
                actual_changes += 1;
                continue;
            }
            Err(err) if err.kind == FsErrorKind::PolicyDenied => {
                deletes.push(rel);
                actual_changes += 1;
                continue;
            }
            Err(_) => return CheckOutcome::Reset,
        };
        if bytes.contains(&0) {
            deletes.push(rel);
            actual_changes += 1;
            continue;
        }
        // For racy-clean files whose signature matched, compare bytes against the indexed text.
        if old_sig == Some(cur_sig) {
            let held = search
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .file_content_arc(&rel);
            if held.is_some_and(|text| text.as_bytes() == bytes.as_slice()) {
                continue;
            }
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        upserts.push((rel, text, cur_sig));
        actual_changes += 1;
    }

    for (rel, cur_sig) in discovered_files {
        let abs_str = real_root.join(&rel).to_string_lossy().into_owned();
        let bytes = match disk.read(&abs_str) {
            Ok(contents) => contents.bytes,
            Err(err) if matches!(err.kind, FsErrorKind::NotFound | FsErrorKind::PolicyDenied) => {
                continue;
            }
            Err(_) => continue,
        };
        if bytes.contains(&0) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        upserts.push((rel, text, cur_sig));
        actual_changes += 1;
    }

    if actual_changes > MAX_FRESHNESS_CHANGES {
        return CheckOutcome::Reset;
    }
    if upserts.is_empty()
        && deletes.is_empty()
        && new_dirs.is_empty()
        && removed_dirs.is_empty()
        && meta_updates.is_empty()
    {
        return CheckOutcome::Clean;
    }

    CheckOutcome::Apply(RefreshPlan {
        upserts,
        deletes,
        new_dirs,
        removed_dirs,
        meta_updates,
    })
}

fn stat_worker_count(len: usize) -> usize {
    if len < PARALLEL_STAT_THRESHOLD {
        return 1;
    }
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_STAT_WORKERS)
}

fn run_parallel_chunks<T, R, F>(items: &[T], eval_chunk: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&[T]) -> R + Sync,
{
    let workers = stat_worker_count(items.len());
    if workers <= 1 {
        return vec![eval_chunk(items)];
    }
    let chunk_size = items.len().div_ceil(workers);
    let mut results = Vec::with_capacity(workers);
    std::thread::scope(|scope| {
        let mut chunks = items.chunks(chunk_size);
        let first = chunks.next().unwrap_or(&[]);
        let eval_ref = &eval_chunk;
        let handles: Vec<_> = chunks
            .map(|chunk| scope.spawn(move || eval_ref(chunk)))
            .collect();
        results.push(eval_chunk(first));
        for handle in handles {
            results.push(handle.join().expect("stat worker panicked"));
        }
    });
    results
}

fn stat_files_parallel(real_root: &Path, rels: &[String]) -> CompactPathMap<FileSig> {
    let chunks = run_parallel_chunks(rels, |chunk| {
        let mut out = Vec::with_capacity(chunk.len());
        for rel in chunk {
            if let Some(sig) = stat_file(&real_root.join(rel)) {
                out.push((rel.as_str().into(), sig));
            }
        }
        out
    });
    let total: usize = chunks.iter().map(Vec::len).sum();
    let mut flat = Vec::with_capacity(total);
    for chunk in chunks {
        flat.extend(chunk);
    }
    CompactPathMap::from_unsorted(flat)
}

fn check_tracked_files(
    files: &CompactPathMap<FileSig>,
    real_root: &Path,
    policy: Option<&ReadPolicy>,
    same_policy: bool,
    captured_at_ns: i128,
) -> (Vec<String>, BTreeSet<String>) {
    let entries: Vec<(&str, &FileSig)> = files.iter().collect();
    let chunks = run_parallel_chunks(&entries, |chunk| {
        let mut deletes = Vec::new();
        let mut dirty = Vec::new();
        for &(rel, old_sig) in chunk {
            let abs = real_root.join(rel);
            if !same_policy && !allowed(policy, &abs.to_string_lossy()) {
                deletes.push(rel.to_owned());
                continue;
            }
            let Some(cur_sig) = stat_file(&abs) else {
                deletes.push(rel.to_owned());
                continue;
            };
            if cur_sig != *old_sig || is_racy(cur_sig, captured_at_ns) {
                dirty.push(rel.to_owned());
            }
        }
        (deletes, dirty)
    });
    let mut all_deletes = Vec::new();
    let mut all_dirty = BTreeSet::new();
    for (deletes, dirty) in chunks {
        all_deletes.extend(deletes);
        all_dirty.extend(dirty);
    }
    (all_deletes, all_dirty)
}

fn check_tracked_dirs(
    dirs: &CompactPathMap<FileSig>,
    real_root: &Path,
    policy: Option<&ReadPolicy>,
    same_policy: bool,
    captured_at_ns: i128,
    scan_all_dirs: bool,
) -> (Vec<String>, BTreeMap<String, FileSig>, Vec<String>) {
    let entries: Vec<(&str, &FileSig)> = dirs.iter().collect();
    let chunks = run_parallel_chunks(&entries, |chunk| {
        let mut removed = Vec::new();
        let mut changed = Vec::new();
        let mut to_scan = Vec::new();
        for &(dir_rel, old_sig) in chunk {
            let dir_abs = if dir_rel.is_empty() {
                real_root.to_path_buf()
            } else {
                real_root.join(dir_rel)
            };
            if !same_policy && !allowed(policy, &dir_abs.to_string_lossy()) {
                removed.push(dir_rel.to_owned());
                continue;
            }
            let Some(cur_sig) = stat_dir(&dir_abs) else {
                removed.push(dir_rel.to_owned());
                continue;
            };
            if cur_sig != *old_sig || is_racy(cur_sig, captured_at_ns) {
                changed.push((dir_rel.to_owned(), cur_sig));
                to_scan.push(dir_rel.to_owned());
            } else if scan_all_dirs {
                to_scan.push(dir_rel.to_owned());
            }
        }
        (removed, changed, to_scan)
    });
    let mut all_removed = Vec::new();
    let mut all_changed = BTreeMap::new();
    let mut all_to_scan = Vec::new();
    for (removed, changed, to_scan) in chunks {
        all_removed.extend(removed);
        all_changed.extend(changed);
        all_to_scan.extend(to_scan);
    }
    (all_removed, all_changed, all_to_scan)
}

/// Dependency/build/cache directory names skipped by workspace walks.
const JUNK_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".cache",
    ".cargo",
    ".rustup",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".tox",
    ".gradle",
    "bazel-out",
    "bazel-bin",
    ".bazel",
    "dist",
    "build",
    "coverage",
];

fn is_junk_dir(name: &str) -> bool {
    JUNK_DIRS.contains(&name)
}

fn is_obvious_binary_ext(rel: &str) -> bool {
    let Some(ext) = rel
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext)
    else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "binpb"
            | "wasm"
            | "woff2"
            | "woff"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "ico"
            | "pdf"
            | "zip"
            | "gz"
            | "tar"
            | "so"
            | "dylib"
            | "dll"
            | "exe"
            | "o"
            | "a"
    )
}

fn index_state(search: &Arc<RwLock<WorkspaceCodeSearch>>) -> Option<(u64, bool)> {
    let index = search.read().unwrap_or_else(PoisonError::into_inner);
    Some((index.generation(), index.is_workspace_indexed()))
}

fn allowed(policy: Option<&ReadPolicy>, abs_path: &str) -> bool {
    sandbox_fs::check_read(policy, abs_path).is_ok()
}

/// [`allowed`] for a file whose text would be read: never one no index takes.
fn file_allowed(policy: Option<&ReadPolicy>, abs_path: &str) -> bool {
    !is_denied_secret_path(abs_path) && allowed(policy, abs_path)
}

fn now_ns() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i128)
}

fn clamp_ns_i64(ns: i128) -> i64 {
    ns.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

fn is_racy(sig: FileSig, captured_at_ns: i128) -> bool {
    i128::from(sig.mtime_ns).saturating_add(RACY_WINDOW_NS) >= captured_at_ns
        || i128::from(sig.ctime_ns).saturating_add(RACY_WINDOW_NS) >= captured_at_ns
}

fn join_rel(dir_rel: &str, name: &str) -> String {
    if dir_rel.is_empty() {
        name.to_owned()
    } else {
        format!("{dir_rel}/{name}")
    }
}

fn meta_sig_from(meta: &fs::Metadata) -> FileSig {
    let mtime_ns =
        clamp_ns_i64(i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()));
    let ctime_ns =
        clamp_ns_i64(i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()));
    FileSig {
        len: meta.len(),
        mtime_ns,
        ctime_ns,
        ino: meta.ino(),
    }
}

fn stat_file(path: &Path) -> Option<FileSig> {
    let meta = fs::symlink_metadata(path).ok()?;
    meta.file_type().is_file().then(|| meta_sig_from(&meta))
}

fn stat_dir(path: &Path) -> Option<FileSig> {
    let meta = fs::symlink_metadata(path).ok()?;
    meta.file_type().is_dir().then(|| meta_sig_from(&meta))
}

fn hash_file(path: &Path) -> Option<u64> {
    let bytes = fs::read(path).ok()?;
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Some(hash)
}

fn read_meta_sig(path: &Path, policy: Option<&ReadPolicy>, with_hash: bool) -> Option<MetaSig> {
    if !allowed(policy, &path.to_string_lossy()) {
        return None;
    }
    let sig = stat_file(path)?;
    let hash = if with_hash { hash_file(path)? } else { 0 };
    Some(MetaSig { sig, hash })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Barrier, mpsc};
    use std::thread;

    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "toshi-freshness-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn concurrent_refresh_during_force_sync_retries_instead_of_dropping_snapshot() {
        let scratch = Scratch::new("concurrent-force-sync");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        fs::write(scratch.0.join("a.rs"), "pub fn alpha_one() {}\n").unwrap();

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));
        let store = Arc::new(DiskFreshnessStore::default());
        store.capture_if_stale(&search, &scratch.0, None);

        // Edit a.rs so both Search A and Search B compute a RefreshPlan against the initial generation.
        fs::write(scratch.0.join("a.rs"), "pub fn alpha_two() {}\n").unwrap();

        let (entered_tx, entered_rx) = mpsc::channel();
        let release = Arc::new(Barrier::new(2));
        let b_search = Arc::clone(&search);
        let b_store = Arc::clone(&store);
        let b_root = scratch.0.clone();
        let b_root_str = root_str.clone();
        let b_release = Arc::clone(&release);
        let b_handle = thread::spawn(move || {
            let b_disk = DiskFs::open(&b_root_str).unwrap();
            let mut fired = false;
            b_store.sync_if_indexed_with_hook(&b_search, &b_root, &b_disk, None, &mut || {
                if !fired {
                    fired = true;
                    entered_tx.send(()).unwrap();
                    b_release.wait();
                }
            });
        });

        // Wait until Search B has completed check_changes against gen G and is paused before apply.
        entered_rx.recv().unwrap();

        // Search A commits its refresh (G -> G+1).
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        let gen_after_a = search.read().unwrap().generation();

        // Now create b.rs and mark force_sync at G+1 before releasing Search B.
        fs::write(scratch.0.join("b.rs"), "pub fn beta_created() {}\n").unwrap();
        assert!(store.mark_force_sync(&search, &scratch.0, gen_after_a));

        release.wait();
        b_handle.join().unwrap();

        // Search B must have retried against G+1 (not dropped the snapshot) and indexed b.rs.
        let guard = search.read().unwrap();
        assert!(
            guard.is_workspace_indexed(),
            "concurrent retry preserves the warm index"
        );
        assert!(
            !guard.search("alpha_two", 10).is_empty(),
            "a.rs edit present"
        );
        assert!(
            !guard.search("beta_created", 10).is_empty(),
            "b.rs creation under force_sync must not be lost"
        );
        let final_gen = guard.generation();
        drop(guard);
        assert!(
            store.get_matching(&search, final_gen).is_some(),
            "snapshot remains active and aligned with final generation"
        );
    }

    #[test]
    fn exhausted_sync_retries_fail_closed_by_resetting_index() {
        let scratch = Scratch::new("exhausted-retries");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        fs::write(scratch.0.join("a.rs"), "pub fn retry_one() {}\n").unwrap();

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));
        let store = DiskFreshnessStore::default();
        store.capture_if_stale(&search, &scratch.0, None);

        fs::write(scratch.0.join("a.rs"), "pub fn retry_two() {}\n").unwrap();
        let mut bump = 0usize;
        store.sync_if_indexed_with_hook(&search, &scratch.0, &disk, None, &mut || {
            // Simulate an external writer mutating the index on every attempt before apply_and_commit.
            bump += 1;
            let extra = scratch.0.join(format!("ext_{bump}.rs"));
            let body = format!("pub fn ext_{bump}() {{}}\n");
            fs::write(&extra, &body).unwrap();
            let mut guard = search.write().unwrap();
            let _ = guard.upsert_on_edit(extra.to_str().unwrap(), &body, None);
        });

        assert!(
            !search.read().unwrap().is_workspace_indexed(),
            "unresolvable concurrent generation drift must fail closed by resetting the index"
        );
    }

    #[test]
    fn watch_clean_fast_path_skips_full_stat_sweep_on_repeat_sync() {
        use crate::disk::freshness_watch::{MAX_WATCH_DIRS, MAX_WATCHED_WORKSPACES};

        let scratch = Scratch::new("watch-clean");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        fs::write(scratch.0.join("a.rs"), "pub fn steady_sym() {}\n").unwrap();

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));
        let store =
            DiskFreshnessStore::with_isolated_watch_budget(MAX_WATCHED_WORKSPACES, MAX_WATCH_DIRS);
        store.capture_if_stale(&search, &scratch.0, None);

        // First sync verifies the initial capture baseline once; subsequent clean syncs take the
        // zero-stat O(1) watch fast path without any full stat sweep.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        store.sync_if_indexed(&search, &scratch.0, &disk, None);

        #[cfg(target_os = "linux")]
        {
            assert!(store.has_active_watcher(&search));
            assert_eq!(store.full_scans(), 1);
            assert_eq!(store.watch_clean_hits(), 2);
            assert_eq!(store.watch_dirty_hits(), 0);
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(!store.has_active_watcher(&search));
            assert_eq!(store.watch_clean_hits(), 0);
            assert_eq!(store.watch_dirty_hits(), 0);
            assert_eq!(store.active_budget_watchers(), 0);
            assert_eq!(store.full_scans(), 3);
        }
        assert!(!search.read().unwrap().search("steady_sym", 10).is_empty());
    }

    #[test]
    fn watch_detects_edit_create_empty_dir_delete_and_gitignore_immediately() {
        use crate::disk::freshness_watch::{MAX_WATCH_DIRS, MAX_WATCHED_WORKSPACES};

        let scratch = Scratch::new("watch-mutations");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        fs::create_dir_all(scratch.0.join("src/empty")).unwrap();
        fs::write(
            scratch.0.join("src/a.rs"),
            "pub fn alpha_one() -> i32 { 1 }\n",
        )
        .unwrap();

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));
        let store =
            DiskFreshnessStore::with_isolated_watch_budget(MAX_WATCHED_WORKSPACES, MAX_WATCH_DIRS);
        store.capture_if_stale(&search, &scratch.0, None);
        // Complete the one-time baseline verification pass so subsequent mutations hit the watch path.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        #[cfg(target_os = "linux")]
        let baseline_scans = store.full_scans();

        // 1. Same-length rapid edit within the same millisecond.
        let edited = "pub fn omega_two() -> i32 { 2 }\n";
        assert_eq!(edited.len(), "pub fn alpha_one() -> i32 { 1 }\n".len());
        fs::write(scratch.0.join("src/a.rs"), edited).unwrap();
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        {
            let guard = search.read().unwrap();
            assert!(!guard.search("omega_two", 10).is_empty());
            assert!(guard.search("alpha_one", 10).is_empty());
        }
        #[cfg(target_os = "linux")]
        {
            assert_eq!(store.watch_dirty_hits(), 1);
            assert_eq!(store.full_scans(), baseline_scans);
        }

        // 2. Create a new file inside a previously empty nested directory.
        fs::write(
            scratch.0.join("src/empty/born.rs"),
            "pub fn nested_empty_born() {}\n",
        )
        .unwrap();
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        assert!(
            !search
                .read()
                .unwrap()
                .search("nested_empty_born", 10)
                .is_empty()
        );
        #[cfg(target_os = "linux")]
        assert_eq!(store.full_scans(), baseline_scans);

        // 3. Create a brand-new directory and file inside it, then edit that file.
        fs::create_dir_all(scratch.0.join("src/fresh_sub")).unwrap();
        fs::write(
            scratch.0.join("src/fresh_sub/deep.rs"),
            "pub fn cedar_initial() {}\n",
        )
        .unwrap();
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        assert!(
            !search
                .read()
                .unwrap()
                .search("cedar_initial", 10)
                .is_empty()
        );

        #[cfg(target_os = "linux")]
        let full_scans_before_sub_edit = store.full_scans();
        fs::write(
            scratch.0.join("src/fresh_sub/deep.rs"),
            "pub fn maple_updated() {}\n",
        )
        .unwrap();
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        {
            let guard = search.read().unwrap();
            assert!(!guard.search("maple_updated", 10).is_empty());
            assert!(guard.search("cedar_initial", 10).is_empty());
        }
        #[cfg(target_os = "linux")]
        assert_eq!(
            store.full_scans(),
            full_scans_before_sub_edit,
            "newly created subdirectory must be watched after discovery"
        );

        // 4. Delete a tracked file.
        fs::remove_file(scratch.0.join("src/empty/born.rs")).unwrap();
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        assert!(
            search
                .read()
                .unwrap()
                .search("nested_empty_born", 10)
                .is_empty()
        );

        // 5. Editing `.gitignore` triggers reset.
        fs::write(scratch.0.join(".gitignore"), "src/a.rs\n").unwrap();
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        assert!(
            !search.read().unwrap().is_workspace_indexed(),
            ".gitignore creation must reset the index"
        );
    }

    #[test]
    fn policy_change_bypasses_clean_watch_fast_path_and_enforces_new_denies() {
        use crate::disk::freshness_watch::{MAX_WATCH_DIRS, MAX_WATCHED_WORKSPACES};

        let scratch = Scratch::new("policy-bypass");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        fs::create_dir_all(scratch.0.join("restricted")).unwrap();
        fs::write(scratch.0.join("open.rs"), "pub fn open_public_entry() {}\n").unwrap();
        fs::write(
            scratch.0.join("restricted/hidden.rs"),
            "pub fn restricted_private_vault() {}\n",
        )
        .unwrap();

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));
        let store =
            DiskFreshnessStore::with_isolated_watch_budget(MAX_WATCHED_WORKSPACES, MAX_WATCH_DIRS);
        store.capture_if_stale(&search, &scratch.0, None);
        // Verify initial baseline, then confirm repeat same-policy sync hits the O(1) clean path.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(store.watch_clean_hits(), 1);
            assert_eq!(store.full_scans(), 1);
        }

        // Switching to a stricter policy must bypass clean fast path and drop denied paths at once.
        let stricter = ReadPolicy {
            read_denies: vec![scratch.0.join("restricted").to_string_lossy().into_owned()],
            ..Default::default()
        };
        store.sync_if_indexed(&search, &scratch.0, &disk, Some(&stricter));
        assert!(store.full_scans() >= 2);
        {
            let guard = search.read().unwrap();
            assert!(guard.search("restricted_private_vault", 10).is_empty());
            assert!(!guard.search("open_public_entry", 10).is_empty());
        }

        // Subsequent repeat sync under the same updated policy resumes the clean fast path.
        store.sync_if_indexed(&search, &scratch.0, &disk, Some(&stricter));
        #[cfg(target_os = "linux")]
        assert_eq!(store.watch_clean_hits(), 2);
    }

    #[test]
    fn removing_or_evicting_workspace_releases_watcher_slot() {
        use crate::disk::freshness_watch::MAX_WATCH_DIRS;

        let make_indexed = |label: &str| {
            let scratch = Scratch::new(label);
            let root_str = scratch.0.to_str().unwrap().to_owned();
            fs::write(scratch.0.join("lib.rs"), "pub fn slot_probe() {}\n").unwrap();
            let disk = DiskFs::open(&root_str).unwrap();
            let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
            idx.index_workspace(&disk, None).unwrap();
            (scratch, Arc::new(RwLock::new(idx)))
        };

        let store = DiskFreshnessStore::with_isolated_watch_budget(2, MAX_WATCH_DIRS);
        let (s1, w1) = make_indexed("slot-1");
        let (s2, w2) = make_indexed("slot-2");
        let (s3, w3) = make_indexed("slot-3");

        store.capture_if_stale(&w1, &s1.0, None);
        store.capture_if_stale(&w2, &s2.0, None);
        #[cfg(target_os = "linux")]
        assert_eq!(store.active_budget_watchers(), 2);

        // Explicit removal frees the slot immediately.
        store.remove_search(&w1);
        #[cfg(target_os = "linux")]
        assert_eq!(store.active_budget_watchers(), 1);

        // Dropping `w2` (pool eviction) releases its slot when the next workspace captures.
        drop(w2);
        store.capture_if_stale(&w3, &s3.0, None);
        #[cfg(target_os = "linux")]
        {
            assert!(store.has_active_watcher(&w3));
            assert_eq!(store.active_budget_watchers(), 1);
        }

        store.reset_and_remove(&w3);
        #[cfg(target_os = "linux")]
        assert_eq!(store.active_budget_watchers(), 0);
    }

    #[test]
    fn parallel_fallback_stat_sweep_handles_over_256_files_without_watcher() {
        use crate::disk::freshness_watch::MAX_WATCH_DIRS;

        let scratch = Scratch::new("parallel-fallback");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        for dir_idx in 0..4 {
            fs::create_dir_all(scratch.0.join(format!("pkg_{dir_idx}"))).unwrap();
        }
        for i in 0..270 {
            let rel = format!("pkg_{}/f_{i:03}.rs", i % 4);
            fs::write(
                scratch.0.join(rel),
                format!("pub fn item{i:03}() -> usize {{ {i} }}\n"),
            )
            .unwrap();
        }

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));
        // Budget of 0 workspaces forces watcher=None so every sync takes the parallel stat path.
        let store = DiskFreshnessStore::with_isolated_watch_budget(0, MAX_WATCH_DIRS);
        store.capture_if_stale(&search, &scratch.0, None);
        assert!(!store.has_active_watcher(&search));
        // Advance `captured_at_ns` past the racy window to simulate files older than 2s on disk.
        {
            let key = Arc::as_ptr(&search) as usize;
            let mut entries = store.entries.lock().unwrap();
            Arc::make_mut(&mut entries.get_mut(&key).unwrap().1).captured_at_ns +=
                RACY_WINDOW_NS + 1_000_000_000;
        }

        // Clean parallel sweep across >256 tracked files.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        assert_eq!(store.full_scans(), 1);
        assert!(search.read().unwrap().is_workspace_indexed());

        // Edit one, create one, delete one.
        fs::write(
            scratch.0.join("pkg_2/f_150.rs"),
            "pub fn quartz_updated_entry() -> usize { 999 }\n",
        )
        .unwrap();
        fs::write(
            scratch.0.join("pkg_1/f_new.rs"),
            "pub fn obsidian_added_entry() -> usize { 777 }\n",
        )
        .unwrap();
        fs::remove_file(scratch.0.join("pkg_2/f_010.rs")).unwrap();

        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        assert_eq!(store.full_scans(), 2);

        let guard = search.read().unwrap();
        assert!(!guard.search("quartz_updated_entry", 10).is_empty());
        assert!(guard.search("item150", 10).is_empty());
        assert!(!guard.search("obsidian_added_entry", 10).is_empty());
        assert!(guard.search("item010", 10).is_empty());
    }

    #[test]
    fn concurrent_sync_never_sees_false_clean_after_peer_drains_inotify() {
        use crate::disk::freshness_watch::{MAX_WATCH_DIRS, MAX_WATCHED_WORKSPACES};

        let scratch = Scratch::new("concurrent-drain");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        fs::write(scratch.0.join("a.rs"), "pub fn original_beacon() {}\n").unwrap();
        // Also ensure a linked-worktree `.git` pointer file does not disable the watcher.
        fs::write(scratch.0.join(".git"), "gitdir: /nonexistent/worktree\n").unwrap();

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));
        let store = Arc::new(DiskFreshnessStore::with_isolated_watch_budget(
            MAX_WATCHED_WORKSPACES,
            MAX_WATCH_DIRS,
        ));
        store.capture_if_stale(&search, &scratch.0, None);
        #[cfg(target_os = "linux")]
        assert!(
            store.has_active_watcher(&search),
            "linked worktree `.git` regular file must not degrade watcher"
        );
        // Complete the initial baseline verification pass so subsequent edits use the watch path.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);

        fs::write(scratch.0.join("a.rs"), "pub fn updated_beacon() {}\n").unwrap();

        let (paused_tx, paused_rx) = mpsc::channel();
        let release = Arc::new(Barrier::new(2));
        let b_search = Arc::clone(&search);
        let b_store = Arc::clone(&store);
        let b_root = scratch.0.clone();
        let b_root_str = root_str.clone();
        let b_release = Arc::clone(&release);
        let handle = thread::spawn(move || {
            let b_disk = DiskFs::open(&b_root_str).unwrap();
            let mut fired = false;
            b_store.sync_if_indexed_with_hook(&b_search, &b_root, &b_disk, None, &mut || {
                if !fired {
                    fired = true;
                    paused_tx.send(()).unwrap();
                    b_release.wait();
                }
            });
        });

        // Thread B has drained the kernel `inotify` queue and paused before committing.
        paused_rx.recv().unwrap();

        // Thread A syncs concurrently; it must NOT see a false Clean from the drained kernel fd.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        assert!(
            !search
                .read()
                .unwrap()
                .search("updated_beacon", 10)
                .is_empty(),
            "concurrent sync must observe retained pending dirty events instead of false Clean"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(store.watch_clean_hits(), 0);

        release.wait();
        handle.join().unwrap();

        // Thread B's retry sees the committed generation and exits via the O(1) clean fast path,
        // and the subsequent sync also hits the O(1) clean fast path.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        #[cfg(target_os = "linux")]
        assert_eq!(store.watch_clean_hits(), 2);
    }

    #[test]
    fn initial_capture_reconciles_pre_watch_edit_and_creation_before_blessing_clean_fast_path() {
        use crate::disk::freshness_watch::{MAX_WATCH_DIRS, MAX_WATCHED_WORKSPACES};

        let scratch = Scratch::new("pre-watch-drift");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        fs::write(
            scratch.0.join("a.rs"),
            "pub fn amber_initial() -> i32 { 1 }\n",
        )
        .unwrap();

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));
        let store =
            DiskFreshnessStore::with_isolated_watch_budget(MAX_WATCHED_WORKSPACES, MAX_WATCH_DIRS);

        // Mutate an indexed file and create a new file AFTER `index_workspace` and BEFORE
        // `capture` arms its `inotify` watches (so the kernel queue has zero events).
        let replacement = "pub fn cobalt_edited() -> i32 { 2 }\n";
        assert_eq!(
            replacement.len(),
            "pub fn amber_initial() -> i32 { 1 }\n".len()
        );
        fs::write(scratch.0.join("a.rs"), replacement).unwrap();
        fs::write(
            scratch.0.join("added.rs"),
            "pub fn garnet_added_file() {}\n",
        )
        .unwrap();

        store.capture_if_stale(&search, &scratch.0, None);

        // First sync must reconcile pre-watch drift instead of returning a false watch-clean hit.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        {
            let guard = search.read().unwrap();
            assert!(!guard.search("cobalt_edited", 10).is_empty());
            assert!(guard.search("amber_initial", 10).is_empty());
            assert!(!guard.search("garnet_added_file", 10).is_empty());
        }
        #[cfg(target_os = "linux")]
        {
            assert_eq!(store.full_scans(), 1);
            assert_eq!(store.watch_clean_hits(), 0);
        }

        // Once the baseline is verified, subsequent clean syncs take the O(1) watch-clean path.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(store.full_scans(), 1);
            assert_eq!(store.watch_clean_hits(), 1);
        }
    }

    #[test]
    fn stale_refresh_retries_instead_of_resurrecting_deleted_file_when_peer_consumes_delete() {
        use crate::disk::freshness_watch::{MAX_WATCH_DIRS, MAX_WATCHED_WORKSPACES};

        let scratch = Scratch::new("no-resurrection");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        fs::write(scratch.0.join("keep.rs"), "pub fn keeper_anchor() {}\n").unwrap();

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));
        let store = Arc::new(DiskFreshnessStore::with_isolated_watch_budget(
            MAX_WATCHED_WORKSPACES,
            MAX_WATCH_DIRS,
        ));
        store.capture_if_stale(&search, &scratch.0, None);
        // Verify initial baseline so subsequent mutations run on the watch fast path.
        store.sync_if_indexed(&search, &scratch.0, &disk, None);

        // Create `ephemeral.rs` so Sync A reads it into a RefreshPlan and pauses at `before_apply`.
        let ephemeral = scratch.0.join("ephemeral.rs");
        fs::write(&ephemeral, "pub fn ghost_resurrection_probe() {}\n").unwrap();

        let (paused_tx, paused_rx) = mpsc::channel();
        let release = Arc::new(Barrier::new(2));
        let a_search = Arc::clone(&search);
        let a_store = Arc::clone(&store);
        let a_root = scratch.0.clone();
        let a_root_str = root_str.clone();
        let a_release = Arc::clone(&release);
        let handle = thread::spawn(move || {
            let a_disk = DiskFs::open(&a_root_str).unwrap();
            let mut fired = false;
            a_store.sync_if_indexed_with_hook(&a_search, &a_root, &a_disk, None, &mut || {
                if !fired {
                    fired = true;
                    paused_tx.send(()).unwrap();
                    a_release.wait();
                }
            });
        });

        paused_rx.recv().unwrap();

        // Delete `ephemeral.rs` while Sync A is paused, then run Sync B which consumes the
        // deletion without bumping `index.generation()` (ephemeral.rs was never indexed).
        let gen_before_b = search.read().unwrap().generation();
        fs::remove_file(&ephemeral).unwrap();
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        assert_eq!(
            search.read().unwrap().generation(),
            gen_before_b,
            "Sync B consumes the deletion without bumping index generation"
        );

        // Unblock Sync A: it must detect snapshot_seq/event_seq drift and retry instead of
        // applying its stale plan and resurrecting the deleted file.
        release.wait();
        handle.join().unwrap();

        let guard = search.read().unwrap();
        assert!(guard.is_workspace_indexed());
        assert!(
            guard.search("ghost_resurrection_probe", 10).is_empty(),
            "stale refresh must never resurrect a deleted file after peer consumed the deletion"
        );
        assert!(!guard.search("keeper_anchor", 10).is_empty());
        drop(guard);

        // Subsequent clean sync resumes the O(1) watch-clean path.
        #[cfg(target_os = "linux")]
        let clean_before = store.watch_clean_hits();
        store.sync_if_indexed(&search, &scratch.0, &disk, None);
        #[cfg(target_os = "linux")]
        assert_eq!(store.watch_clean_hits(), clean_before + 1);
    }

    #[test]
    fn delayed_pre_watch_edit_and_creation_older_than_racy_window_are_reconciled() {
        use std::time::Duration;

        use crate::disk::freshness_watch::{MAX_WATCH_DIRS, MAX_WATCHED_WORKSPACES};

        let scratch = Scratch::new("delayed-pre-watch");
        let root_str = scratch.0.to_str().unwrap().to_owned();
        let file_a = scratch.0.join("a.rs");
        fs::write(&file_a, "pub fn birch_first_one() -> i32 { 1 }\n").unwrap();

        let disk = DiskFs::open(&root_str).unwrap();
        let mut idx = WorkspaceCodeSearch::new(&root_str).unwrap();
        idx.index_workspace(&disk, None).unwrap();
        let search = Arc::new(RwLock::new(idx));

        // 1. Edit an indexed file (same length) and create a new file BEFORE capture, then
        // backdate mtimes by 10s (strictly older than RACY_WINDOW_NS = 2s).
        let edited = "pub fn cedar_omega_two() -> i32 { 2 }\n";
        assert_eq!(
            edited.len(),
            "pub fn birch_first_one() -> i32 { 1 }\n".len()
        );
        fs::write(&file_a, edited).unwrap();
        let file_b = scratch.0.join("delayed.rs");
        fs::write(&file_b, "pub fn quartz_spawned_fn() {}\n").unwrap();
        let past = SystemTime::now() - Duration::from_secs(10);
        fs::File::options()
            .write(true)
            .open(&file_a)
            .unwrap()
            .set_modified(past)
            .unwrap();
        fs::File::options()
            .write(true)
            .open(&file_b)
            .unwrap()
            .set_modified(past)
            .unwrap();

        // Subcase A: `capture_if_stale` without disk + `captured_at_ns` well past RACY_WINDOW_NS
        // (so neither mtime nor ctime is racy!). First `sync_if_indexed` must still reconcile both
        // the edited file (via digest verification) and the newly created file (via read_dir).
        let store_a =
            DiskFreshnessStore::with_isolated_watch_budget(MAX_WATCHED_WORKSPACES, MAX_WATCH_DIRS);
        store_a.capture_if_stale(&search, &scratch.0, None);
        {
            let key = Arc::as_ptr(&search) as usize;
            let mut entries = store_a.entries.lock().unwrap();
            Arc::make_mut(&mut entries.get_mut(&key).unwrap().1).captured_at_ns +=
                RACY_WINDOW_NS + 10_000_000_000;
        }
        store_a.sync_if_indexed(&search, &scratch.0, &disk, None);
        {
            let guard = search.read().unwrap();
            assert!(!guard.search("cedar_omega_two", 10).is_empty());
            assert!(guard.search("birch_first_one", 10).is_empty());
            assert!(!guard.search("quartz_spawned_fn", 10).is_empty());
        }
        store_a.sync_if_indexed(&search, &scratch.0, &disk, None);
        #[cfg(target_os = "linux")]
        assert_eq!(store_a.watch_clean_hits(), 1);

        // Subcase B: Brand-new freshness store (`SnapshotLookup::Absent`, e.g. delayed background
        // prewarm) with another backdated edit + new file: the VERY FIRST `sync_if_indexed` call
        // must detect and reconcile both immediately before returning.
        let edited_v3 = "pub fn maple_gamma_thr() -> i32 { 3 }\n";
        assert_eq!(edited_v3.len(), edited.len());
        fs::write(&file_a, edited_v3).unwrap();
        let file_c = scratch.0.join("delayed_second.rs");
        fs::write(&file_c, "pub fn topaz_created_sym() {}\n").unwrap();
        fs::File::options()
            .write(true)
            .open(&file_a)
            .unwrap()
            .set_modified(past)
            .unwrap();
        fs::File::options()
            .write(true)
            .open(&file_c)
            .unwrap()
            .set_modified(past)
            .unwrap();

        let store_b =
            DiskFreshnessStore::with_isolated_watch_budget(MAX_WATCHED_WORKSPACES, MAX_WATCH_DIRS);
        store_b.sync_if_indexed(&search, &scratch.0, &disk, None);
        {
            let guard = search.read().unwrap();
            assert!(!guard.search("maple_gamma_thr", 10).is_empty());
            assert!(guard.search("cedar_omega_two", 10).is_empty());
            assert!(!guard.search("topaz_created_sym", 10).is_empty());
        }
        store_b.sync_if_indexed(&search, &scratch.0, &disk, None);
        #[cfg(target_os = "linux")]
        assert_eq!(store_b.watch_clean_hits(), 1);
    }
}
