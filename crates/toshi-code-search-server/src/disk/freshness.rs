//! Zero-dependency incremental disk freshness sync for warm [`WorkspaceCodeSearch`] indexes.
//!
//! All filesystem metadata probes, directory listings, and file reads run outside the index lock.
//! When nothing changed on disk outside the racy-timestamp window, sync performs zero file reads,
//! zero directory listings, zero parses, and zero write locks.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use toshi_code_search::engine::is_denied_secret_path;

use crate::disk::DiskFs;
use crate::workspace::code_search::WorkspaceCodeSearch;
use crate::workspace::pack::fs::Fs;
use crate::workspace::pack::sandbox_fs;
use crate::workspace::{FsErrorKind, ReadPolicy};

/// Filesystem mtime granularity fence (matches git's racy-git protection).
const RACY_WINDOW_NS: i128 = 2_000_000_000;
/// Above this many changed files, reset the index so the next search does one clean walk.
const MAX_FRESHNESS_CHANGES: usize = 128;
/// Bounded retry attempts when a concurrent writer advances generation during sync.
const MAX_SYNC_RETRIES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileSig {
    len: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    ino: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MetaSig {
    sig: FileSig,
    hash: u64,
}

#[derive(Clone, Debug)]
struct Snapshot {
    real_root: PathBuf,
    generation: u64,
    captured_at_ns: i128,
    files: BTreeMap<String, FileSig>,
    dirs: BTreeMap<String, FileSig>,
    meta_files: BTreeMap<String, Option<MetaSig>>,
    pending_paths: BTreeSet<String>,
    force_sync: bool,
    force_sync_seq: u64,
}

type SnapshotEntry = (Weak<RwLock<WorkspaceCodeSearch>>, Snapshot);

#[derive(Default)]
pub struct DiskFreshnessStore {
    entries: Mutex<HashMap<usize, SnapshotEntry>>,
}

impl DiskFreshnessStore {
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
        snap.generation = new_generation;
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
        snap.force_sync = true;
        snap.force_sync_seq = snap.force_sync_seq.wrapping_add(1);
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
        self.sync_if_indexed_with_hook(search, real_root, disk, policy, &mut || {});
    }

    fn sync_if_indexed_with_hook(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        disk: &DiskFs,
        policy: Option<&ReadPolicy>,
        before_apply: &mut dyn FnMut(),
    ) {
        for attempt in 0..MAX_SYNC_RETRIES {
            let Some((generation, indexed)) = index_state(search) else {
                return;
            };
            if !indexed {
                return;
            }
            let snapshot = match self.lookup_snapshot(search, generation) {
                SnapshotLookup::Matched(snap) => snap,
                SnapshotLookup::Absent if attempt == 0 => {
                    // No snapshot yet (e.g. background prewarm finished before the first search):
                    // capture one now so all subsequent searches stay fresh.
                    self.capture(search, real_root, policy);
                    return;
                }
                SnapshotLookup::Absent | SnapshotLookup::StaleForced => {
                    // A forced invalidation was pending or a concurrent non-freshness writer moved
                    // generation past our baseline; fail closed with reset rather than baselining
                    // over missed creations.
                    self.reset_and_remove(search);
                    return;
                }
                SnapshotLookup::Stale if attempt == 0 => {
                    self.capture(search, real_root, policy);
                    return;
                }
                SnapshotLookup::Stale => {
                    self.reset_and_remove(search);
                    return;
                }
            };
            let sync_now_ns = now_ns();
            let seen_seq = snapshot.force_sync_seq;
            let was_force_sync = snapshot.force_sync;
            let outcome = check_changes(search, &snapshot, real_root, disk, policy);
            match outcome {
                CheckOutcome::Clean => {
                    if was_force_sync {
                        self.finish_force_sync(search, generation, seen_seq, sync_now_ns);
                    }
                    return;
                }
                CheckOutcome::Reset => {
                    self.reset_and_remove(search);
                    return;
                }
                CheckOutcome::Apply(plan) => {
                    before_apply();
                    match self.apply_and_commit(
                        search,
                        snapshot,
                        plan,
                        real_root,
                        sync_now_ns,
                        seen_seq,
                        policy,
                    ) {
                        ApplyOutcome::Committed => return,
                        ApplyOutcome::NotIndexed => {
                            self.remove(search);
                            return;
                        }
                        ApplyOutcome::GenerationMismatch => {
                            // Another writer committed between check_changes and the write lock;
                            // retry against the updated generation without dropping the snapshot.
                            continue;
                        }
                    }
                }
            }
        }
        // Retry budget exhausted under sustained concurrent mutation: fail closed so the caller
        // walks cleanly rather than returning stale results or baselining over missed creations.
        self.reset_and_remove(search);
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
        self.capture(search, real_root, policy);
    }

    fn capture(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        real_root: &Path,
        policy: Option<&ReadPolicy>,
    ) {
        let captured_at_ns = now_ns();
        let (generation, indexed, indexed_files) = {
            let index = search.read().unwrap_or_else(PoisonError::into_inner);
            if !index.is_workspace_indexed() {
                return;
            }
            (index.generation(), true, index.indexed_paths(|_| true))
        };
        if !indexed {
            return;
        }

        let mut files = BTreeMap::new();
        let mut dirs = BTreeMap::new();
        let mut meta_files = BTreeMap::new();

        // Always track the root directory so creating the very first file in an empty repo is caught.
        let root_str = real_root.to_string_lossy();
        if allowed(policy, &root_str)
            && let Some(sig) = stat_dir(real_root)
        {
            dirs.insert(String::new(), sig);
        }

        for rel in indexed_files {
            let abs = real_root.join(&rel);
            let abs_str = abs.to_string_lossy();
            if !allowed(policy, &abs_str) {
                continue;
            }
            if let Some(sig) = stat_file(&abs) {
                files.insert(rel.clone(), sig);
            }
            let mut parent = Path::new(&rel).parent();
            while let Some(dir) = parent {
                let dir_rel = dir.to_string_lossy().into_owned();
                if dirs.contains_key(&dir_rel) {
                    break;
                }
                let dir_abs = if dir_rel.is_empty() {
                    real_root.to_path_buf()
                } else {
                    real_root.join(&dir_rel)
                };
                if allowed(policy, &dir_abs.to_string_lossy())
                    && let Some(sig) = stat_dir(&dir_abs)
                {
                    dirs.insert(dir_rel, sig);
                }
                parent = dir.parent();
            }
        }

        // Record subdirectories (including previously empty ones nested under populated parents)
        // without holding the index lock.
        let mut queue: Vec<String> = dirs.keys().cloned().collect();
        let mut seen_dirs: BTreeSet<String> = dirs.keys().cloned().collect();
        while let Some(dir_rel) = queue.pop() {
            let dir_abs = if dir_rel.is_empty() {
                real_root.to_path_buf()
            } else {
                real_root.join(&dir_rel)
            };
            if !allowed(policy, &dir_abs.to_string_lossy()) {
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
                if !ft.is_dir() || ft.is_symlink() {
                    continue;
                }
                let child_rel = join_rel(&dir_rel, &name_str);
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
                if seen_dirs.insert(child_rel.clone())
                    && let Some(sig) = stat_dir(&child_abs)
                {
                    dirs.insert(child_rel.clone(), sig);
                    queue.push(child_rel);
                }
            }
        }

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

        // Verify the generation did not advance while we walked stats outside the lock.
        if index_state(search).is_some_and(|(gen_now, idx_now)| idx_now && gen_now == generation) {
            self.put(
                search,
                Snapshot {
                    real_root: real_root.to_path_buf(),
                    generation,
                    captured_at_ns,
                    files,
                    dirs,
                    meta_files,
                    pending_paths: BTreeSet::new(),
                    force_sync: false,
                    force_sync_seq: 0,
                },
            );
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
            SnapshotLookup::Matched(snap.clone())
        } else if snap.force_sync {
            SnapshotLookup::StaleForced
        } else {
            SnapshotLookup::Stale
        }
    }

    fn finish_force_sync(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        expected_generation: u64,
        seen_seq: u64,
        synced_at_ns: i128,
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
        if snap.generation == expected_generation && snap.force_sync_seq == seen_seq {
            snap.force_sync = false;
            snap.captured_at_ns = synced_at_ns;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_and_commit(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        mut snap: Snapshot,
        plan: RefreshPlan,
        real_root: &Path,
        captured_at_ns: i128,
        seen_seq: u64,
        policy: Option<&ReadPolicy>,
    ) -> ApplyOutcome {
        let mut index = search.write().unwrap_or_else(PoisonError::into_inner);
        if !index.is_workspace_indexed() {
            return ApplyOutcome::NotIndexed;
        }
        if index.generation() != snap.generation {
            return ApplyOutcome::GenerationMismatch;
        }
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
        // Commit the snapshot while still holding `search.write()` so no concurrent reader or
        // retrying sync can observe `new_generation` before `self.entries` reflects it.
        self.put_synced(search, snap, seen_seq);
        ApplyOutcome::Committed
    }

    fn put_synced(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        mut snap: Snapshot,
        seen_seq: u64,
    ) {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        if let Some((weak, existing)) = entries.get(&key)
            && weak.upgrade().is_some_and(|w| Arc::ptr_eq(&w, search))
            && existing.force_sync
            && existing.force_sync_seq != seen_seq
        {
            snap.force_sync = true;
            snap.force_sync_seq = existing.force_sync_seq;
        } else {
            snap.force_sync = false;
            snap.force_sync_seq = seen_seq;
        }
        entries.insert(key, (Arc::downgrade(search), snap));
    }

    fn get_matching(
        &self,
        search: &Arc<RwLock<WorkspaceCodeSearch>>,
        generation: u64,
    ) -> Option<Snapshot> {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        let (weak, snap) = entries.get(&key)?;
        let alive = weak.upgrade()?;
        if !Arc::ptr_eq(&alive, search) || snap.generation != generation {
            return None;
        }
        Some(snap.clone())
    }

    fn put(&self, search: &Arc<RwLock<WorkspaceCodeSearch>>, snap: Snapshot) {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        entries.insert(key, (Arc::downgrade(search), snap));
    }

    fn remove(&self, search: &Arc<RwLock<WorkspaceCodeSearch>>) {
        let key = Arc::as_ptr(search) as usize;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|k, (weak, _)| *k != key && weak.strong_count() > 0);
    }
}

enum SnapshotLookup {
    Matched(Snapshot),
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

fn check_changes(
    search: &Arc<RwLock<WorkspaceCodeSearch>>,
    snap: &Snapshot,
    real_root: &Path,
    disk: &DiskFs,
    policy: Option<&ReadPolicy>,
) -> CheckOutcome {
    let mut meta_updates = BTreeMap::new();
    // 1. Check .gitignore files, .git/HEAD, and .git/index.
    for (meta_rel, old_meta) in &snap.meta_files {
        let track_hash = meta_rel != ".git/index";
        let abs = real_root.join(meta_rel);
        let abs_str = abs.to_string_lossy();
        if !allowed(policy, &abs_str) {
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
                if track_hash && (snap.force_sync || is_racy(sig, snap.captured_at_ns)) =>
            {
                hash_file(&abs) != Some(old.hash)
            }
            (Some(_), Some(_)) => false,
        };
        if changed {
            if meta_rel.ends_with(".gitignore") || meta_rel == ".git/HEAD" {
                return CheckOutcome::Reset;
            }
            meta_updates.insert(meta_rel.clone(), read_meta_sig(&abs, policy, false));
        }
    }

    let mut dirty_files: BTreeSet<String> = BTreeSet::new();
    let mut deletes: Vec<String> = Vec::new();
    let mut new_dirs: BTreeMap<String, FileSig> = BTreeMap::new();
    let mut removed_dirs: Vec<String> = Vec::new();

    for rel in &snap.pending_paths {
        let abs = real_root.join(rel);
        if file_allowed(policy, &abs.to_string_lossy()) && stat_file(&abs).is_some() {
            dirty_files.insert(rel.clone());
        } else {
            deletes.push(rel.clone());
        }
    }

    // 2. Check every tracked file's (len, mtime, ino) + racy content verification.
    for (rel, old_sig) in &snap.files {
        let abs = real_root.join(rel);
        let abs_str = abs.to_string_lossy();
        if !allowed(policy, &abs_str) {
            deletes.push(rel.clone());
            continue;
        }
        let Some(cur_sig) = stat_file(&abs) else {
            deletes.push(rel.clone());
            continue;
        };
        if cur_sig != *old_sig || is_racy(cur_sig, snap.captured_at_ns) {
            dirty_files.insert(rel.clone());
        }
    }

    // 3. Check tracked directories for mtime change or racy window; re-list only those.
    let mut dirs_to_scan: Vec<String> = Vec::new();
    for (dir_rel, old_sig) in &snap.dirs {
        let dir_abs = if dir_rel.is_empty() {
            real_root.to_path_buf()
        } else {
            real_root.join(dir_rel)
        };
        if !allowed(policy, &dir_abs.to_string_lossy()) {
            removed_dirs.push(dir_rel.clone());
            continue;
        }
        let Some(cur_sig) = stat_dir(&dir_abs) else {
            removed_dirs.push(dir_rel.clone());
            continue;
        };
        if cur_sig != *old_sig || is_racy(cur_sig, snap.captured_at_ns) {
            new_dirs.insert(dir_rel.clone(), cur_sig);
            dirs_to_scan.push(dir_rel.clone());
        }
    }

    let mut discovered_files: BTreeMap<String, FileSig> = BTreeMap::new();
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
        if !allowed(policy, &dir_abs.to_string_lossy()) {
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
                let ignored = search
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_ignored_path(&child_rel, true);
                if ignored {
                    continue;
                }
                if !snap.dirs.contains_key(&child_rel)
                    && let Some(sig) = stat_dir(&child_abs)
                {
                    new_dirs.insert(child_rel.clone(), sig);
                    scan_queue.push(child_rel);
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

fn is_racy(sig: FileSig, captured_at_ns: i128) -> bool {
    sig.mtime_ns.saturating_add(RACY_WINDOW_NS) >= captured_at_ns
        || sig.ctime_ns.saturating_add(RACY_WINDOW_NS) >= captured_at_ns
}

fn join_rel(dir_rel: &str, name: &str) -> String {
    if dir_rel.is_empty() {
        name.to_owned()
    } else {
        format!("{dir_rel}/{name}")
    }
}

fn meta_sig_from(meta: &fs::Metadata) -> FileSig {
    let mtime_ns = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
    let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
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
}
