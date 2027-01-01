//! Event-driven Linux `inotify` workspace watcher with graceful non-Linux fallback.
//!
//! Tracks watched workspace directories (plus `.git` when present as a directory) using a single
//! non-blocking, close-on-exec `inotify` file descriptor wrapped in `OwnedFd`. Resource usage is
//! strictly bounded by [`MAX_WATCH_DIRS`] per workspace and [`MAX_WATCHED_WORKSPACES`] active
//! watchers per process; any cap hit or OS watch error degrades cleanly to `None` so callers fall
//! back to parallel stat sweeps.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;

#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;

/// Maximum watched directories per workspace before degrading to stat fallback.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const MAX_WATCH_DIRS: usize = 4096;
/// Maximum concurrently watched workspaces per process before degrading to stat fallback.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const MAX_WATCHED_WORKSPACES: usize = 8;

/// Maximum individual `inotify` events handled incrementally before triggering a full rescan.
#[cfg(target_os = "linux")]
const MAX_BATCH_EVENTS: usize = 64;

/// Maximum non-blocking `read(2)` calls per drain to stay bounded under sustained event floods.
#[cfg(target_os = "linux")]
const MAX_DRAIN_READS: usize = 64;

/// Watch mask covering file edits, creations, deletions, renames, metadata changes, and directory
/// self-removal/rename without following symlinks or watching non-directories.
#[cfg(target_os = "linux")]
const WATCH_MASK: u32 = libc::IN_MODIFY
    | libc::IN_CLOSE_WRITE
    | libc::IN_ATTRIB
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_DONT_FOLLOW
    | libc::IN_ONLYDIR;

/// Result of draining queued filesystem watch events for one workspace.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WatchDelta {
    /// Zero events drained and no queue overflow.
    Clean,
    /// Small batch (`<= 64` events) with no overflow, no directory structural changes, and no
    /// `.gitignore` or `.git/HEAD` touches.
    Dirty {
        touched_dirs: BTreeSet<String>,
        touched_files: BTreeSet<String>,
    },
    /// Queue overflow, directory structural change, `.gitignore`/`.git/HEAD` touch, unknown watch
    /// descriptor, read error, or more than 64 events in one drain.
    FullRescan,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct ActiveWatchSlot {
    counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(target_os = "linux")]
impl ActiveWatchSlot {
    fn global_counter() -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        static ACTIVE_WATCHERS: OnceLock<std::sync::Arc<std::sync::atomic::AtomicUsize>> =
            OnceLock::new();
        std::sync::Arc::clone(
            ACTIVE_WATCHERS
                .get_or_init(|| std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0))),
        )
    }

    fn try_acquire(
        counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        max_workspaces: usize,
    ) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        while cur < max_workspaces {
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self { counter }),
                Err(observed) => cur = observed,
            }
        }
        None
    }
}

#[cfg(target_os = "linux")]
impl Drop for ActiveWatchSlot {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(target_os = "linux")]
#[repr(align(8))]
struct AlignedEventBuf([u8; 8192]);

/// Compact sorted mapping from `inotify` watch descriptor `wd` to workspace-relative directory.
/// Hot event reads binary-search in O(log N); rare inserts/removals keep both `wd` and `rel` unique
/// without maintaining two separate hash tables.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct WatchMap(Vec<(libc::c_int, Arc<str>)>);

#[cfg(target_os = "linux")]
impl WatchMap {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.0.capacity()
    }

    fn get(&self, wd: libc::c_int) -> Option<&Arc<str>> {
        self.0
            .binary_search_by_key(&wd, |(k, _)| *k)
            .ok()
            .map(|idx| &self.0[idx].1)
    }

    fn contains_rel(&self, rel: &str) -> bool {
        self.0.iter().any(|(_, r)| r.as_ref() == rel)
    }

    fn insert(&mut self, wd: libc::c_int, rel: Arc<str>) {
        if let Some(prev_idx) = self
            .0
            .iter()
            .position(|(k, r)| *k != wd && r.as_ref() == rel.as_ref())
        {
            self.0.remove(prev_idx);
        }
        match self.0.binary_search_by_key(&wd, |(k, _)| *k) {
            Ok(idx) => self.0[idx].1 = rel,
            Err(idx) => self.0.insert(idx, (wd, rel)),
        }
    }

    #[cfg(test)]
    fn remove_wd(&mut self, wd: libc::c_int) -> Option<Arc<str>> {
        self.0.binary_search_by_key(&wd, |(k, _)| *k).ok().map(|i| self.0.remove(i).1)
    }

    #[cfg(test)]
    fn remove_rel(&mut self, rel: &str) -> Option<(libc::c_int, Arc<str>)> {
        self.0.iter().position(|(_, r)| r.as_ref() == rel).map(|i| self.0.remove(i))
    }

    fn shrink_to_fit(&mut self) {
        self.0.shrink_to_fit();
    }
}

/// Linux `inotify`-backed workspace watcher. Dropping it closes the `inotify` fd and releases its
/// process-wide watcher slot immediately.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct WorkspaceWatcher {
    fd: OwnedFd,
    real_root: PathBuf,
    watches: WatchMap,
    max_watch_dirs: usize,
    needs_rearm: bool,
    _slot: ActiveWatchSlot,
}

#[cfg(target_os = "linux")]
impl WorkspaceWatcher {
    /// Create a new empty watcher for `real_root` using the process-wide watcher slot budget.
    /// Returns `None` if [`MAX_WATCHED_WORKSPACES`] is already full or `inotify_init1` fails.
    pub(crate) fn try_new(real_root: &Path) -> Option<Self> {
        Self::try_new_with_limits(
            real_root,
            ActiveWatchSlot::global_counter(),
            MAX_WATCHED_WORKSPACES,
            MAX_WATCH_DIRS,
        )
    }

    #[cfg(test)]
    pub(crate) fn try_new_with_budget(
        real_root: &Path,
        counter: Arc<AtomicUsize>,
        max_workspaces: usize,
        max_watch_dirs: usize,
    ) -> Option<Self> {
        Self::try_new_with_limits(real_root, counter, max_workspaces, max_watch_dirs)
    }

    fn try_new_with_limits(
        real_root: &Path,
        counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        max_workspaces: usize,
        max_watch_dirs: usize,
    ) -> Option<Self> {
        let slot = ActiveWatchSlot::try_acquire(counter, max_workspaces)?;
        let fd = open_inotify_fd()?;
        Some(Self {
            fd,
            real_root: real_root.to_path_buf(),
            watches: WatchMap::new(),
            max_watch_dirs,
            needs_rearm: false,
            _slot: slot,
        })
    }

    /// Add (or refresh) an `inotify` watch on `dir_rel` (`""` for workspace root, or relative
    /// subdirectory path such as `"src"` or `".git"`). Returns `false` if [`MAX_WATCH_DIRS`]
    /// would be exceeded or `inotify_add_watch` fails.
    pub(crate) fn add_dir(&mut self, dir_rel: &str) -> bool {
        add_watch_to(
            &self.fd,
            &self.real_root,
            dir_rel,
            self.max_watch_dirs,
            &mut self.watches,
        )
    }

    /// Replace the underlying `inotify` fd with a fresh descriptor watching all currently existing,
    /// policy-allowed directories in `dirs` (plus `.git` when present as a directory). Keeps the
    /// same active workspace slot and avoids `inotify_rm_watch` `IN_IGNORED` noise.
    pub(crate) fn rearm<'a>(
        &mut self,
        real_root: &Path,
        dirs: impl IntoIterator<Item = &'a str>,
        policy_allows: impl Fn(&Path) -> bool,
    ) -> bool {
        let Some(new_fd) = open_inotify_fd() else {
            return false;
        };
        let mut watches = WatchMap::new();

        for dir_rel in dirs {
            let abs = if dir_rel.is_empty() {
                real_root.to_path_buf()
            } else {
                real_root.join(dir_rel)
            };
            if !policy_allows(&abs) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                continue;
            };
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            if !add_watch_to(
                &new_fd,
                real_root,
                dir_rel,
                self.max_watch_dirs,
                &mut watches,
            ) {
                return false;
            }
        }

        let git_abs = real_root.join(".git");
        if policy_allows(&git_abs)
            && fs::symlink_metadata(&git_abs)
                .is_ok_and(|meta| meta.file_type().is_dir() && !meta.file_type().is_symlink())
            && !add_watch_to(
                &new_fd,
                real_root,
                ".git",
                self.max_watch_dirs,
                &mut watches,
            )
        {
            return false;
        }

        watches.shrink_to_fit();
        self.fd = new_fd;
        self.real_root = real_root.to_path_buf();
        self.watches = watches;
        self.needs_rearm = false;
        true
    }

    /// Return whether a previous drain observed overflow or structural directory changes requiring
    /// a fresh watch set before the next clean fast path.
    pub(crate) fn take_needs_rearm(&mut self) -> bool {
        std::mem::take(&mut self.needs_rearm)
    }

    /// Drain all currently queued `inotify` events without blocking.
    pub(crate) fn drain_events(&mut self) -> WatchDelta {
        const HEADER_SIZE: usize = std::mem::size_of::<libc::inotify_event>();

        let mut buf = AlignedEventBuf([0u8; 8192]);
        let mut touched_dirs = BTreeSet::new();
        let mut touched_files = BTreeSet::new();
        let mut event_count: usize = 0;
        let mut full_rescan = false;
        let mut reads = 0usize;

        loop {
            if reads >= MAX_DRAIN_READS {
                full_rescan = true;
                self.needs_rearm = true;
                break;
            }
            // SAFETY: `self.fd` is a valid non-blocking inotify descriptor and `buf.0` is a
            // writable byte array of length `buf.0.len()`.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.0.as_mut_ptr().cast::<libc::c_void>(),
                    buf.0.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(code) if code == libc::EINTR => continue,
                    Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => break,
                    _ => {
                        full_rescan = true;
                        self.needs_rearm = true;
                        break;
                    }
                }
            }
            if n == 0 {
                break;
            }
            reads += 1;
            let n = n as usize;
            let bytes = &buf.0[..n];
            let mut offset = 0usize;

            while offset < n {
                if n - offset < HEADER_SIZE {
                    full_rescan = true;
                    self.needs_rearm = true;
                    break;
                }
                // SAFETY: `offset + HEADER_SIZE <= n` is checked above and `inotify_event` is a
                // plain-old-data C struct of integer fields.
                let ev = unsafe {
                    std::ptr::read_unaligned(bytes[offset..].as_ptr().cast::<libc::inotify_event>())
                };
                let name_len = usize::try_from(ev.len).unwrap_or(usize::MAX);
                let Some(event_end) = offset
                    .checked_add(HEADER_SIZE)
                    .and_then(|end| end.checked_add(name_len))
                else {
                    full_rescan = true;
                    self.needs_rearm = true;
                    break;
                };
                if event_end > n {
                    full_rescan = true;
                    self.needs_rearm = true;
                    break;
                }
                let raw_name = &bytes[offset + HEADER_SIZE..event_end];
                offset = event_end;

                let name_bytes = match raw_name.iter().position(|&b| b == 0) {
                    Some(nul) => &raw_name[..nul],
                    None => raw_name,
                };

                self.process_event(
                    ev.wd,
                    ev.mask,
                    name_bytes,
                    &mut event_count,
                    &mut full_rescan,
                    &mut touched_dirs,
                    &mut touched_files,
                );
            }
        }

        if full_rescan {
            WatchDelta::FullRescan
        } else if touched_dirs.is_empty() && touched_files.is_empty() {
            WatchDelta::Clean
        } else {
            WatchDelta::Dirty {
                touched_dirs,
                touched_files,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_event(
        &mut self,
        wd: libc::c_int,
        mask: u32,
        name_bytes: &[u8],
        event_count: &mut usize,
        full_rescan: &mut bool,
        touched_dirs: &mut BTreeSet<String>,
        touched_files: &mut BTreeSet<String>,
    ) {
        const STRUCTURAL_OR_OVERFLOW: u32 = libc::IN_Q_OVERFLOW
            | libc::IN_IGNORED
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE_SELF
            | libc::IN_UNMOUNT;
        if (mask & STRUCTURAL_OR_OVERFLOW) != 0 {
            *full_rescan = true;
            self.needs_rearm = true;
            return;
        }
        let Some(dir_rel) = self.watches.get(wd) else {
            *full_rescan = true;
            self.needs_rearm = true;
            return;
        };
        if (mask & libc::IN_ISDIR) != 0 {
            *full_rescan = true;
            if (mask
                & (libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO))
                != 0
            {
                self.needs_rearm = true;
            }
            return;
        }
        if dir_rel.as_ref() == ".git" {
            if name_bytes == b"HEAD" {
                *full_rescan = true;
                return;
            }
            if name_bytes == b"index" {
                *event_count = event_count.saturating_add(1);
                if *event_count > MAX_BATCH_EVENTS {
                    *full_rescan = true;
                    return;
                }
                if !*full_rescan {
                    touched_files.insert(".git/index".to_owned());
                }
            }
            return;
        }
        *event_count = event_count.saturating_add(1);
        if *event_count > MAX_BATCH_EVENTS {
            *full_rescan = true;
            return;
        }
        if *full_rescan {
            return;
        }
        if name_bytes.is_empty() {
            touched_dirs.insert(dir_rel.as_ref().to_owned());
            return;
        }
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            *full_rescan = true;
            return;
        };
        if name == ".gitignore" || (dir_rel.is_empty() && name == ".git") {
            *full_rescan = true;
            return;
        }
        let child_rel = if dir_rel.is_empty() {
            name.to_owned()
        } else {
            format!("{dir_rel}/{name}")
        };
        touched_files.insert(child_rel);
        if (mask & (libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO))
            != 0
        {
            touched_dirs.insert(dir_rel.as_ref().to_owned());
        }
    }
}

#[cfg(target_os = "linux")]
fn open_inotify_fd() -> Option<OwnedFd> {
    // SAFETY: `inotify_init1` takes only integer flags and returns a new owned fd or -1.
    let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if raw_fd < 0 {
        return None;
    }
    // SAFETY: `raw_fd >= 0` is a newly created, uniquely owned kernel file descriptor.
    Some(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

#[cfg(target_os = "linux")]
fn add_watch_to(
    fd: &OwnedFd,
    real_root: &Path,
    dir_rel: &str,
    max_watch_dirs: usize,
    watches: &mut WatchMap,
) -> bool {
    if !watches.contains_rel(dir_rel) && watches.len() >= max_watch_dirs {
        return false;
    }
    let abs = if dir_rel.is_empty() {
        real_root.to_path_buf()
    } else {
        real_root.join(dir_rel)
    };
    let Ok(c_path) = CString::new(abs.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `fd` is an open inotify descriptor and `c_path` is a valid NUL-terminated string.
    let wd = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), c_path.as_ptr(), WATCH_MASK) };
    if wd < 0 {
        return false;
    }
    watches.insert(wd, Arc::from(dir_rel));
    true
}

/// Zero-cost stub on non-Linux targets; always degrades to parallel stat fallback.
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub(crate) struct WorkspaceWatcher {
    _private: (),
}

#[cfg(not(target_os = "linux"))]
impl WorkspaceWatcher {
    pub(crate) fn try_new(_real_root: &Path) -> Option<Self> {
        None
    }

    #[cfg(test)]
    pub(crate) fn try_new_with_budget(
        _real_root: &Path,
        _counter: Arc<AtomicUsize>,
        _max_workspaces: usize,
        _max_watch_dirs: usize,
    ) -> Option<Self> {
        None
    }

    pub(crate) fn add_dir(&mut self, _dir_rel: &str) -> bool {
        false
    }

    pub(crate) fn rearm<'a>(
        &mut self,
        _real_root: &Path,
        _dirs: impl IntoIterator<Item = &'a str>,
        _policy_allows: impl Fn(&Path) -> bool,
    ) -> bool {
        false
    }

    pub(crate) fn take_needs_rearm(&mut self) -> bool {
        false
    }

    pub(crate) fn drain_events(&mut self) -> WatchDelta {
        WatchDelta::FullRescan
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod non_linux_tests {
    use super::*;

    #[test]
    fn non_linux_watcher_degrades_cleanly_to_none() {
        assert!(WorkspaceWatcher::try_new(Path::new(".")).is_none());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "toshi-watch-{label}-{}-{}",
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
    fn watcher_reports_clean_dirty_and_full_rescan_events() {
        let scratch = Scratch::new("events");
        fs::create_dir_all(scratch.0.join("src")).unwrap();
        fs::create_dir_all(scratch.0.join(".git")).unwrap();
        fs::write(scratch.0.join("src/a.rs"), "pub fn one() {}\n").unwrap();

        let counter = Arc::new(AtomicUsize::new(0));
        let mut watcher =
            WorkspaceWatcher::try_new_with_budget(&scratch.0, Arc::clone(&counter), 4, 64)
                .expect("inotify watcher");
        assert!(watcher.add_dir(""));
        assert!(watcher.add_dir("src"));
        assert!(watcher.add_dir(".git"));

        // Zero writes => Clean.
        assert_eq!(watcher.drain_events(), WatchDelta::Clean);

        // Single file modify => Dirty touching src/a.rs.
        fs::write(scratch.0.join("src/a.rs"), "pub fn two() {}\n").unwrap();
        match watcher.drain_events() {
            WatchDelta::Dirty { touched_files, .. } => {
                assert!(touched_files.contains("src/a.rs"), "{touched_files:?}");
            }
            other => panic!("expected Dirty, got {other:?}"),
        }
        assert_eq!(watcher.drain_events(), WatchDelta::Clean);

        // Creating a subdirectory => FullRescan + needs_rearm.
        fs::create_dir(scratch.0.join("src/nested")).unwrap();
        assert_eq!(watcher.drain_events(), WatchDelta::FullRescan);
        assert!(watcher.take_needs_rearm());

        // Editing .gitignore => FullRescan.
        fs::write(scratch.0.join(".gitignore"), "*.log\n").unwrap();
        assert_eq!(watcher.drain_events(), WatchDelta::FullRescan);

        // Editing .git/HEAD => FullRescan; .git/index => Dirty.
        fs::write(scratch.0.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        assert_eq!(watcher.drain_events(), WatchDelta::FullRescan);

        fs::write(scratch.0.join(".git/index"), "idx").unwrap();
        match watcher.drain_events() {
            WatchDelta::Dirty { touched_files, .. } => {
                assert!(touched_files.contains(".git/index"), "{touched_files:?}");
            }
            other => panic!("expected Dirty for .git/index, got {other:?}"),
        }

        drop(watcher);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn watcher_enforces_workspace_and_dir_caps_and_releases_slots_on_drop() {
        let scratch = Scratch::new("caps");
        fs::create_dir_all(scratch.0.join("d1")).unwrap();
        fs::create_dir_all(scratch.0.join("d2")).unwrap();

        let counter = Arc::new(AtomicUsize::new(0));
        let mut watchers = Vec::new();
        for _ in 0..MAX_WATCHED_WORKSPACES {
            watchers.push(
                WorkspaceWatcher::try_new_with_budget(
                    &scratch.0,
                    Arc::clone(&counter),
                    MAX_WATCHED_WORKSPACES,
                    2,
                )
                .expect("slot available"),
            );
        }
        assert_eq!(counter.load(Ordering::Acquire), MAX_WATCHED_WORKSPACES);
        assert!(
            WorkspaceWatcher::try_new_with_budget(
                &scratch.0,
                Arc::clone(&counter),
                MAX_WATCHED_WORKSPACES,
                2,
            )
            .is_none(),
            "cap must prevent exceeding MAX_WATCHED_WORKSPACES"
        );

        // Dir cap: 2 dirs allowed, 3rd returns false.
        assert!(watchers[0].add_dir(""));
        assert!(watchers[0].add_dir("d1"));
        assert!(
            !watchers[0].add_dir("d2"),
            "exceeding max_watch_dirs degrades cleanly"
        );

        // Dropping one watcher frees a slot immediately.
        watchers.pop();
        assert_eq!(counter.load(Ordering::Acquire), MAX_WATCHED_WORKSPACES - 1);
        let replacement = WorkspaceWatcher::try_new_with_budget(
            &scratch.0,
            Arc::clone(&counter),
            MAX_WATCHED_WORKSPACES,
            2,
        );
        assert!(replacement.is_some());

        drop(replacement);
        drop(watchers);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn watcher_batch_overflow_over_limit_triggers_full_rescan() {
        let scratch = Scratch::new("batch-overflow");
        let counter = Arc::new(AtomicUsize::new(0));
        let mut watcher =
            WorkspaceWatcher::try_new_with_budget(&scratch.0, counter, 4, MAX_WATCH_DIRS)
                .expect("inotify watcher");
        assert!(watcher.add_dir(""));

        for i in 0..40 {
            fs::write(scratch.0.join(format!("f_{i}.rs")), "pub fn x() {}\n").unwrap();
        }
        // 40 creates + modifies + close_writes = ~120 events > MAX_BATCH_EVENTS (64).
        assert_eq!(watcher.drain_events(), WatchDelta::FullRescan);
        // Drain must consume the entire kernel queue so the next poll is Clean.
        assert_eq!(watcher.drain_events(), WatchDelta::Clean);
    }

    #[test]
    fn watch_map_sorted_lookup_update_remove_and_rearm_shrinks() {
        let mut map = WatchMap::new();
        map.insert(30, Arc::from("c"));
        map.insert(10, Arc::from("a"));
        map.insert(20, Arc::from("b"));
        assert_eq!(map.len(), 3);
        assert_eq!(map.get(10).map(Arc::as_ref), Some("a"));
        assert_eq!(map.get(20).map(Arc::as_ref), Some("b"));
        assert_eq!(map.get(30).map(Arc::as_ref), Some("c"));
        assert_eq!(map.get(99), None);
        assert!(map.contains_rel("b"));

        // Rebinding wd or rel keeps both unique.
        map.insert(20, Arc::from("b2"));
        assert_eq!(map.len(), 3);
        assert!(!map.contains_rel("b"));
        assert_eq!(map.get(20).map(Arc::as_ref), Some("b2"));
        map.insert(40, Arc::from("a"));
        assert_eq!(map.len(), 3);
        assert_eq!(map.get(10), None);
        assert_eq!(map.get(40).map(Arc::as_ref), Some("a"));

        assert_eq!(map.remove_wd(30).as_deref(), Some("c"));
        assert_eq!(map.remove_rel("b2").map(|(wd, _)| wd), Some(20));
        assert_eq!(map.len(), 1);
        assert_eq!(map.get(40).map(Arc::as_ref), Some("a"));

        let scratch = Scratch::new("rearm-shrink");
        let dirs = ["d0", "d1", "d2", "d3", "d4"];
        for d in dirs {
            fs::create_dir_all(scratch.0.join(d)).unwrap();
        }
        let counter = Arc::new(AtomicUsize::new(0));
        let mut watcher =
            WorkspaceWatcher::try_new_with_budget(&scratch.0, counter, 4, MAX_WATCH_DIRS)
                .expect("inotify watcher");
        assert!(watcher.rearm(&scratch.0, dirs, |_| true));
        assert_eq!(watcher.watches.len(), dirs.len());
        assert_eq!(watcher.watches.capacity(), watcher.watches.len());
    }
}
