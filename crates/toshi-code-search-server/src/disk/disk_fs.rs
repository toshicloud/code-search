//! Read-only disk [`Fs`] for code-search pre-warm walks, confined to a pinned workspace root via `O_NOFOLLOW`.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::ffi::{CStr, CString, OsStr};
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::workspace::code_search::DEFAULT_MAX_FILE_BYTES;
use crate::workspace::pack::fs::{Contents, DigestStatus, Fs, Stat, is_denied, is_not_found};
use crate::workspace::parse_cache::content_hash;
use crate::workspace::shard_store::ContentBacking;
use crate::workspace::{FsError, FsErrorKind, ReadPolicy};

use crate::disk::git_index::{GitIndexSnapshot, git_blob_oid_matches};
use crate::disk::parse_cache::{CacheRoot, resolve_cache_root_from};
use crate::disk::shard_lineage::OidShaMap;

/// Execution pool priority for [`DiskFs`] batch operations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum PoolPriority {
    #[default]
    Foreground,
    Background,
}

fn fg_pool_threads() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(4, 16)
}

fn bg_pool_threads() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .div_ceil(4)
        .clamp(2, 4)
}

/// How [`DiskFs`] opens a folder on the way to a file: the folder itself, never a link there.
pub(crate) const OPEN_FOLDER: libc::c_int = toshi_dirfd::DIR_FLAGS;
/// How it opens the file: never through a link, and with no wait where a pipe stands in its place.
pub(crate) const OPEN_FILE: libc::c_int = toshi_dirfd::READ_FLAGS;

/// `name` opened with `flags` in the folder whose handle is `at`, or as given where `at` is `AT_FDCWD`.
pub(crate) fn open_at(at: libc::c_int, name: &OsStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    let name = CString::new(name.as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a name holding a NUL byte"))?;
    // SAFETY: `name` is a NUL-terminated string that outlives the call, and `at` is an open folder or AT_FDCWD.
    let fd = unsafe { libc::openat(at, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened, and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A read-only view of the daemon's disk for code-search pre-warm walks: only folders and regular files below the
/// root, never through a link, at most [`DEFAULT_MAX_FILE_BYTES`] and one byte.
pub struct DiskFs {
    /// The workspace root as the index names it.
    root: String,
    /// Where `root` really is.
    real_root: PathBuf,
    /// The real root, held open from the start: every read walks down from this handle, one part at a time.
    pinned: OwnedFd,
    /// Optional read-only `.git/index` snapshot for zero-read stat digests on clean tracked files.
    git_index: Option<Arc<GitIndexSnapshot>>,
    /// Cache root for persisting newly discovered `(git_blob_oid, size) -> content_sha256` mappings lazily.
    cache_root: Option<CacheRoot>,
    /// In-memory `(oid, size) -> sha256` side-table, flushed lazily on drop only when dirty.
    oid_map: Mutex<Arc<OidShaMap>>,
    /// On a cold walk, let read compute the digest instead of opening the same file twice.
    skip_cold_stat_digest: bool,
    /// Pool priority used for batch operations (`Foreground` for interactive queries,
    /// `Background` for asynchronous prewarm walks).
    pool_priority: PoolPriority,
    #[cfg(test)]
    verify_oid_hits: AtomicUsize,
    #[cfg(test)]
    verify_stat_cache_hits: AtomicUsize,
    #[cfg(test)]
    verify_fallback_reads: AtomicUsize,
    #[cfg(test)]
    scan_raw_hashes: AtomicUsize,
}

impl Drop for DiskFs {
    fn drop(&mut self) {
        // Only a private copy can have dirty entries. Never clone a clean map on drop.
        if let (Some(idx), Some(root)) = (&self.git_index, &self.cache_root)
            && let Some(map) = Arc::get_mut(
                self.oid_map
                    .get_mut()
                    .unwrap_or_else(PoisonError::into_inner),
            )
        {
            map.flush(root, &idx.repo_id);
        }
    }
}

impl DiskFs {
    /// Pin the canonical workspace directory, refusing symlinks at every step of the open.
    pub fn open(root: &str) -> io::Result<Self> {
        Self::open_readable(root, None)
    }

    /// [`DiskFs::open`] for a caller under `policy`, which bounds the repository files consulted on opening. What the
    /// caller then reads through this view is still its own to check.
    pub fn open_readable(root: &str, policy: Option<&ReadPolicy>) -> io::Result<Self> {
        let real_root = std::fs::canonicalize(root)?;
        let pinned = crate::disk::code_search_prewarm::open_dir_nofollow(&real_root)?;
        Ok(Self::from_pinned(root, real_root, pinned, policy))
    }

    /// Pin the canonical workspace directory without loading `.git/index` or inspecting
    /// workspace-wide repository metadata. Used for subtree-scoped (`path_prefix`) queries
    /// so opening the handle never reads sibling `.gitattributes` or `.git/` files outside the lease.
    pub fn open_without_git_index(root: &str) -> io::Result<Self> {
        let real_root = std::fs::canonicalize(root)?;
        let pinned = crate::disk::code_search_prewarm::open_dir_nofollow(&real_root)?;
        Ok(Self {
            root: root.trim_end_matches('/').to_owned(),
            real_root,
            pinned,
            git_index: None,
            cache_root: None,
            oid_map: Mutex::default(),
            skip_cold_stat_digest: false,
            pool_priority: PoolPriority::Foreground,
            #[cfg(test)]
            verify_oid_hits: AtomicUsize::new(0),
            #[cfg(test)]
            verify_stat_cache_hits: AtomicUsize::new(0),
            #[cfg(test)]
            verify_fallback_reads: AtomicUsize::new(0),
            #[cfg(test)]
            scan_raw_hashes: AtomicUsize::new(0),
        })
    }

    #[cfg(test)]
    pub(crate) fn has_git_index(&self) -> bool {
        self.git_index.is_some()
    }

    pub(crate) fn from_pinned(
        root: &str,
        real_root: PathBuf,
        pinned: OwnedFd,
        policy: Option<&ReadPolicy>,
    ) -> Self {
        let git_index = GitIndexSnapshot::load_readable(&real_root, policy);
        let cache_root = (!cfg!(test))
            .then(|| {
                resolve_cache_root_from(
                    std::env::var_os("XDG_CACHE_HOME"),
                    std::env::var_os("HOME"),
                )
            })
            .flatten();
        let oid_map = match (&git_index, &cache_root) {
            (Some(idx), Some(cache)) => OidShaMap::load(cache, &idx.repo_id),
            _ => Arc::default(),
        };
        Self {
            root: root.trim_end_matches('/').to_owned(),
            real_root,
            pinned,
            git_index,
            cache_root,
            oid_map: Mutex::new(oid_map),
            skip_cold_stat_digest: false,
            pool_priority: PoolPriority::Foreground,
            #[cfg(test)]
            verify_oid_hits: AtomicUsize::new(0),
            #[cfg(test)]
            verify_stat_cache_hits: AtomicUsize::new(0),
            #[cfg(test)]
            verify_fallback_reads: AtomicUsize::new(0),
            #[cfg(test)]
            scan_raw_hashes: AtomicUsize::new(0),
        }
    }

    pub(crate) fn with_skip_cold_stat_digest(mut self, skip: bool) -> Self {
        self.skip_cold_stat_digest = skip;
        self
    }

    pub(crate) fn with_background_priority(mut self) -> Self {
        self.pool_priority = PoolPriority::Background;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_cache_root(mut self, root: CacheRoot) -> Self {
        let map = self
            .git_index
            .as_ref()
            .map(|idx| OidShaMap::load(&root, &idx.repo_id))
            .unwrap_or_default();
        self.cache_root = Some(root);
        self.oid_map = Mutex::new(map);
        self
    }

    #[cfg(test)]
    pub(crate) fn from_canonical(root: &str, real_root: PathBuf) -> io::Result<Self> {
        Ok(Self::from_pinned(
            root,
            real_root.clone(),
            crate::disk::code_search_prewarm::open_dir_nofollow(&real_root)?,
            None,
        ))
    }

    #[cfg(test)]
    pub(crate) fn new(root: &str) -> io::Result<Self> {
        Self::open(root)
    }
}

mod idle;
pub(crate) use idle::{clear_idle_caches, prune_stale_root_fds};
mod pinned;
use pinned::fstat_fd;
mod snapshot_cache;
pub(super) use snapshot_cache::SnapshotCache;

thread_local! {
    static IN_BATCH: Cell<bool> = const { Cell::new(false) };
}

struct BatchTask {
    run: &'static (dyn Fn() + Sync),
    done: mpsc::Sender<Infallible>,
}

struct BatchPool {
    send: mpsc::Sender<BatchTask>,
    threads: usize,
}

/// No messages are ever sent: disconnection means every thread has released its borrow.
struct JoinBatch(mpsc::Receiver<Infallible>);

impl Drop for JoinBatch {
    fn drop(&mut self) {
        let _ = self.0.recv();
    }
}

impl BatchPool {
    fn new(name_prefix: &str, threads: usize) -> Self {
        let threads = threads.max(1);
        let (send, receive) = mpsc::channel::<BatchTask>();
        let queue = Arc::new(Mutex::new(receive));
        for idx in 0..threads {
            let queue = Arc::clone(&queue);
            std::thread::Builder::new()
                .name(format!("{name_prefix}-{idx}"))
                .spawn(move || {
                    IN_BATCH.set(true);
                    loop {
                        let task = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
                        let Ok(task) = task else { break };
                        (task.run)();
                        drop(task.done);
                    }
                })
                .expect("spawn batch pool worker");
        }
        Self { send, threads }
    }

    fn run(&self, count: usize, run: &(dyn Fn() + Sync)) {
        let (sender, receiver) = mpsc::channel();
        let join = JoinBatch(receiver);
        // Move the original sender after the guard so unwinding drops it before joining.
        let done = sender;
        // SAFETY: the queue holds a borrow only until each task finishes. Even on a partial
        // enqueue or unwind, join waits for every task's sender to drop before run can return.
        let run =
            unsafe { std::mem::transmute::<&(dyn Fn() + Sync), &'static (dyn Fn() + Sync)>(run) };
        for _ in 0..count {
            self.send
                .send(BatchTask {
                    run,
                    done: done.clone(),
                })
                .expect("batch pool available");
        }
        drop(done);
        drop(join);
    }
}

fn pool_for(priority: PoolPriority) -> &'static BatchPool {
    static FG_POOL: OnceLock<BatchPool> = OnceLock::new();
    static BG_POOL: OnceLock<BatchPool> = OnceLock::new();
    match priority {
        PoolPriority::Foreground => {
            FG_POOL.get_or_init(|| BatchPool::new("disk-fs-fg", fg_pool_threads()))
        }
        PoolPriority::Background => {
            BG_POOL.get_or_init(|| BatchPool::new("disk-fs-bg", bg_pool_threads()))
        }
    }
}

/// Maximum entries retained in the process-local racy-safe stat-to-SHA-256 cache.
const STAT_DIGEST_MAX_ENTRIES: usize = 16_384;
/// Both `mtime` and `ctime` must be strictly older than `now - 2s` before reading or storing a
/// stat-derived digest, ensuring same-second writes always hash file bytes.
const RACY_WINDOW_NS: i128 = 2_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct StatKey {
    dev: u64,
    ino: u64,
    mode: u32,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl StatKey {
    #[allow(clippy::unnecessary_cast)]
    fn from_stat(st: &libc::stat) -> Option<Self> {
        let size = u64::try_from(st.st_size).ok()?;
        Some(Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            mode: st.st_mode as u32,
            size,
            mtime: st.st_mtime as i64,
            mtime_nsec: st.st_mtime_nsec as i64,
            ctime: st.st_ctime as i64,
            ctime_nsec: st.st_ctime_nsec as i64,
        })
    }
}

struct StatDigestCache {
    entries: HashMap<StatKey, ([u8; 32], bool)>,
    order: VecDeque<StatKey>,
    max_entries: usize,
}

impl StatDigestCache {
    fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries,
        }
    }

    fn get(&mut self, key: &StatKey) -> Option<[u8; 32]> {
        let (digest, referenced) = self.entries.get_mut(key)?;
        *referenced = true;
        Some(*digest)
    }

    fn insert(&mut self, key: StatKey, digest: [u8; 32]) {
        if self.max_entries == 0 {
            return;
        }
        if let Some((existing, referenced)) = self.entries.get_mut(&key) {
            *existing = digest;
            *referenced = true;
            return;
        }
        while self.entries.len() >= self.max_entries {
            let Some(candidate) = self.order.pop_front() else {
                break;
            };
            if let Some((_, referenced)) = self.entries.get_mut(&candidate) {
                if *referenced {
                    *referenced = false;
                    self.order.push_back(candidate);
                } else {
                    self.entries.remove(&candidate);
                }
            }
        }
        self.entries.insert(key, (digest, true));
        self.order.push_back(key);
    }
}

static STAT_DIGEST_CACHE: OnceLock<Mutex<StatDigestCache>> = OnceLock::new();

fn stat_digest_cache() -> &'static Mutex<StatDigestCache> {
    STAT_DIGEST_CACHE
        .get_or_init(|| Mutex::new(StatDigestCache::with_capacity(STAT_DIGEST_MAX_ENTRIES)))
}

fn now_unix_nanos() -> Option<i128> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    Some(i128::from(dur.as_secs()) * 1_000_000_000 + i128::from(dur.subsec_nanos()))
}

#[allow(clippy::unnecessary_cast)]
fn stat_is_past_racy_window(st: &libc::stat, now_ns: i128) -> bool {
    let cutoff = now_ns - RACY_WINDOW_NS;
    let mtime_ns =
        i128::from(st.st_mtime as i64) * 1_000_000_000 + i128::from(st.st_mtime_nsec as i64);
    let ctime_ns =
        i128::from(st.st_ctime as i64) * 1_000_000_000 + i128::from(st.st_ctime_nsec as i64);
    mtime_ns < cutoff && ctime_ns < cutoff
}

fn lookup_stat_digest_at(st: &libc::stat, now_ns: i128) -> Option<[u8; 32]> {
    if !stat_is_past_racy_window(st, now_ns) {
        return None;
    }
    let key = StatKey::from_stat(st)?;
    stat_digest_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
}

fn record_stat_digest_at(st: &libc::stat, byte_len: u64, digest: [u8; 32], now_ns: i128) {
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || byte_len > DEFAULT_MAX_FILE_BYTES as u64
        || !stat_is_past_racy_window(st, now_ns)
    {
        return;
    }
    let Some(key) = StatKey::from_stat(st) else {
        return;
    };
    if key.size != byte_len {
        return;
    }
    stat_digest_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, digest);
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn parse_sha256_hex(expected: &str) -> Option<(&str, [u8; 32])> {
    let hex = expected.strip_prefix("sha256:")?;
    if hex.len() != 64 {
        return None;
    }
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => return None,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => return None,
        };
        *slot = (hi << 4) | lo;
    }
    Some((hex, out))
}

/// Run `op` across `items` on reusable threads of `priority` with one reusable per-worker state,
/// preserving exact input order.
fn par_map_indexed_with_state<I: Sync, S, T: Send>(
    priority: PoolPriority,
    items: &[I],
    init_state: impl Fn() -> S + Sync,
    op: impl Fn(usize, &I, &mut S) -> T + Sync,
) -> Vec<T> {
    if items.len() <= 1 || IN_BATCH.get() {
        let mut state = init_state();
        return items
            .iter()
            .enumerate()
            .map(|(idx, item)| op(idx, item, &mut state))
            .collect();
    }
    let pool = pool_for(priority);
    let threads = pool.threads.min(items.len());
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(threads));
    pool.run(threads, &|| {
        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut state = init_state();
            let mut local = Vec::new();
            loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                if idx >= items.len() {
                    break;
                }
                local.push((idx, op(idx, &items[idx], &mut state)));
            }
            local
        }));
        results
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(result);
    });
    let mut slots: Vec<Option<T>> = (0..items.len()).map(|_| None).collect();
    for result in results.into_inner().unwrap_or_else(PoisonError::into_inner) {
        for (idx, value) in result.unwrap_or_else(|panic| resume_unwind(panic)) {
            slots[idx] = Some(value);
        }
    }
    slots
        .into_iter()
        .map(|slot| slot.expect("every input mapped"))
        .collect()
}

/// Run `op` across `items` on reusable threads of `priority`, preserving exact input order.
fn par_map_slice_with<I: Sync, T: Send>(
    priority: PoolPriority,
    items: &[I],
    op: impl Fn(&I) -> T + Sync,
) -> Vec<T> {
    par_map_indexed_with_state(priority, items, || (), |_, item, _| op(item))
}

/// Run `op` across `paths` on reusable threads of `priority`, preserving exact input order.
fn par_map_with<T: Send>(
    priority: PoolPriority,
    paths: &[&str],
    op: impl Fn(&str) -> T + Sync,
) -> Vec<T> {
    par_map_slice_with(priority, paths, |p| op(p))
}

#[cfg(test)]
fn par_map<T: Send>(paths: &[&str], op: impl Fn(&str) -> T + Sync) -> Vec<T> {
    par_map_with(PoolPriority::Foreground, paths, op)
}

/// Maximum pinned workspace root descriptors retained for [`DiskContentBacking`].
const MAX_CACHED_ROOT_FDS: usize = 16;

struct RootFdEntry {
    dev: u64,
    ino: u64,
    fd: Arc<OwnedFd>,
    last_used: u64,
    #[cfg(test)]
    hits: u64,
}

struct RootFdCache {
    entries: HashMap<String, RootFdEntry>,
    clock: u64,
    max_entries: usize,
}

impl RootFdCache {
    fn new() -> Self {
        Self::with_capacity(MAX_CACHED_ROOT_FDS)
    }

    fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            clock: 0,
            max_entries,
        }
    }

    fn get(&mut self, workspace_root: &str) -> Option<(u64, u64, Arc<OwnedFd>)> {
        let entry = self.entries.get_mut(workspace_root)?;
        self.clock += 1;
        entry.last_used = self.clock;
        #[cfg(test)]
        {
            entry.hits += 1;
        }
        Some((entry.dev, entry.ino, Arc::clone(&entry.fd)))
    }

    fn remove_if_same(&mut self, workspace_root: &str, dev: u64, ino: u64) {
        if self
            .entries
            .get(workspace_root)
            .is_some_and(|e| e.dev == dev && e.ino == ino)
        {
            self.entries.remove(workspace_root);
        }
    }

    fn insert(&mut self, workspace_root: String, dev: u64, ino: u64, fd: Arc<OwnedFd>) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(existing) = self.entries.get_mut(&workspace_root) {
            self.clock += 1;
            existing.dev = dev;
            existing.ino = ino;
            existing.fd = fd;
            existing.last_used = self.clock;
            #[cfg(test)]
            {
                existing.hits = 0;
            }
            return;
        }
        while self.entries.len() >= self.max_entries {
            let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.entries.remove(&victim);
        }
        self.clock += 1;
        self.entries.insert(
            workspace_root,
            RootFdEntry {
                dev,
                ino,
                fd,
                last_used: self.clock,
                #[cfg(test)]
                hits: 0,
            },
        );
    }
}

static ROOT_FD_CACHE: OnceLock<Mutex<RootFdCache>> = OnceLock::new();

fn root_fd_cache() -> &'static Mutex<RootFdCache> {
    ROOT_FD_CACHE.get_or_init(|| Mutex::new(RootFdCache::new()))
}

#[allow(clippy::unnecessary_cast)]
fn open_cached_root(workspace_root: &str) -> Option<Arc<OwnedFd>> {
    let cached = root_fd_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(workspace_root);
    if let Some((dev, ino, fd)) = cached {
        if idle::root_matches(workspace_root, dev, ino, &fd) {
            return Some(fd);
        }
        root_fd_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove_if_same(workspace_root, dev, ino);
    }
    let real_root = std::fs::canonicalize(workspace_root).ok()?;
    let fd = crate::disk::code_search_prewarm::open_dir_nofollow(&real_root).ok()?;
    let st = fstat_fd(&fd).ok()?;
    let fd = Arc::new(fd);
    root_fd_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(
            workspace_root.to_owned(),
            st.st_dev as u64,
            st.st_ino as u64,
            Arc::clone(&fd),
        );
    Some(fd)
}

/// Reopen a shard's omitted text only if the confined file still has the indexed digest.
pub(crate) struct DiskContentBacking;

impl ContentBacking for DiskContentBacking {
    fn read_verified(
        &self,
        workspace_root: &str,
        rel_path: &str,
        expected_sha256: &[u8; 32],
    ) -> Option<String> {
        if workspace_root.is_empty()
            || workspace_root.contains('\0')
            || rel_path.is_empty()
            || rel_path.contains('\0')
        {
            return None;
        }
        // components() would silently remove interior dots.
        if rel_path.starts_with('/') || rel_path.split('/').any(|part| part == ".") {
            return None;
        }
        let mut parts = Vec::new();
        for component in Path::new(rel_path).components() {
            let std::path::Component::Normal(part) = component else {
                return None;
            };
            parts.push(part);
        }
        let (leaf, parents) = parts.split_last()?;
        let root_fd = open_cached_root(workspace_root)?;
        let mut sub_dir: Option<OwnedFd> = None;
        for part in parents {
            let at = sub_dir
                .as_ref()
                .map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd);
            sub_dir = Some(open_at(at, part, OPEN_FOLDER).ok()?);
        }
        let leaf_dir = sub_dir
            .as_ref()
            .map_or(root_fd.as_raw_fd(), AsRawFd::as_raw_fd);
        let file = std::fs::File::from(open_at(leaf_dir, leaf, OPEN_FILE).ok()?);
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > DEFAULT_MAX_FILE_BYTES as u64 {
            return None;
        }
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(DEFAULT_MAX_FILE_BYTES));
        (&file)
            .take(DEFAULT_MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > DEFAULT_MAX_FILE_BYTES {
            return None;
        }
        match String::from_utf8(bytes) {
            Ok(text) => (content_hash(text.as_bytes()) == *expected_sha256).then_some(text),
            Err(err) if !err.as_bytes().contains(&0) => {
                let lossy = String::from_utf8_lossy(err.as_bytes());
                (lossy.len() <= DEFAULT_MAX_FILE_BYTES
                    && content_hash(lossy.as_bytes()) == *expected_sha256)
                    .then(|| lossy.into_owned())
            }
            Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests;
