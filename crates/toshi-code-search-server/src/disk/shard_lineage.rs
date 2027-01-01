//! Repository shard lineage (`repo_id -> recent shard keys`) and bounded `(git_blob_oid, size) -> content_sha256`
//! cache under `<cache>/shards/lineage/`. Strictly `O_NOFOLLOW` and lazy-created on writes only.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use crate::workspace::parse_cache::is_valid_hex64;
use serde_json::{Map, Value};

use crate::disk::disk_fs::SnapshotCache;
use crate::disk::parse_cache::CacheRoot;
use crate::disk::safe_fs::{
    FILE_MODE, TMP_PREFIX, is_regular, list_dir, mtime_of, stat_at, sub_dir, write_atomic_capped,
};
use crate::disk::{OPEN_FILE, open_at};

/// Maximum recent shard keys remembered per repository lineage id.
pub(crate) const MAX_LINEAGE_SHARDS: usize = 4;
/// Maximum `(oid, size) -> content_sha256` entries kept per repository.
pub(crate) const MAX_OID_MAP_ENTRIES: usize = 25_000;
/// Maximum bytes read or written for a lineage or OID-map file.
const MAX_LINEAGE_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Folder below `<cache>/shards` holding lineage metadata.
const LINEAGE_DIR: &str = "lineage";
const SHARDS_DIR: &str = "shards";

#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RootLockKey(libc::dev_t, libc::ino_t);

#[cfg(not(unix))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RootLockKey(std::path::PathBuf);

#[derive(Default)]
struct RwGateState {
    readers: usize,
    writer: bool,
    waiting_writers: usize,
}

/// Owned reader-writer lock backed by an [`Arc`], keyed per cache root so unrelated stores never
/// contend in-process.
#[derive(Default)]
struct RwGate {
    state: Mutex<RwGateState>,
    cvar: Condvar,
}

struct RwReadGuard(Arc<RwGate>);

struct RwWriteGuard(Arc<RwGate>);

impl RwGate {
    fn read(self: Arc<Self>) -> RwReadGuard {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.writer || state.waiting_writers > 0 {
            state = self
                .cvar
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.readers += 1;
        drop(state);
        RwReadGuard(self)
    }

    fn write(self: Arc<Self>) -> RwWriteGuard {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.waiting_writers += 1;
        while state.writer || state.readers > 0 {
            state = self
                .cvar
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.waiting_writers -= 1;
        state.writer = true;
        drop(state);
        RwWriteGuard(self)
    }
}

impl Drop for RwReadGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.readers -= 1;
        if state.readers == 0 {
            self.0.cvar.notify_all();
        }
    }
}

impl Drop for RwWriteGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.writer = false;
        self.0.cvar.notify_all();
    }
}

/// Owned per-`repo_id` exclusive lock backed by an [`Arc`].
#[derive(Default)]
struct ExclusiveGate {
    locked: Mutex<bool>,
    cvar: Condvar,
}

struct ExclusiveGuard(Arc<ExclusiveGate>);

impl ExclusiveGate {
    fn lock(self: Arc<Self>) -> ExclusiveGuard {
        let mut locked = self.locked.lock().unwrap_or_else(PoisonError::into_inner);
        while *locked {
            locked = self
                .cvar
                .wait(locked)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *locked = true;
        drop(locked);
        ExclusiveGuard(self)
    }
}

impl Drop for ExclusiveGuard {
    fn drop(&mut self) {
        let mut locked = self.0.locked.lock().unwrap_or_else(PoisonError::into_inner);
        *locked = false;
        self.0.cvar.notify_one();
    }
}

fn shards_gate(key: &RootLockKey) -> Arc<RwGate> {
    static GATES: OnceLock<Mutex<HashMap<RootLockKey, Weak<RwGate>>>> = OnceLock::new();
    let mut map = GATES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(existing) = map.get(key).and_then(Weak::upgrade) {
        return existing;
    }
    map.retain(|_, weak| weak.strong_count() > 0);
    let gate = Arc::new(RwGate::default());
    map.insert(key.clone(), Arc::downgrade(&gate));
    gate
}

type RepoGateMap = HashMap<(RootLockKey, String), Weak<ExclusiveGate>>;

fn repo_gate(root: RootLockKey, repo_id: &str) -> Arc<ExclusiveGate> {
    static GATES: OnceLock<Mutex<RepoGateMap>> = OnceLock::new();
    let mut map = GATES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let key = (root, repo_id.to_owned());
    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    map.retain(|_, weak| weak.strong_count() > 0);
    let gate = Arc::new(ExclusiveGate::default());
    map.insert(key, Arc::downgrade(&gate));
    gate
}

#[cfg(unix)]
fn root_lock_key(shards: &OwnedFd) -> Option<RootLockKey> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `shards` is a valid open directory descriptor and `stat` is a valid out-pointer.
    if unsafe { libc::fstat(shards.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: `fstat` succeeded and initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    Some(RootLockKey(stat.st_dev, stat.st_ino))
}

#[cfg(not(unix))]
fn root_lock_key(root: &CacheRoot) -> Option<RootLockKey> {
    Some(RootLockKey(root.path().to_path_buf()))
}

enum ShardsGateGuard {
    Read(#[allow(dead_code)] RwReadGuard),
    Write(#[allow(dead_code)] RwWriteGuard),
}

/// Coordinates lineage writes and shard pruning with a strict single lock order (`shards` store lock
/// before any per-`repo_id` lock, never inverted):
/// - [`Self::acquire_repo`] takes a shared `shards` lock and an exclusive per-`repo_id` lock, allowing
///   unrelated repositories to publish concurrently while blocking pruning until the write commits.
/// - [`Self::acquire_exclusive`] takes an exclusive `shards` lock for pruning so `all_referenced_shards`
///   observes every committed lineage file atomically.
pub(crate) struct LineageLock {
    // Fields drop in declaration order: release inner per-repo locks before outer shards locks.
    #[cfg(unix)]
    _repo_file: Option<File>,
    _repo_gate: Option<ExclusiveGuard>,
    #[cfg(unix)]
    _shards: OwnedFd,
    _shards_gate: ShardsGateGuard,
}

impl LineageLock {
    /// Acquire shared store exclusion plus exclusive per-`repo_id` exclusion for recording lineage
    /// entries or flushing `oid-map-<repo_id>.json`.
    pub(crate) fn acquire_repo(root: &CacheRoot, repo_id: &str) -> Option<Self> {
        if !is_valid_hex64(repo_id) {
            return None;
        }
        #[cfg(unix)]
        let shards = sub_dir(&root.open(true)?, SHARDS_DIR, true)?;
        #[cfg(unix)]
        let root_key = root_lock_key(&shards)?;
        #[cfg(not(unix))]
        let root_key = root_lock_key(root)?;

        let shards_gate = ShardsGateGuard::Read(shards_gate(&root_key).read());
        #[cfg(unix)]
        if !flock_op(&shards, libc::LOCK_SH) {
            return None;
        }
        let repo_guard = repo_gate(root_key, repo_id).lock();
        #[cfg(unix)]
        let repo_file = {
            let dir = sub_dir(&shards, LINEAGE_DIR, true)?;
            let name = CString::new(format!(".lineage-{repo_id}.lock")).ok()?;
            let flags = libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: `dir` is an open directory descriptor and `name` is NUL-terminated.
            let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, FILE_MODE) };
            if fd < 0 {
                return None;
            }
            // SAFETY: the successful `openat` returned an owned file descriptor.
            let file = unsafe { File::from_raw_fd(fd) };
            if !file.metadata().ok()?.is_file() {
                return None;
            }
            if !flock_op(&file, libc::LOCK_EX) {
                return None;
            }
            Some(file)
        };
        Some(Self {
            #[cfg(unix)]
            _repo_file: repo_file,
            _repo_gate: Some(repo_guard),
            #[cfg(unix)]
            _shards: shards,
            _shards_gate: shards_gate,
        })
    }

    /// Acquire exclusive store-wide exclusion for shard pruning and superseded-shard unlinks.
    pub(crate) fn acquire_exclusive(root: &CacheRoot) -> Option<Self> {
        #[cfg(unix)]
        let shards = sub_dir(&root.open(true)?, SHARDS_DIR, true)?;
        #[cfg(unix)]
        let root_key = root_lock_key(&shards)?;
        #[cfg(not(unix))]
        let root_key = root_lock_key(root)?;

        // Pruning runs on every shard write, including before the first lineage exists. Lock the
        // `shards` directory directly without creating a `lineage` subdirectory.
        let shards_gate = ShardsGateGuard::Write(shards_gate(&root_key).write());
        #[cfg(unix)]
        if !flock_op(&shards, libc::LOCK_EX) {
            return None;
        }
        Some(Self {
            #[cfg(unix)]
            _repo_file: None,
            _repo_gate: None,
            #[cfg(unix)]
            _shards: shards,
            _shards_gate: shards_gate,
        })
    }
}

#[cfg(unix)]
fn flock_op(fd: &impl AsRawFd, op: libc::c_int) -> bool {
    loop {
        // SAFETY: the guard owns the descriptor; closing it releases the lock.
        if unsafe { libc::flock(fd.as_raw_fd(), op) } == 0 {
            return true;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return false;
        }
    }
}

/// Load the recent `TSHCS001` shard keys recorded for `repo_id`, most recent first. Creates nothing on disk.
pub(crate) fn load_repo_shards(root: &CacheRoot, repo_id: &str) -> Vec<String> {
    if !is_valid_hex64(repo_id) {
        return Vec::new();
    }
    let Some(dir) = open_lineage_dir(root, false) else {
        return Vec::new();
    };
    load_repo_shards_in(&dir, repo_id)
}

/// Prepend `shard_key` to `repo_id`'s lineage list (deduplicated, capped to [`MAX_LINEAGE_SHARDS`]), creating
/// `<cache>/shards/lineage` lazily (`0700`, `O_NOFOLLOW`) on write. Returns any previously recorded keys evicted
/// past retention.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "used by tests; production callers may pass a custom limit"
    )
)]
pub(crate) fn record_repo_shard(root: &CacheRoot, repo_id: &str, shard_key: &str) -> Vec<String> {
    record_repo_shard_with_limit(root, repo_id, shard_key, MAX_LINEAGE_SHARDS)
}

/// As [`record_repo_shard`], retaining at most `max_retained` shard keys for `repo_id` and returning the
/// previously recorded keys evicted past that limit.
pub(crate) fn record_repo_shard_with_limit(
    root: &CacheRoot,
    repo_id: &str,
    shard_key: &str,
    max_retained: usize,
) -> Vec<String> {
    if !is_valid_hex64(repo_id) || !is_valid_hex64(shard_key) {
        return Vec::new();
    }
    let Some(dir) = open_lineage_dir(root, true) else {
        return Vec::new();
    };
    let previous = read_capped(&dir, &format!("{repo_id}.json"))
        .map(|bytes| parse_lineage_keys(&bytes, usize::MAX))
        .unwrap_or_default();
    let mut keys = previous.clone();
    keys.retain(|k| k != shard_key);
    keys.insert(0, shard_key.to_owned());
    keys.truncate(max_retained);
    let evicted: Vec<String> = previous
        .into_iter()
        .filter(|key| key != shard_key && !keys.iter().any(|retained| retained == key))
        .collect();
    let Ok(bytes) = serde_json::to_vec(&keys) else {
        return Vec::new();
    };
    let Ok(name) = CString::new(format!("{repo_id}.json")) else {
        return Vec::new();
    };
    if write_atomic(&dir, &name, &bytes).is_none() {
        return Vec::new();
    }
    evicted
}

/// Every valid `hex64` shard key referenced by any repository's lineage file under `<cache>/shards/lineage`.
/// Ignores non-lineage files, links and unreadable or corrupt lineage files without panicking.
pub(crate) fn all_referenced_shards(root: &CacheRoot) -> HashSet<String> {
    let Some(dir) = open_lineage_dir(root, false) else {
        return HashSet::new();
    };
    let mut referenced = HashSet::new();
    for name in list_dir(&dir) {
        let Ok(file_name) = name.to_str() else {
            continue;
        };
        let Some(stem) = file_name.strip_suffix(".json") else {
            continue;
        };
        if !is_valid_hex64(stem) {
            continue;
        }
        let Ok(stat) = stat_at(&dir, &name) else {
            continue;
        };
        if !is_regular(&stat) {
            continue;
        }
        let Some(bytes) = read_capped(&dir, file_name) else {
            continue;
        };
        let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        for item in items {
            if let Some(key) = item.as_str().filter(|s| is_valid_hex64(s)) {
                referenced.insert(key.to_owned());
            }
        }
    }
    referenced
}

fn load_repo_shards_in(dir: &OwnedFd, repo_id: &str) -> Vec<String> {
    let Some(bytes) = read_capped(dir, &format!("{repo_id}.json")) else {
        return Vec::new();
    };
    parse_lineage_keys(&bytes, MAX_LINEAGE_SHARDS)
}

fn parse_lineage_keys(bytes: &[u8], limit: usize) -> Vec<String> {
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if out.len() >= limit {
            break;
        }
        if let Some(key) = item.as_str().filter(|s| is_valid_hex64(s)) {
            let owned = key.to_owned();
            if seen.insert(owned.clone()) {
                out.push(owned);
            }
        }
    }
    out
}

/// Bounded in-memory view of `<cache>/shards/lineage/oid-map-<repo_id>.json` mapping `(git_blob_oid, size)` to
/// lowercase 64-char hex content SHA-256. Loaded lazily (zero disk writes) and flushed only when dirty.
#[derive(Clone, Default, Debug)]
pub(crate) struct OidShaMap {
    entries: HashMap<Arc<str>, Box<str>>,
    fifo: VecDeque<Arc<str>>,
    dirty: HashSet<Arc<str>>,
}

static OID_MAPS: SnapshotCache<String, OidShaMap> = SnapshotCache::new();

pub(super) fn clear_oid_cache() {
    OID_MAPS.clear();
}

impl OidShaMap {
    /// Load any persisted entries for `repo_id` without creating any directories on disk.
    pub(crate) fn load(root: &CacheRoot, repo_id: &str) -> Arc<Self> {
        if !is_valid_hex64(repo_id) {
            return Arc::default();
        }
        let Some(dir) = open_lineage_dir(root, false) else {
            return Arc::default();
        };
        let name = format!("oid-map-{repo_id}.json");
        let Ok(fd) = open_at(dir.as_raw_fd(), OsStr::new(&name), OPEN_FILE) else {
            return Arc::default();
        };
        OID_MAPS
            .load(name, File::from(fd), MAX_LINEAGE_FILE_BYTES, |bytes, _| {
                parse_oid_map(bytes)
            })
            .unwrap_or_default()
    }

    pub(crate) fn lookup(&self, oid_hex: &str, size: u64) -> Option<&str> {
        let key = oid_key(oid_hex, size);
        self.entries.get(key.as_str()).map(Box::as_ref)
    }

    pub(crate) fn insert(&mut self, oid_hex: &str, size: u64, sha256_hex: &str) {
        if !is_valid_oid_hex(oid_hex) || !is_valid_hex64(sha256_hex) {
            return;
        }
        let key = oid_key(oid_hex, size);
        if self.entries.get(key.as_str()).map(Box::as_ref) == Some(sha256_hex) {
            return;
        }
        let key: Arc<str> = Arc::from(key);
        self.dirty.insert(Arc::clone(&key));
        self.put(key, sha256_hex.into());
    }

    fn put(&mut self, key: Arc<str>, sha: Box<str>) {
        if self.entries.insert(Arc::clone(&key), sha).is_none() {
            self.fifo.push_back(key);
        }
        if self.fifo.len() > MAX_OID_MAP_ENTRIES
            && let Some(oldest) = self.fifo.pop_front()
        {
            self.entries.remove(&oldest);
            self.dirty.remove(&oldest);
        }
    }

    /// Persist dirty entries atomically under `<cache>/shards/lineage/oid-map-<repo_id>.json`.
    pub(crate) fn flush(&mut self, root: &CacheRoot, repo_id: &str) {
        if self.dirty.is_empty() || !is_valid_hex64(repo_id) {
            return;
        }
        let Some(_lock) = LineageLock::acquire_repo(root, repo_id) else {
            return;
        };
        let Some(dir) = open_lineage_dir(root, true) else {
            return;
        };
        let mut merged = read_capped(&dir, &format!("oid-map-{repo_id}.json"))
            .and_then(|bytes| parse_oid_map(&bytes))
            .unwrap_or_default();
        // Replay only local changes: a stale snapshot must not reinsert entries a peer evicted.
        for key in self.fifo.iter().filter(|k| self.dirty.contains(*k)) {
            merged.put(Arc::clone(key), self.entries[key].clone());
        }
        let mut obj = Map::with_capacity(merged.entries.len() + 1);
        for (k, v) in &merged.entries {
            obj.insert(k.to_string(), Value::String(v.to_string()));
        }
        // A JSON object loses insertion order. Store ranks in key order under a non-OID key
        // so older readers still see the same string-valued entries and ignore the metadata.
        let ranks: HashMap<&str, usize> = merged
            .fifo
            .iter()
            .enumerate()
            .map(|(i, k)| (k.as_ref(), i))
            .collect();
        let order = obj.keys().map(|k| Value::from(ranks[k.as_str()])).collect();
        obj.insert("_fifo".to_owned(), Value::Array(order));
        let Ok(bytes) = serde_json::to_vec(&Value::Object(obj)) else {
            return;
        };
        let Ok(name) = CString::new(format!("oid-map-{repo_id}.json")) else {
            return;
        };
        if write_atomic(&dir, &name, &bytes).is_some() {
            *self = merged;
        }
    }
}

fn parse_oid_map(bytes: &[u8]) -> Option<OidShaMap> {
    let mut out = OidShaMap::default();
    let Ok(Value::Object(mut map)) = serde_json::from_slice::<Value>(bytes) else {
        return None;
    };
    let order = map.remove("_fifo").unwrap_or(Value::Null);
    let mut items = Vec::new();
    for (i, (k, v)) in map.into_iter().enumerate() {
        if let Value::String(sha) = v
            && is_valid_hex64(&sha)
            && is_valid_oid_key(&k)
        {
            items.push((order[i].as_u64().unwrap_or(i as u64), k, sha));
        }
    }
    items.sort_by_key(|(rank, _, _)| *rank);
    for (_, key, sha) in items {
        out.put(Arc::from(key), sha.into_boxed_str());
    }
    out.entries.shrink_to_fit();
    out.fifo.shrink_to_fit();
    Some(out)
}

fn oid_key(oid_hex: &str, size: u64) -> String {
    format!("{oid_hex}:{size}")
}

fn is_valid_oid_hex(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_oid_key(k: &str) -> bool {
    k.split_once(':')
        .is_some_and(|(oid, size)| is_valid_oid_hex(oid) && size.parse::<u64>().is_ok())
}

/// Best-effort cleanup of abandoned atomic writes, without creating lineage state on a cache miss.
pub(crate) fn prune_stale_lineage_tmps(root: &CacheRoot, tmp_grace: Duration) {
    let Some(dir) = open_lineage_dir(root, false) else {
        return;
    };
    let now = SystemTime::now();
    for name in list_dir(&dir) {
        if name.to_bytes().starts_with(TMP_PREFIX.as_bytes())
            && let Ok(stat) = stat_at(&dir, &name)
            && is_regular(&stat)
            && now
                .duration_since(mtime_of(&stat))
                .is_ok_and(|age| age > tmp_grace)
        {
            // SAFETY: a NUL-terminated entry of the open lineage directory; unlinkat never follows a link.
            unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
        }
    }
}

fn open_lineage_dir(root: &CacheRoot, create: bool) -> Option<OwnedFd> {
    let base = root.open(create)?;
    let shards = sub_dir(&base, SHARDS_DIR, create)?;
    sub_dir(&shards, LINEAGE_DIR, create)
}

fn read_capped(dir: &OwnedFd, name: &str) -> Option<Vec<u8>> {
    let file = File::from(open_at(dir.as_raw_fd(), OsStr::new(name), OPEN_FILE).ok()?);
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_LINEAGE_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_LINEAGE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_LINEAGE_FILE_BYTES).then_some(bytes)
}

fn write_atomic(dir: &OwnedFd, name: &CStr, bytes: &[u8]) -> Option<()> {
    write_atomic_capped(dir, name, bytes, MAX_LINEAGE_FILE_BYTES)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            use std::sync::atomic::AtomicUsize;
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "toshi-shard-lineage-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(std::fs::canonicalize(&path).unwrap())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn oid_map_evicts_fifo_across_capacity_and_stale_writer_merges() {
        let home = Scratch::new("fifo");
        let root = CacheRoot::HomeFallback(home.0.clone());
        let repo = "1".repeat(64);
        let oid = "a".repeat(40);
        let sha = "b".repeat(64);
        let mut map = OidShaMap::default();
        let cap = MAX_OID_MAP_ENTRIES as u64;
        // Reverse lexical order to prove persistence preserves FIFO rather than JSON key order.
        for size in (1..=cap).rev() {
            map.insert(&oid, size, &sha);
        }
        map.flush(&root, &repo);
        let mut peer = Arc::unwrap_or_clone(OidShaMap::load(&root, &repo));
        map.insert(&oid, 0, &sha);
        assert!(map.lookup(&oid, cap).is_none());
        assert_eq!(map.lookup(&oid, 0), Some(sha.as_str()));
        map.flush(&root, &repo);
        peer.insert(&oid, cap + 1, &sha);
        peer.flush(&root, &repo);
        let saved = OidShaMap::load(&root, &repo);
        assert_eq!(saved.entries.len(), MAX_OID_MAP_ENTRIES);
        assert!(saved.lookup(&oid, cap).is_none());
        assert!(saved.lookup(&oid, cap - 1).is_none());
        assert_eq!(saved.lookup(&oid, 0), Some(sha.as_str()));
        assert_eq!(saved.lookup(&oid, cap + 1), Some(sha.as_str()));
    }

    #[test]
    fn lineage_and_oid_map_stay_lazy_on_reads_and_persist_bounded_on_writes() {
        let home = Scratch::new("lazy");
        let root = CacheRoot::HomeFallback(home.0.clone());
        let repo = "1".repeat(64);
        assert!(load_repo_shards(&root, &repo).is_empty());
        let mut map = Arc::unwrap_or_clone(OidShaMap::load(&root, &repo));
        map.flush(&root, &repo);
        assert!(
            !home.0.join(".cache").exists(),
            "reads and clean flush must not create ~/.cache"
        );

        for i in 0..6u8 {
            let _ = record_repo_shard(&root, &repo, &format!("{i:064x}"));
        }
        assert_eq!(
            load_repo_shards(&root, &repo),
            vec![
                format!("{:064x}", 5),
                format!("{:064x}", 4),
                format!("{:064x}", 3),
                format!("{:064x}", 2)
            ]
        );
        // Re-recording an older key moves it to front without duplicating.
        let _ = record_repo_shard(&root, &repo, &format!("{:064x}", 3));
        assert_eq!(load_repo_shards(&root, &repo)[0], format!("{:064x}", 3));
        assert_eq!(load_repo_shards(&root, &repo).len(), MAX_LINEAGE_SHARDS);

        let oid = "a".repeat(40);
        let sha = "b".repeat(64);
        map.insert(&oid, 128, &sha);
        map.flush(&root, &repo);
        let reloaded = OidShaMap::load(&root, &repo);
        assert_eq!(reloaded.lookup(&oid, 128), Some(sha.as_str()));
        assert!(reloaded.lookup(&oid, 129).is_none());
    }
}
