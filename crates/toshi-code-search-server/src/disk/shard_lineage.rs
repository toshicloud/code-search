//! Repository shard lineage (`repo_id -> recent shard keys`) and bounded `(git_blob_oid, size) -> content_sha256`
//! cache under `<cache>/shards/lineage/`. Strictly `O_NOFOLLOW` and lazy-created on writes only.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use crate::workspace::parse_cache::is_valid_hex64;
use serde_json::{Map, Value};

use crate::disk::parse_cache::CacheRoot;
use crate::disk::safe_fs::{is_regular, list_dir, mtime_of};
use crate::disk::{OPEN_FILE, OPEN_FOLDER, open_at};

/// Maximum recent shard keys remembered per repository lineage id.
pub(crate) const MAX_LINEAGE_SHARDS: usize = 4;
/// Maximum `(oid, size) -> content_sha256` entries kept per repository.
pub(crate) const MAX_OID_MAP_ENTRIES: usize = 25_000;
/// Maximum bytes read or written for a lineage or OID-map file.
const MAX_LINEAGE_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Folder below `<cache>/shards` holding lineage metadata.
const LINEAGE_DIR: &str = "lineage";
const SHARDS_DIR: &str = "shards";
const TMP_PREFIX: &str = ".tmp.";
const OPEN_NEW: libc::c_int =
    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const FILE_MODE: libc::c_uint = 0o600;
const DIR_MODE: libc::mode_t = 0o700;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static LINEAGE_MUTEX: Mutex<()> = Mutex::new(());

/// Serialize publication and the reference scan through unlink, across all repositories.
pub(crate) struct LineageLock {
    #[cfg(unix)]
    _lineage: Option<File>,
    #[cfg(unix)]
    _shards: OwnedFd,
    _guard: MutexGuard<'static, ()>,
}

impl LineageLock {
    pub(crate) fn acquire(root: &CacheRoot) -> Option<Self> {
        let guard = LINEAGE_MUTEX.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(unix)]
        let shards = sub_dir(&root.open(true)?, SHARDS_DIR, true)?;
        // Pruning runs on every shard write, including before the first lineage exists. Lock the
        // parent through creation so these writes don't need to create a lineage directory.
        #[cfg(unix)]
        if !lock_exclusive(&shards) {
            return None;
        }
        #[cfg(unix)]
        let lineage = match open_at(shards.as_raw_fd(), OsStr::new(LINEAGE_DIR), OPEN_FOLDER) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return None,
            Ok(dir) => {
                // Also coordinate with writers using the original lock file.
                let flags = libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                // SAFETY: the directory is open and the name is a NUL-terminated constant.
                let fd = unsafe {
                    libc::openat(dir.as_raw_fd(), c".lineage.lock".as_ptr(), flags, FILE_MODE)
                };
                if fd < 0 {
                    return None;
                }
                // SAFETY: the successful open returned an unowned descriptor.
                let file = unsafe { File::from_raw_fd(fd) };
                if !file.metadata().ok()?.is_file() {
                    return None;
                }
                if !lock_exclusive(&file) {
                    return None;
                }
                Some(file)
            }
        };
        Some(Self {
            #[cfg(unix)]
            _lineage: lineage,
            #[cfg(unix)]
            _shards: shards,
            _guard: guard,
        })
    }
}

#[cfg(unix)]
fn lock_exclusive(fd: &impl AsRawFd) -> bool {
    // SAFETY: the guard owns the descriptor; closing it releases the lock.
    unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX) == 0 }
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
#[derive(Default, Debug)]
pub(crate) struct OidShaMap {
    entries: HashMap<String, String>,
    fifo: VecDeque<String>,
    dirty: HashSet<String>,
}

impl OidShaMap {
    /// Load any persisted entries for `repo_id` without creating any directories on disk.
    pub(crate) fn load(root: &CacheRoot, repo_id: &str) -> Self {
        if !is_valid_hex64(repo_id) {
            return Self::default();
        }
        let Some(dir) = open_lineage_dir(root, false) else {
            return Self::default();
        };
        load_oid_map_in(&dir, repo_id)
    }

    pub(crate) fn lookup(&self, oid_hex: &str, size: u64) -> Option<&str> {
        let key = oid_key(oid_hex, size);
        self.entries.get(&key).map(String::as_str)
    }

    pub(crate) fn insert(&mut self, oid_hex: &str, size: u64, sha256_hex: &str) {
        if !is_valid_oid_hex(oid_hex) || !is_valid_hex64(sha256_hex) {
            return;
        }
        let key = oid_key(oid_hex, size);
        if self.entries.get(&key).map(String::as_str) == Some(sha256_hex) {
            return;
        }
        self.dirty.insert(key.clone());
        self.put(key, sha256_hex.to_owned());
    }

    fn put(&mut self, key: String, sha: String) {
        if self.entries.insert(key.clone(), sha).is_none() {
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
        let Some(_lock) = LineageLock::acquire(root) else {
            return;
        };
        let Some(dir) = open_lineage_dir(root, true) else {
            return;
        };
        let mut merged = load_oid_map_in(&dir, repo_id);
        // Replay only local changes: a stale snapshot must not reinsert entries a peer evicted.
        for key in self.fifo.iter().filter(|k| self.dirty.contains(*k)) {
            merged.put(key.clone(), self.entries[key].clone());
        }
        let mut obj = Map::with_capacity(merged.entries.len() + 1);
        for (k, v) in &merged.entries {
            obj.insert(k.clone(), Value::String(v.clone()));
        }
        // A JSON object loses insertion order. Store ranks in key order under a non-OID key
        // so older readers still see the same string-valued entries and ignore the metadata.
        let ranks: HashMap<_, _> = merged
            .fifo
            .iter()
            .enumerate()
            .map(|(i, k)| (k, i))
            .collect();
        let order = obj.keys().map(|k| Value::from(ranks[k])).collect();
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

fn load_oid_map_in(dir: &OwnedFd, repo_id: &str) -> OidShaMap {
    let mut out = OidShaMap::default();
    let Some(bytes) = read_capped(dir, &format!("oid-map-{repo_id}.json")) else {
        return out;
    };
    let Ok(Value::Object(mut map)) = serde_json::from_slice::<Value>(&bytes) else {
        return out;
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
        out.put(key, sha);
    }
    out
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

fn sub_dir(at: &OwnedFd, name: &str, create: bool) -> Option<OwnedFd> {
    match open_at(at.as_raw_fd(), OsStr::new(name), OPEN_FOLDER) {
        Ok(dir) => return Some(dir),
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let c_name = CString::new(name).ok()?;
    // SAFETY: `at` is an open folder and `c_name` is a NUL-terminated string that outlives the call.
    let _ = unsafe { libc::mkdirat(at.as_raw_fd(), c_name.as_ptr(), DIR_MODE) };
    open_at(at.as_raw_fd(), OsStr::new(name), OPEN_FOLDER).ok()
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

fn stat_at(dir: &OwnedFd, name: &CStr) -> io::Result<libc::stat> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir` is an open folder, `name` is NUL-terminated, and `stat` is valid out memory.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded.
    Ok(unsafe { stat.assume_init() })
}

fn write_atomic(dir: &OwnedFd, name: &CStr, bytes: &[u8]) -> Option<()> {
    if bytes.len() as u64 > MAX_LINEAGE_FILE_BYTES {
        return None;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = CString::new(format!("{TMP_PREFIX}{}.{seq}", std::process::id())).ok()?;
    // SAFETY: `dir` is an open folder and `tmp` is NUL-terminated.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), tmp.as_ptr(), OPEN_NEW, FILE_MODE) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    let mut file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let ok = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        drop(file);
        match stat_at(dir, name) {
            Ok(st) if (st.st_mode & libc::S_IFMT) == libc::S_IFREG => {}
            Ok(_) => return Err(io::Error::other("destination is not a regular file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let at = dir.as_raw_fd();
        // SAFETY: `at` is an open folder and both names are NUL-terminated.
        if unsafe { libc::renameat(at, tmp.as_ptr(), at, name.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if ok.is_err() {
        // SAFETY: `tmp` is the fresh file created above in `dir`.
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
        return None;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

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
        let mut peer = OidShaMap::load(&root, &repo);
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
        let mut map = OidShaMap::load(&root, &repo);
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
