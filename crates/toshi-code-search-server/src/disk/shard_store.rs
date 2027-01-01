//! The daemon's on-disk [`IndexShardStore`] for `code_search`: each immutable base shard kept whole as
//! `<root>/shards/<key>.tshidx`, beside the parse cache, and handed back as a shared, owned snapshot.
//!
//! The cache is the daemon's own and never trusted, as in [`crate::disk::parse_cache`]: the shards folder is opened as a
//! handle, never through a link, and every read, write, rename and removal is made relative to it, so a part swapped
//! for a link meanwhile reaches nothing. A key is a lowercase 64-digit hex name or nothing. A file is read only
//! where it is a regular one of at most [`MAX_SHARD_BYTES`], and a write lands by rename from a fresh private file,
//! so a later write replaces the name, never the bytes a reader holds.
//! Every failure (I/O, a link, a foreign file) is a miss or a dropped write, never an error.

#[cfg(unix)]
use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Metadata};
use std::os::fd::{AsRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt};
#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
#[cfg(unix)]
use std::sync::{MutexGuard, Weak};
use std::time::{Duration, SystemTime};

use crate::workspace::parse_cache::is_valid_hex64;
use crate::workspace::shard_store::{ContentBacking, IndexShardStore, ShardBytes};
use toshi_code_search::ImmutableShard;

use crate::disk::parse_cache::{CacheRoot, resolve_cache_root_from};
use crate::disk::safe_fs::{
    TMP_PREFIX, is_regular, list_dir, mtime_of, size_of, stat_at, sub_dir, write_atomic_streaming,
};
use crate::disk::shard_lineage::LineageLock;
use crate::disk::{OPEN_FILE, open_at};

#[cfg(unix)]
#[path = "mmap_shard.rs"]
mod mmap_shard;
#[cfg(unix)]
use mmap_shard::MmapShard;

/// How many shards the store keeps before it drops the least recently used.
pub const DEFAULT_MAX_SHARDS: usize = 32;
/// How many bytes of shards the store keeps before it drops the least recently used.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_MAX_SHARD_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const STALE_TMP_AGE: Duration = Duration::from_secs(5 * 60);
/// The largest shard the store reads or writes.
pub const MAX_SHARD_BYTES: u64 = 256 * 1024 * 1024;

/// Minimum age before [`open_shard`] refreshes a shard file's mtime, avoiding metadata write amplification on warm reopens.
const MTIME_REFRESH_AGE: Duration = Duration::from_secs(60 * 60);

/// The folder below the cache root the shards live in.
const SHARDS_DIR: &str = "shards";
/// The suffix of a shard's file name, after its key.
const SHARD_SUFFIX: &str = ".tshidx";
/// Most evicted shard keys held for a deferred unlink retry.
const MAX_PENDING_PRUNE: usize = 256;

/// The process's one on-disk shard store, shared by every index it builds, where a cache folder is named; none in
/// tests, which never write the real home folder.
pub(crate) fn shared_shard_store() -> Option<Arc<dyn IndexShardStore>> {
    static STORE: OnceLock<Option<Arc<dyn IndexShardStore>>> = OnceLock::new();
    if cfg!(test) {
        return None;
    }
    STORE
        .get_or_init(|| {
            DiskShardStore::from_env().map(|store| Arc::new(store) as Arc<dyn IndexShardStore>)
        })
        .clone()
}

/// An [`IndexShardStore`] in a folder of the daemon's disk, capped by count and bytes, oldest use dropped first.
#[derive(Debug)]
pub struct DiskShardStore {
    root: CacheRoot,
    max_shards: usize,
    max_total_bytes: u64,
    max_shard_age: Duration,
    max_lineage_shards: usize,
    /// Evicted shard keys whose unlink failed (for example a busy file on non-Unix), retried on the next prune.
    pending_prune: Mutex<Vec<String>>,
    /// Each key's snapshot while some reader still holds it, so readers can share one buffer; an entry
    /// whose readers are gone is dropped the next time the map is looked into or added to.
    #[cfg(unix)]
    live: Mutex<HashMap<String, Weak<LoadedShard>>>,
}

impl DiskShardStore {
    // The engine supplies the opener; never cache a workspace-bound content reader.
    pub(crate) fn load_opened_shard_cached(
        &self,
        key: &str,
        open: impl FnOnce(ShardBytes) -> Option<ImmutableShard>,
    ) -> Option<Arc<ImmutableShard>> {
        self.open_cached(key, self.load_shard(key)?, open)
    }

    pub(crate) fn store_opened_shard_cached(
        &self,
        key: &str,
        bytes: &[u8],
        open: impl FnOnce(ShardBytes) -> Option<ImmutableShard>,
    ) -> Option<Arc<ImmutableShard>> {
        self.open_cached(key, self.store_shard(key, bytes)?, open)
    }

    /// Pin a freshly opened shard only on the exact snapshot it was opened from.
    #[cfg(unix)]
    pub(crate) fn cache_opened_shard_if(
        &self,
        key: &str,
        opened: &Arc<ImmutableShard>,
        matches: impl FnOnce(&ShardBytes) -> bool,
    ) {
        if let Some(snapshot) = self.live_shard(key)
            && matches(&(snapshot.clone() as ShardBytes))
        {
            *snapshot
                .opened
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(opened);
        }
    }

    fn open_cached(
        &self,
        key: &str,
        bytes: ShardBytes,
        open: impl FnOnce(ShardBytes) -> Option<ImmutableShard>,
    ) -> Option<Arc<ImmutableShard>> {
        // load_shard validates device, inode and length. A replacement racing this
        // lookup must never populate the new snapshot's slot with the old bytes.
        #[cfg(unix)]
        if let Some(snapshot) = self.live_shard(key)
            && Arc::ptr_eq(&bytes, &(snapshot.clone() as ShardBytes))
        {
            // Serialize inflation for just this snapshot, not the entire store.
            let mut slot = snapshot
                .opened
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = slot.upgrade() {
                return Some(hit);
            }
            let shard = Arc::new(open(bytes)?);
            *slot = Arc::downgrade(&shard);
            return Some(shard);
        }
        open(bytes).map(Arc::new)
    }

    /// The store under the parse cache's folder, resolving `$HOME` without creating directories until the first write.
    pub fn from_env() -> Option<Self> {
        Self::from_env_vars(std::env::var_os("XDG_CACHE_HOME"), std::env::var_os("HOME"))
    }

    pub(crate) fn from_env_vars(
        xdg_cache_home: Option<OsString>,
        home: Option<OsString>,
    ) -> Option<Self> {
        let root = resolve_cache_root_from(xdg_cache_home, home)?;
        Some(Self {
            root,
            max_shards: DEFAULT_MAX_SHARDS,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_shard_age: DEFAULT_MAX_SHARD_AGE,
            max_lineage_shards: crate::disk::shard_lineage::MAX_LINEAGE_SHARDS,
            pending_prune: Mutex::new(Vec::new()),
            #[cfg(unix)]
            live: Mutex::new(HashMap::new()),
        })
    }

    /// The store in `<root>/shards`, keeping at most `max_shards` shards and `max_total_bytes` bytes of them.
    #[cfg(test)]
    pub fn with_limits(root: PathBuf, max_shards: usize, max_total_bytes: u64) -> Self {
        Self::with_limits_and_age(root, max_shards, max_total_bytes, DEFAULT_MAX_SHARD_AGE)
    }

    #[cfg(test)]
    pub(crate) fn with_limits_and_age(
        root: PathBuf,
        max_shards: usize,
        max_total_bytes: u64,
        max_shard_age: Duration,
    ) -> Self {
        Self {
            root: CacheRoot::Direct(root),
            max_shards,
            max_total_bytes,
            max_shard_age,
            max_lineage_shards: crate::disk::shard_lineage::MAX_LINEAGE_SHARDS,
            pending_prune: Mutex::new(Vec::new()),
            #[cfg(unix)]
            live: Mutex::new(HashMap::new()),
        }
    }

    /// Drop expired weak entries and release resident file pages only on idle.
    pub(crate) fn advise_idle_shards(&self) -> usize {
        #[cfg(unix)]
        {
            let mut live = self.live_map();
            forget_dead(&mut live);
            let held: Vec<_> = live.values().filter_map(Weak::upgrade).collect();
            drop(live);
            for shard in &held {
                if let ShardBacking::Mmap(mapping) = &shard.bytes {
                    mapping.advise_dontneed();
                }
            }
            held.len()
        }
        #[cfg(not(unix))]
        {
            0
        }
    }

    #[cfg(unix)]
    fn live_map(&self) -> MutexGuard<'_, HashMap<String, Weak<LoadedShard>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The snapshot of `key` a reader still holds, where one does; a dead entry met on the way drops every dead one.
    #[cfg(unix)]
    fn live_shard(&self, key: &str) -> Option<Arc<LoadedShard>> {
        let mut live = self.live_map();
        let found = live.get(key)?.upgrade();
        if found.is_none() {
            forget_dead(&mut live);
        }
        found
    }

    /// A racing reader can share its snapshot only if it represents the file we just read.
    #[cfg(unix)]
    fn share_loaded(&self, key: &str, loaded: Arc<LoadedShard>) -> ShardBytes {
        let mut live = self.live_map();
        if let Some(raced) = live.get(key).and_then(Weak::upgrade)
            && raced.matches(loaded.identity(), loaded.bytes.as_ref().len() as u64)
        {
            return raced;
        }
        remember(&mut live, key, &loaded);
        loaded
    }

    /// A rewrite can reuse an identical snapshot once the new inode's bytes have been verified.
    #[cfg(unix)]
    fn share_stored(&self, key: &str, loaded: Arc<LoadedShard>) -> ShardBytes {
        loop {
            let held = self.live_shard(key);
            // Comparing an entire shard must not block readers of unrelated keys.
            let same = held
                .as_ref()
                .is_some_and(|old| old.bytes.as_ref() == loaded.bytes.as_ref());
            let mut live = self.live_map();
            if live
                .get(key)
                .and_then(Weak::upgrade)
                .as_ref()
                .map(Arc::as_ptr)
                != held.as_ref().map(Arc::as_ptr)
            {
                continue;
            }
            if same && let Some(old) = held {
                *old.file_id.lock().unwrap_or_else(PoisonError::into_inner) = loaded.identity();
                return old;
            }
            remember(&mut live, key, &loaded);
            return loaded;
        }
    }

    /// Forget the cached snapshot after a failed open if it is still current.
    #[cfg(unix)]
    fn forget_stale(&self, key: &str, stale: &Arc<LoadedShard>) {
        let mut live = self.live_map();
        if live
            .get(key)
            .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), Arc::as_ptr(stale)))
        {
            live.remove(key);
        }
    }

    #[cfg(not(unix))]
    fn share_loaded(&self, _key: &str, mapped: ShardBytes) -> ShardBytes {
        mapped
    }

    #[cfg(not(unix))]
    fn share_stored(&self, _key: &str, mapped: ShardBytes) -> ShardBytes {
        mapped
    }

    /// Drop `key`'s live entry once its shard file is unlinked, so a later load never serves the deleted shard.
    #[cfg(unix)]
    fn forget_live_key(&self, key: &str) {
        self.live_map().remove(key);
    }

    /// Unlink `name` in `dir`; `true` when the shard file is gone, including where it was already absent.
    #[cfg(unix)]
    fn unlink_shard_file(&self, dir: &OwnedFd, key: &str, name: &CStr) -> bool {
        // SAFETY: `dir` is an open folder and `name` is a NUL-terminated string that outlives the call.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0 {
            self.forget_live_key(key);
            return true;
        }
        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
            self.forget_live_key(key);
            return true;
        }
        false
    }

    #[cfg(not(unix))]
    fn unlink_shard_file(&self, _dir: &OwnedFd, key: &str, _name: &CStr) -> bool {
        let path = self
            .root
            .path()
            .join(SHARDS_DIR)
            .join(format!("{key}{SHARD_SUFFIX}"));
        match std::fs::remove_file(&path) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    }

    fn take_pending_prune(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .pending_prune
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    fn extend_pending_prune(&self, keys: Vec<String>) {
        let mut pending = self
            .pending_prune
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for key in keys {
            if pending.len() >= MAX_PENDING_PRUNE {
                break;
            }
            if !pending.iter().any(|existing| existing == &key) {
                pending.push(key);
            }
        }
    }

    /// Eagerly unlink superseded `evicted` shard keys that no repository's lineage still references, retrying any
    /// deferred keys from earlier failed removals.
    fn prune_superseded(&self, evicted: &[String]) {
        self.prune_superseded_with(evicted, |dir, key, name| {
            self.unlink_shard_file(dir, key, name)
        });
    }

    fn prune_superseded_with<F>(&self, evicted: &[String], mut unlink: F)
    where
        F: FnMut(&OwnedFd, &str, &CStr) -> bool,
    {
        let deferred = self.take_pending_prune();
        if evicted.is_empty() && deferred.is_empty() {
            return;
        }
        let referenced = crate::disk::shard_lineage::all_referenced_shards(&self.root);
        let Some(dir) = self.shards_dir(false) else {
            return;
        };
        let mut candidates = deferred;
        for key in evicted {
            if !candidates.iter().any(|existing| existing == key) {
                candidates.push(key.clone());
            }
        }
        let mut failed = Vec::new();
        for old_key in candidates {
            if referenced.contains(&old_key) {
                continue;
            }
            let Some(name) = shard_name(&old_key) else {
                continue;
            };
            if !unlink(&dir, &old_key, &name) {
                failed.push(old_key);
            }
        }
        if !failed.is_empty() {
            self.extend_pending_prune(failed);
        }
    }

    /// The shards folder's handle, never through a link; made private with its missing parents where `create` asks.
    fn shards_dir(&self, create: bool) -> Option<OwnedFd> {
        let root = self.root.open(create)?;
        sub_dir(&root, SHARDS_DIR, create)
    }

    /// Expire unused shards and abandoned writes before enforcing both LRU caps, never dropping `keep`.
    fn prune(&self, dir: &OwnedFd, keep: &CStr) {
        let Some(_lock) = LineageLock::acquire_exclusive(&self.root) else {
            return;
        };
        let referenced = crate::disk::shard_lineage::all_referenced_shards(&self.root);
        crate::disk::shard_lineage::prune_stale_lineage_tmps(&self.root, STALE_TMP_AGE);
        let now = SystemTime::now();
        let mut entries: Vec<(SystemTime, CString, u64)> = Vec::new();
        for name in list_dir(dir) {
            let Ok(stat) = stat_at(dir, &name) else {
                continue;
            };
            if !is_regular(&stat) {
                continue;
            }
            let mtime = mtime_of(&stat);
            let age = now.duration_since(mtime).unwrap_or_default();
            if name.to_bytes().starts_with(TMP_PREFIX.as_bytes())
                && !name.to_bytes().ends_with(SHARD_SUFFIX.as_bytes())
            {
                if age > STALE_TMP_AGE {
                    // SAFETY: a single entry from the pinned directory, never a path through a link.
                    unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
                }
                continue;
            }
            if !is_shard_name(&name) {
                continue;
            }
            let Some(key) = name
                .to_str()
                .ok()
                .and_then(|n| n.strip_suffix(SHARD_SUFFIX))
            else {
                continue;
            };
            if name.as_c_str() != keep
                && age > self.max_shard_age
                && !referenced.contains(key)
                && self.unlink_shard_file(dir, key, &name)
            {
                continue;
            }
            entries.push((mtime, name, size_of(&stat)));
        }
        let mut count = entries.len();
        let mut total = entries
            .iter()
            .fold(0_u64, |sum, (_, _, len)| sum.saturating_add(*len));
        if count <= self.max_shards && total <= self.max_total_bytes {
            return;
        }
        // Oldest use first; the names break a tie, so the order is the same on every run.
        entries.sort();
        for (_, name, len) in entries {
            if count <= self.max_shards && total <= self.max_total_bytes {
                break;
            }
            if name.as_c_str() == keep {
                continue;
            }
            if let Some(key) = name
                .to_str()
                .ok()
                .and_then(|n| n.strip_suffix(SHARD_SUFFIX))
                && !referenced.contains(key)
                && self.unlink_shard_file(dir, key, &name)
            {
                count -= 1;
                total = total.saturating_sub(len);
            }
        }
    }
}

impl IndexShardStore for DiskShardStore {
    #[cfg(unix)]
    fn create_scratch_file(&self) -> Option<(File, File)> {
        super::safe_fs::scratch_pair(self.shards_dir(true)?)
    }

    fn advise_scratch_dontneed(&self, file: &File) {
        super::safe_fs::advise_scratch_dontneed(file);
    }

    fn load_shard(&self, key: &str) -> Option<ShardBytes> {
        let name = shard_name(key)?;
        let dir = self.shards_dir(false)?;
        #[cfg(unix)]
        let held = self.live_shard(key);
        let Some((file, meta)) = open_shard(&dir, &name) else {
            #[cfg(unix)]
            if let Some(live) = held {
                self.forget_stale(key, &live);
            }
            return None;
        };
        #[cfg(unix)]
        if let Some(live) = held
            && live.matches((meta.dev(), meta.ino()), meta.len())
        {
            return Some(live);
        }
        Some(self.share_loaded(key, read_shard(file, meta)?))
    }

    fn load_shard_prefix(&self, key: &str) -> Option<ShardBytes> {
        let name = shard_name(key)?;
        let dir = self.shards_dir(false)?;
        #[cfg(unix)]
        let held = self.live_shard(key);
        let Some((file, meta)) = open_shard(&dir, &name) else {
            #[cfg(unix)]
            if let Some(live) = held {
                self.forget_stale(key, &live);
            }
            return None;
        };
        #[cfg(unix)]
        if let Some(live) = held
            && live.matches((meta.dev(), meta.ino()), meta.len())
        {
            return Some(live);
        }
        read_shard_prefix(file, meta)
    }

    fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_SHARD_BYTES {
            return None;
        }
        self.store_shard_streaming(key, bytes.len() as u64, &mut |o| std::io::Write::write_all(o, bytes))
    }

    fn store_shard_streaming(&self, key: &str, total_len: u64, write_body: &mut dyn FnMut(&mut dyn std::io::Write) -> std::io::Result<()>) -> Option<ShardBytes> {
        if total_len > MAX_SHARD_BYTES {
            return None;
        }
        let (name, dir) = (shard_name(key)?, self.shards_dir(true)?);
        write_atomic_streaming(&dir, &name, total_len, MAX_SHARD_BYTES, write_body)?;
        self.prune(&dir, &name);
        let deferred = !self.pending_prune.lock().unwrap_or_else(PoisonError::into_inner).is_empty();
        if deferred && let Some(_lock) = LineageLock::acquire_exclusive(&self.root) {
            self.prune_superseded(&[]);
        }
        Some(self.share_stored(key, map_shard(&dir, &name)?))
    }

    fn load_opened_shard(&self, key: &str) -> Option<Arc<ImmutableShard>> {
        self.load_opened_shard_cached(key, ImmutableShard::open)
    }

    fn store_opened_shard(&self, key: &str, bytes: &[u8]) -> Option<Arc<ImmutableShard>> {
        self.store_opened_shard_cached(key, bytes, ImmutableShard::open_fresh)
    }

    fn cache_opened_shard(&self, key: &str, shard: &Arc<ImmutableShard>) {
        self.cache_opened_shard_if(key, shard, |live| shard.backs_bytes(live));
    }

    fn repo_lineage_id(&self, workspace_root: &str) -> Option<String> {
        crate::disk::git_index::repo_id_for_workspace(workspace_root)
    }

    fn record_repo_shard(&self, repo_id: &str, shard_key: &str) {
        let Some(name) = shard_name(shard_key) else {
            return;
        };
        if !is_valid_hex64(repo_id) {
            return;
        }
        let evicted = {
            let Some(_lock) = LineageLock::acquire_repo(&self.root, repo_id) else {
                return;
            };
            // Another repository may have superseded the shard since store_shard.
            let Some(dir) = self.shards_dir(false) else {
                return;
            };
            if !stat_at(&dir, &name).is_ok_and(|stat| is_regular(&stat)) {
                return;
            }
            crate::disk::shard_lineage::record_repo_shard_with_limit(
                &self.root,
                repo_id,
                shard_key,
                self.max_lineage_shards,
            )
        };
        let has_deferred = !self
            .pending_prune
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        if (!evicted.is_empty() || has_deferred)
            && let Some(_lock) = LineageLock::acquire_exclusive(&self.root)
        {
            self.prune_superseded(&evicted);
        }
    }

    fn repo_shards(&self, repo_id: &str) -> Vec<String> {
        crate::disk::shard_lineage::load_repo_shards(&self.root, repo_id)
    }

    fn advise_idle(&self) -> usize {
        self.advise_idle_shards()
    }

    fn content_backing(&self) -> Option<Arc<dyn ContentBacking>> {
        Some(Arc::new(crate::disk::disk_fs::DiskContentBacking))
    }
}

/// Drop every entry of `live` no reader holds any longer.
#[cfg(unix)]
fn forget_dead(live: &mut HashMap<String, Weak<LoadedShard>>) {
    live.retain(|_, weak| weak.strong_count() > 0);
}

/// `mapped` kept weakly under `key`, replacing what was there, and every dead entry dropped.
#[cfg(unix)]
fn remember(live: &mut HashMap<String, Weak<LoadedShard>>, key: &str, mapped: &Arc<LoadedShard>) {
    forget_dead(live);
    live.insert(key.to_owned(), Arc::downgrade(mapped));
}

/// The file name of the shard kept under `key`; none where `key` is not a lowercase 64-digit hex name.
fn shard_name(key: &str) -> Option<CString> {
    if !is_valid_hex64(key) {
        return None;
    }
    CString::new(format!("{key}{SHARD_SUFFIX}")).ok()
}

/// Whether `name` is a shard's file name: a valid key and the suffix, never a temporary file.
fn is_shard_name(name: &CStr) -> bool {
    name.to_str()
        .ok()
        .and_then(|n| n.strip_suffix(SHARD_SUFFIX))
        .is_some_and(is_valid_hex64)
}

#[cfg(unix)]
type Snapshot = Arc<LoadedShard>;
#[cfg(not(unix))]
type Snapshot = ShardBytes;

fn map_shard(dir: &OwnedFd, name: &CStr) -> Option<Snapshot> {
    let (file, meta) = open_shard(dir, name)?;
    read_shard(file, meta)
}

/// The regular file `name` in `dir` of at most [`MAX_SHARD_BYTES`] and not empty, opened without following a link,
/// with its length; its use recorded (debounced to [`MTIME_REFRESH_AGE`]).
fn open_shard(dir: &OwnedFd, name: &CStr) -> Option<(File, Metadata)> {
    let file =
        File::from(open_at(dir.as_raw_fd(), OsStr::new(name.to_str().ok()?), OPEN_FILE).ok()?);
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_SHARD_BYTES {
        return None;
    }
    // The last use, for pruning; debounced to 1h and best effort so a read-only cache still loads.
    let now = SystemTime::now();
    let stale = meta.modified().ok().is_none_or(|m| {
        now.duration_since(m)
            .is_ok_and(|age| age >= MTIME_REFRESH_AGE)
    });
    if stale {
        let _ = file.set_modified(now);
    }
    Some((file, meta))
}

/// Read only the header + `SEC_PATHS`/`SEC_DOCS` prefix of an immutable shard without loading or
/// decompressing search sections. Any truncation or format error is a clean `None`.
#[cfg(unix)]
fn read_shard_prefix(file: File, meta: Metadata) -> Option<ShardBytes> {
    let mut header = [0u8; toshi_code_search::ImmutableShard::HEADER_LEN];
    if meta.len() < header.len() as u64 {
        return None;
    }
    file.read_exact_at(&mut header, 0).ok()?;
    let prefix_end = toshi_code_search::ImmutableShard::prefix_len(&header, meta.len())?;
    let mut bytes = vec![0u8; prefix_end];
    bytes[..header.len()].copy_from_slice(&header);
    if prefix_end > header.len() {
        file.read_exact_at(&mut bytes[header.len()..], header.len() as u64)
            .ok()?;
    }
    Some(Arc::new(bytes))
}

#[cfg(not(unix))]
fn read_shard_prefix(mut file: File, meta: Metadata) -> Option<ShardBytes> {
    use std::io::Read;
    let mut header = [0u8; toshi_code_search::ImmutableShard::HEADER_LEN];
    if meta.len() < header.len() as u64 {
        return None;
    }
    file.read_exact(&mut header).ok()?;
    let prefix_end = toshi_code_search::ImmutableShard::prefix_len(&header, meta.len())?;
    let mut bytes = vec![0u8; prefix_end];
    bytes[..header.len()].copy_from_slice(&header);
    if prefix_end > header.len() {
        file.read_exact(&mut bytes[header.len()..]).ok()?;
    }
    Some(Arc::new(bytes))
}

/// An owned snapshot survives even an external truncate. A short pread is a clean miss.
#[cfg(unix)]
fn read_shard(file: File, meta: Metadata) -> Option<Snapshot> {
    let len = usize::try_from(meta.len()).ok()?;
    let bytes = match MmapShard::map(&file, len) {
        Some(mapping) => ShardBacking::Mmap(mapping),
        None => {
            let mut bytes = vec![0; len];
            file.read_exact_at(&mut bytes, 0).ok()?;
            ShardBacking::Heap(bytes)
        }
    };
    Some(Arc::new(LoadedShard {
        bytes,
        file_id: Mutex::new((meta.dev(), meta.ino())),
        opened: Mutex::default(),
    }))
}

#[cfg(not(unix))]
fn read_shard(file: File, meta: Metadata) -> Option<Snapshot> {
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(MAX_SHARD_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 == meta.len()).then(|| Arc::new(bytes) as ShardBytes)
}

#[cfg(unix)]
enum ShardBacking {
    Mmap(MmapShard),
    Heap(Vec<u8>),
}

#[cfg(unix)]
impl AsRef<[u8]> for ShardBacking {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Mmap(mapping) => mapping.as_ref(),
            Self::Heap(bytes) => bytes,
        }
    }
}

#[cfg(unix)]
struct LoadedShard {
    bytes: ShardBacking,
    file_id: Mutex<(u64, u64)>,
    // The opened shard owns these bytes. A weak link avoids a retention cycle.
    opened: Mutex<Weak<ImmutableShard>>,
}

#[cfg(unix)]
impl LoadedShard {
    fn identity(&self) -> (u64, u64) {
        *self.file_id.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn matches(&self, file_id: (u64, u64), len: u64) -> bool {
        self.identity() == file_id && self.bytes.as_ref().len() as u64 == len
    }
}

#[cfg(unix)]
impl AsRef<[u8]> for LoadedShard {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

#[cfg(test)]
#[path = "shard_store_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "opened_shard_tests.rs"]
mod opened_shard_tests;
