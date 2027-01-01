//! Packed binary content-addressed segments (`<cache>/packs/pack-<gen>-<pid>-<seq>.tshcas`) and
//! generational pack garbage collection for [`super::DiskParseBlobStore`].
//!
//! Each `.tshcas` pack is immutable and self-contained (16-byte header + concatenated LZ4-or-raw
//! binary or legacy JSON payloads + sorted 56-byte index entries + 52-byte SHA-256-authenticated footer), published
//! atomically by `openat(O_CREAT | O_EXCL | O_NOFOLLOW)` + `renameat` through pinned folder FDs.
//! Reads serve directly via `pread` (`FileExt::read_exact_at`) on open read-only pack handles,
//! keeping zero uncompressed blob bodies on the heap and zero `mmap` mappings.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::workspace::parse_cache::shared_blobs::PARSED_BLOB_BINARY_MAGIC;
use crate::workspace::parse_cache::{PARSE_SCHEMA_VERSION, content_hash};

use super::codec::{compress_lz4, crc32_ieee, decompress_lz4_bounded};
use super::{
    CacheRoot, DEFAULT_MAX_PACKS, DEFAULT_MAX_TOTAL_BYTES, MAX_BLOB_BYTES, TMP_PREFIX, fstat_fd,
    is_regular, list_dir, mtime_of, size_of, stat_at, sub_dir, try_lock_file, write_atomic_capped,
};
use crate::disk::{OPEN_FILE, open_at};

pub(super) const PACKS_DIR: &str = "packs";
pub(super) const PACK_PREFIX: &str = "pack-";
pub(super) const PACK_SUFFIX: &str = ".tshcas";
pub(super) const PACK_GC_LOCK: &CStr = c".pack-gc.lock";

pub(super) const DEFAULT_GRACE_WINDOW: Duration = Duration::from_secs(5 * 60);
pub(super) const DEFAULT_FLUSH_BYTES: usize = 8 * 1024 * 1024;
pub(super) const DEFAULT_FLUSH_COUNT: usize = 2_048;
const DEFAULT_COMPACT_SMALL_PACK_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_COMPACT_MIN_SMALL_PACKS: usize = 6;
const MISSING_DIR_TTL: Duration = Duration::from_secs(1);

const MAX_PACK_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PACK_ENTRIES: usize = 65_536;
const RACY_DIR_WINDOW: Duration = Duration::from_millis(50);

const PACK_MAGIC: [u8; 8] = *b"TSHCAS01";
const PACK_VERSION_V1: u32 = 1;
const PACK_VERSION_V2: u32 = 2;
const HEADER_LEN: usize = 16;
const INDEX_ENTRY_LEN: usize = 56;
const FOOTER_LEN: usize = 52;
const MIN_PACK_LEN: u64 = (HEADER_LEN + FOOTER_LEN) as u64;
const FLAG_LZ4: u32 = 1 << 0;
const FLAG_BINARY_BLOB: u32 = 1 << 1;

static PACK_SEQ: AtomicU64 = AtomicU64::new(0);

/// Tunable limits for [`PackStore`].
#[derive(Debug, Clone, Copy)]
pub(super) struct PackConfig {
    pub max_packs: usize,
    pub max_total_bytes: u64,
    pub grace_window: Duration,
    pub flush_bytes: usize,
    pub flush_count: usize,
    pub compact_min_small_packs: usize,
    pub compact_small_pack_bytes: u64,
    pub compact_target_bytes: u64,
}

impl Default for PackConfig {
    fn default() -> Self {
        Self {
            max_packs: DEFAULT_MAX_PACKS,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            grace_window: DEFAULT_GRACE_WINDOW,
            flush_bytes: DEFAULT_FLUSH_BYTES,
            flush_count: DEFAULT_FLUSH_COUNT,
            compact_min_small_packs: DEFAULT_COMPACT_MIN_SMALL_PACKS,
            compact_small_pack_bytes: DEFAULT_COMPACT_SMALL_PACK_BYTES,
            compact_target_bytes: 16 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Default)]
struct PendingState {
    pending: HashMap<[u8; 32], Vec<u8>>,
    pending_bytes: usize,
    flushing: Option<Arc<HashMap<[u8; 32], Vec<u8>>>>,
}

#[derive(Debug, Clone, Copy)]
struct PackLoc {
    pack_id: u32,
    offset: u64,
    stored_len: u32,
    raw_len: u32,
    flags: u8,
    crc32: u32,
}

type PackEntry = ([u8; 32], PackLoc);
type OpenedPack = (String, Arc<File>, Vec<PackEntry>);
type DiskPack = (SystemTime, CString, u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirSig {
    dev: libc::dev_t,
    ino: libc::ino_t,
    mtime: SystemTime,
    ctime: SystemTime,
}

fn dir_stamp(s: &libc::stat) -> DirSig {
    let ctime = UNIX_EPOCH
        + Duration::new(
            u64::try_from(s.st_ctime).unwrap_or(0),
            u32::try_from(s.st_ctime_nsec).unwrap_or(0),
        );
    DirSig {
        dev: s.st_dev,
        ino: s.st_ino,
        mtime: toshi_dirfd::FileStat::from_raw(s).mtime(),
        ctime,
    }
}

#[derive(Debug, Default)]
struct ReaderState {
    next_pack_id: u32,
    packs: HashMap<u32, Arc<File>>,
    by_name: HashMap<String, u32>,
    index: HashMap<[u8; 32], PackLoc>,
    dir_sig: Option<DirSig>,
    missing_packs_root: Option<(Arc<OwnedFd>, DirSig)>,
    missing_dir_until: Option<Instant>,
}

/// Packed binary CAS backend owned by [`super::DiskParseBlobStore`].
#[derive(Debug)]
pub(super) struct PackStore {
    config: PackConfig,
    staging: Mutex<PendingState>,
    flush_lock: Mutex<()>,
    reader: RwLock<ReaderState>,
}

impl PackStore {
    pub(super) fn new(config: PackConfig) -> Self {
        Self {
            config,
            staging: Mutex::default(),
            flush_lock: Mutex::new(()),
            reader: RwLock::default(),
        }
    }

    /// Look up raw blob bytes for `key_hash`: staging -> flushing -> loaded index -> lazy refresh + `pread`.
    pub(super) fn get(&self, root: &CacheRoot, key_hash: [u8; 32]) -> Option<Vec<u8>> {
        {
            let st = self.staging.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(raw) = st
                .pending
                .get(&key_hash)
                .or_else(|| st.flushing.as_ref().and_then(|f| f.get(&key_hash)))
            {
                return Some(raw.clone());
            }
        }
        if let Some((file, loc)) = self.lookup_loaded(key_hash) {
            return read_blob_at(&file, loc);
        }
        self.refresh_packs(root);
        let (file, loc) = self.lookup_loaded(key_hash)?;
        read_blob_at(&file, loc)
    }

    /// Stage `raw` under `key_hash`, auto-flushing if the staging buffer reaches its configured threshold.
    pub(super) fn put(&self, root: &CacheRoot, key_hash: [u8; 32], raw: Vec<u8>) -> bool {
        let should_flush = {
            let mut st = self.staging.lock().unwrap_or_else(PoisonError::into_inner);
            let added = raw.len();
            if let Some(prev) = st.pending.insert(key_hash, raw) {
                st.pending_bytes = st
                    .pending_bytes
                    .saturating_sub(prev.len())
                    .saturating_add(added);
            } else {
                st.pending_bytes = st.pending_bytes.saturating_add(added);
            }
            st.pending_bytes >= self.config.flush_bytes
                || st.pending.len() >= self.config.flush_count
        };
        should_flush && self.flush(root)
    }

    /// Return true only after publishing a pack, including on an automatic flush.
    pub(super) fn flush(&self, root: &CacheRoot) -> bool {
        let _guard = self
            .flush_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let batch = {
            let mut st = self.staging.lock().unwrap_or_else(PoisonError::into_inner);
            if st.pending.is_empty() {
                return false;
            }
            let shared = Arc::new(std::mem::take(&mut st.pending));
            st.pending_bytes = 0;
            st.flushing = Some(Arc::clone(&shared));
            shared
        };
        let published = if let Some(root_fd) = root.open(true)
            && let Some(packs_dir) = sub_dir(&root_fd, PACKS_DIR, true)
            && let Some(keep) = self.write_batch_pack(&packs_dir, &batch)
        {
            self.prune_packs_in(&packs_dir, Some(&keep));
            true
        } else {
            false
        };
        self.staging
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .flushing = None;
        published
    }

    pub(super) fn has_valid_pack(dir: &OwnedFd) -> bool {
        list_dir(dir).iter().any(|name| {
            name.to_str().is_ok_and(|s| {
                is_pack_filename(s)
                    && stat_at(dir, name).is_ok_and(|st| is_regular(&st))
                    && open_and_index_pack(dir, s).is_some_and(|(_, entries)| !entries.is_empty())
            })
        })
    }

    /// Release open pack handles and in-memory index entries; they reload lazily on the next read.
    pub(super) fn clear_reader_cache(&self) {
        let mut rd = self.reader.write().unwrap_or_else(PoisonError::into_inner);
        *rd = ReaderState::default();
    }

    fn lookup_loaded(&self, key_hash: [u8; 32]) -> Option<(Arc<File>, PackLoc)> {
        let rd = self.reader.read().unwrap_or_else(PoisonError::into_inner);
        let loc = *rd.index.get(&key_hash)?;
        Some((Arc::clone(rd.packs.get(&loc.pack_id)?), loc))
    }

    fn write_batch_pack(
        &self,
        packs_dir: &OwnedFd,
        batch: &HashMap<[u8; 32], Vec<u8>>,
    ) -> Option<CString> {
        let (bytes, entries) = encode_pack(batch)?;
        let gen_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let seq = PACK_SEQ.fetch_add(1, Ordering::Relaxed);
        // The name breaks mtime ties, including successive publishes in the same millisecond.
        let name = format!(
            "{PACK_PREFIX}{gen_ms:016x}-{}-{seq:020}{PACK_SUFFIX}",
            std::process::id()
        );
        let c_name = CString::new(name.as_str()).ok()?;
        write_atomic_capped(packs_dir, &c_name, &bytes, MAX_PACK_BYTES)?;
        let file = File::from(open_at(packs_dir.as_raw_fd(), OsStr::new(&name), OPEN_FILE).ok()?);
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        crate::disk::safe_fs::advise_scratch_dontneed(&file);
        self.register_published_pack(name, Arc::new(file), &entries);
        Some(c_name)
    }

    fn register_published_pack(&self, name: String, file: Arc<File>, entries: &[PackEntry]) {
        let mut rd = self.reader.write().unwrap_or_else(PoisonError::into_inner);
        // Never stamp `dir_sig` here: only a full directory scan in `refresh_packs` observes peer packs.
        rd.missing_packs_root = None;
        rd.missing_dir_until = None;
        insert_pack(&mut rd, name, file, entries);
    }

    /// Only a missing root needs a TTL. An existing root can signal a peer's first publish.
    fn open_packs_dir(&self, root: &CacheRoot) -> Option<OwnedFd> {
        let (cached, until) = {
            let rd = self.reader.read().unwrap_or_else(PoisonError::into_inner);
            (rd.missing_packs_root.clone(), rd.missing_dir_until)
        };
        if let Some((root_fd, cached_sig)) = cached {
            if let Some(st) = fstat_fd(&root_fd).filter(|st| st.st_nlink > 0) {
                let cur = dir_stamp(&st);
                if cur == cached_sig
                    && SystemTime::now()
                        .duration_since(cur.mtime)
                        .is_ok_and(|age| age >= RACY_DIR_WINDOW)
                {
                    return None;
                }
                let dir = sub_dir(&root_fd, PACKS_DIR, false);
                if dir.is_none() {
                    let mut rd = self.reader.write().unwrap_or_else(PoisonError::into_inner);
                    if rd.by_name.is_empty() {
                        rd.missing_packs_root = Some((root_fd, cur));
                    }
                }
                return dir;
            }
            self.reader
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .missing_packs_root = None;
        } else if until.is_some_and(|t| t > Instant::now()) {
            return None;
        }
        let Some(root_fd) = root.open(false) else {
            let mut rd = self.reader.write().unwrap_or_else(PoisonError::into_inner);
            if rd.by_name.is_empty() {
                rd.missing_dir_until = Some(Instant::now() + MISSING_DIR_TTL);
            }
            return None;
        };
        let dir = sub_dir(&root_fd, PACKS_DIR, false);
        if dir.is_none() {
            let sig = fstat_fd(&root_fd).as_ref().map(dir_stamp);
            let mut rd = self.reader.write().unwrap_or_else(PoisonError::into_inner);
            rd.missing_dir_until = None;
            if rd.by_name.is_empty() {
                rd.missing_packs_root = sig.map(|sig| (Arc::new(root_fd), sig));
            }
        }
        dir
    }

    /// Incrementally discover newly published packs and drop unlinked ones.
    fn refresh_packs(&self, root: &CacheRoot) {
        let Some(packs_dir) = self.open_packs_dir(root) else {
            return;
        };
        {
            let mut rd = self.reader.write().unwrap_or_else(PoisonError::into_inner);
            rd.missing_packs_root = None;
            rd.missing_dir_until = None;
        }
        let Some(stat) = fstat_fd(&packs_dir) else {
            return;
        };
        let current_sig = dir_stamp(&stat);
        let now = SystemTime::now();
        let mut absent = {
            let rd = self.reader.read().unwrap_or_else(PoisonError::into_inner);
            if rd.dir_sig == Some(current_sig)
                && now
                    .duration_since(current_sig.mtime)
                    .is_ok_and(|age| age >= RACY_DIR_WINDOW)
            {
                return;
            }
            rd.by_name.clone()
        };
        let mut new_packs = Vec::new();
        for name in list_dir(&packs_dir) {
            let Ok(name_str) = name.to_str() else {
                continue;
            };
            if is_pack_filename(name_str)
                && let Ok(st) = stat_at(&packs_dir, &name)
                && is_regular(&st)
            {
                let owned = name_str.to_owned();
                if absent.remove(&owned).is_none() {
                    new_packs.push((mtime_of(&st), owned));
                }
            }
        }
        // Oldest first so newer packs win duplicate keys when merged into `index`.
        new_packs.sort();
        let opened: Vec<_> = new_packs
            .into_iter()
            .filter_map(|(_, name)| {
                open_and_index_pack(&packs_dir, &name).map(|(f, e)| (name, Arc::new(f), e))
            })
            .collect();
        self.finish_refresh(&packs_dir, current_sig, absent, opened);
    }

    fn finish_refresh(
        &self,
        dir: &OwnedFd,
        scanned: DirSig,
        absent: HashMap<String, u32>,
        opened: Vec<OpenedPack>,
    ) {
        let mut rd = self.reader.write().unwrap_or_else(PoisonError::into_inner);
        if fstat_fd(dir).as_ref().map(dir_stamp) != Some(scanned) {
            return;
        }
        // Even a matching timestamp can mask a publish. Retire only pre-scan registrations.
        let mut removed = HashSet::new();
        for (name, id) in absent {
            if rd.by_name.get(&name) == Some(&id) {
                rd.by_name.remove(&name);
                rd.packs.remove(&id);
                removed.insert(id);
            }
        }
        if !removed.is_empty() {
            rd.index.retain(|_, loc| !removed.contains(&loc.pack_id));
        }
        for (name, file, entries) in opened {
            insert_pack(&mut rd, name, file, &entries);
        }
        rd.missing_packs_root = None;
        rd.missing_dir_until = None;
        rd.dir_sig = Some(scanned);
    }

    fn scan_packs(&self, packs_dir: &OwnedFd) -> Vec<DiskPack> {
        let now = SystemTime::now();
        let mut packs = Vec::new();
        for name in list_dir(packs_dir) {
            let (Ok(name_str), Ok(stat)) = (name.to_str(), stat_at(packs_dir, &name)) else {
                continue;
            };
            if !is_regular(&stat) {
                continue;
            }
            if name_str.starts_with(TMP_PREFIX) {
                if now
                    .duration_since(mtime_of(&stat))
                    .is_ok_and(|age| age >= self.config.grace_window)
                {
                    let _ = unlink_in(packs_dir, &name);
                }
            } else if is_pack_filename(name_str) {
                packs.push((mtime_of(&stat), name, size_of(&stat)));
            }
        }
        packs.sort();
        packs
    }

    /// Scan newest first. An intact index alone isn't enough to throw away the last good payload:
    /// verify each covering record lazily, only when a whole older segment would disappear.
    fn prune_redundant(
        &self,
        dir: &OwnedFd,
        packs: &mut Vec<DiskPack>,
        keep: Option<&CStr>,
    ) -> HashSet<CString> {
        let now = SystemTime::now();
        let mut seen: HashMap<[u8; 32], (usize, PackLoc)> = HashMap::new();
        let mut sources: Vec<(CString, File)> = Vec::new();
        let mut overlap = HashSet::new();
        let mut removed = HashSet::new();
        for (mtime, name, _) in packs.iter().rev() {
            let protected = keep == Some(name.as_c_str());
            let Some((file, entries)) =
                name.to_str().ok().and_then(|s| open_and_index_pack(dir, s))
            else {
                if !protected
                    && now
                        .duration_since(*mtime)
                        .is_ok_and(|age| age > self.config.grace_window)
                    && unlink_in(dir, name)
                {
                    removed.insert(name.clone());
                }
                continue;
            };
            if !protected
                && entries.iter().all(|(key, _)| seen.contains_key(key))
                && entries.iter().all(|(key, _)| {
                    let (i, loc) = seen[key];
                    read_blob_at(&sources[i].1, loc).is_some()
                })
                && unlink_in(dir, name)
            {
                removed.insert(name.clone());
                continue;
            }
            let mut shared = HashSet::new();
            for (key, loc) in entries {
                let (i, _) = *seen.entry(key).or_insert((sources.len(), loc));
                if i != sources.len() {
                    shared.insert(i);
                }
            }
            if !shared.is_empty() {
                overlap.insert(name.clone());
                overlap.extend(shared.into_iter().map(|i| sources[i].0.clone()));
            }
            sources.push((name.clone(), file));
        }
        packs.retain(|(_, name, _)| !removed.contains(name));
        self.retire_packs(removed.into_iter().collect());
        overlap
    }

    /// Caller holds the GC flock. Only retire whole, fully verified packs after publication.
    fn compact_packs_in(
        &self,
        dir: &OwnedFd,
        packs: &[DiskPack],
        overlap: &HashSet<CString>,
    ) -> Option<CString> {
        let cfg = self.config;
        let small = packs
            .iter()
            .filter(|(_, _, len)| *len <= cfg.compact_small_pack_bytes)
            .count();
        let merge_small =
            small >= 2 && (small >= cfg.compact_min_small_packs || packs.len() >= cfg.max_packs);
        if !merge_small && overlap.is_empty() {
            return None;
        }
        let mut batch = HashMap::new();
        let mut sources = Vec::new();
        let mut total_entries = 0;
        let mut duplicates = 0;
        // Charge uncompressed lengths before reading, so even highly compressed inputs are bounded.
        let mut remaining = cfg
            .compact_target_bytes
            .min(MAX_PACK_BYTES)
            .checked_sub(MIN_PACK_LEN)?;
        for (_, name, len) in packs {
            let eligible = if merge_small {
                *len <= cfg.compact_small_pack_bytes
            } else {
                overlap.contains(name)
            };
            if !eligible && batch.is_empty() {
                continue;
            }
            let Some((file, entries)) = open_and_index_pack(dir, name.to_str().ok()?) else {
                continue;
            };
            let mut cost = 0_u64;
            let mut shared = 0;
            for (key, loc) in &entries {
                if let Some(old) = batch.get(key) {
                    shared += 1;
                    cost += u64::from(loc.raw_len).saturating_sub(Vec::len(old) as u64);
                } else {
                    cost += u64::from(loc.raw_len) + INDEX_ENTRY_LEN as u64;
                }
            }
            if !eligible
                || cost > remaining
                || batch.len() + entries.len() - shared > MAX_PACK_ENTRIES
            {
                // Republishing an older key must not shadow a newer record left outside the merge.
                for (key, loc) in entries {
                    if batch.contains_key(&key) && read_blob_at(&file, loc).is_some() {
                        batch.remove(&key);
                    }
                }
                continue;
            }
            let Some(records) = entries
                .into_iter()
                .map(|(key, loc)| read_blob_at(&file, loc).map(|raw| (key, raw)))
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            remaining -= cost;
            total_entries += records.len();
            duplicates += shared;
            batch.extend(records);
            sources.push(name);
        }
        if sources.len() < 2 || (!merge_small && duplicates * 4 < total_entries) {
            return None;
        }
        let merged = self.write_batch_pack(dir, &batch)?;
        let removed = sources
            .into_iter()
            .filter(|name| unlink_in(dir, name))
            .cloned()
            .collect();
        self.retire_packs(removed);
        Some(merged)
    }

    // Drop this store's handles promptly; concurrent preads keep their own Arc until completion.
    fn retire_packs(&self, removed: Vec<CString>) {
        if removed.is_empty() {
            return;
        }
        let mut retired = Vec::new();
        let mut rd = self.reader.write().unwrap_or_else(PoisonError::into_inner);
        for name in removed {
            if let Ok(name) = name.to_str()
                && let Some(id) = rd.by_name.remove(name)
                && let Some(file) = rd.packs.remove(&id)
            {
                retired.push(file);
            }
        }
        let ReaderState { index, packs, .. } = &mut *rd;
        index.retain(|_, loc| packs.contains_key(&loc.pack_id));
        drop(rd);
        drop(retired);
    }

    /// Compact and then enforce generational limits under the same non-blocking flock.
    pub(super) fn prune_packs_in(&self, packs_dir: &OwnedFd, keep: Option<&CStr>) {
        let Some(_lock) = try_lock_file(packs_dir, PACK_GC_LOCK) else {
            return;
        };
        let mut packs = self.scan_packs(packs_dir);
        let overlap = self.prune_redundant(packs_dir, &mut packs, keep);
        let merged = self.compact_packs_in(packs_dir, &packs, &overlap);
        if merged.is_some() {
            packs = self.scan_packs(packs_dir);
        }
        let keep = keep
            .filter(|k| packs.iter().any(|(_, name, _)| name.as_c_str() == *k))
            .or(merged.as_deref());
        let now = SystemTime::now();
        let mut count = packs.len();
        let mut total = packs
            .iter()
            .fold(0_u64, |sum, (_, _, sz)| sum.saturating_add(*sz));
        if count <= self.config.max_packs && total <= self.config.max_total_bytes {
            return;
        }
        let mut survivors = Vec::new();
        let mut removed = Vec::new();
        // Pass 1: evict packs outside the reader grace window down to soft caps.
        for (mtime, name, sz) in packs {
            let protected = keep.is_some_and(|k| k == name.as_c_str());
            let in_grace = !self.config.grace_window.is_zero()
                && now
                    .duration_since(mtime)
                    .map_or(true, |age| age < self.config.grace_window);
            if (count > self.config.max_packs || total > self.config.max_total_bytes)
                && !protected
                && !in_grace
                && unlink_in(packs_dir, &name)
            {
                count -= 1;
                total = total.saturating_sub(sz);
                removed.push(name);
                continue;
            }
            survivors.push((name, sz));
        }
        // Pass 2: hard cap (2x soft cap) safety valve so runaway writes cannot exhaust disk.
        let (hard_packs, hard_bytes) = (
            self.config.max_packs.saturating_mul(2),
            self.config.max_total_bytes.saturating_mul(2),
        );
        for (name, sz) in survivors {
            if count <= hard_packs && total <= hard_bytes {
                break;
            }
            if !keep.is_some_and(|k| k == name.as_c_str()) && unlink_in(packs_dir, &name) {
                count -= 1;
                total = total.saturating_sub(sz);
                removed.push(name);
            }
        }
        self.retire_packs(removed);
    }
}

fn unlink_in(dir: &OwnedFd, name: &CStr) -> bool {
    // SAFETY: `dir` is an open directory fd and `name` is a valid NUL-terminated string.
    unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) == 0 }
}

fn insert_pack(rd: &mut ReaderState, name: String, file: Arc<File>, entries: &[PackEntry]) {
    if rd.by_name.contains_key(&name) {
        return;
    }
    let pack_id = loop {
        let id = rd.next_pack_id;
        rd.next_pack_id = rd.next_pack_id.wrapping_add(1);
        if !rd.packs.contains_key(&id) {
            break id;
        }
    };
    rd.packs.insert(pack_id, file);
    rd.by_name.insert(name, pack_id);
    for &(key_hash, mut loc) in entries {
        loc.pack_id = pack_id;
        rd.index.insert(key_hash, loc);
    }
}

pub(super) fn is_pack_filename(name: &str) -> bool {
    name.starts_with(PACK_PREFIX) && name.ends_with(PACK_SUFFIX) && !name.contains('/')
}

fn le_u32(slice: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}
fn le_u64(slice: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn pack_checksum(header: &[u8], index: &[u8], footer_head: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(header.len() + index.len() + footer_head.len());
    buf.extend_from_slice(header);
    buf.extend_from_slice(index);
    buf.extend_from_slice(footer_head);
    content_hash(&buf)
}

/// Encode `batch` into a single self-contained `.tshcas` binary segment.
fn encode_pack(batch: &HashMap<[u8; 32], Vec<u8>>) -> Option<(Vec<u8>, Vec<PackEntry>)> {
    if batch.is_empty() || batch.len() > MAX_PACK_ENTRIES {
        return None;
    }
    let mut keys: Vec<[u8; 32]> = batch.keys().copied().collect();
    keys.sort_unstable();
    let mut out =
        Vec::with_capacity(HEADER_LEN + batch.len() * (INDEX_ENTRY_LEN + 128) + FOOTER_LEN);
    out.extend_from_slice(&PACK_MAGIC);
    out.extend_from_slice(&PACK_VERSION_V2.to_le_bytes());
    out.extend_from_slice(&PARSE_SCHEMA_VERSION.to_le_bytes());
    let mut entries = Vec::with_capacity(keys.len());
    for key_hash in keys {
        let raw = &batch[&key_hash];
        if raw.len() as u64 > MAX_BLOB_BYTES {
            continue;
        }
        let raw_len = u32::try_from(raw.len()).ok()?;
        let compressed = compress_lz4(raw);
        let (payload, mut flags): (&[u8], u32) = if compressed.len() < raw.len() {
            (&compressed, FLAG_LZ4)
        } else {
            (raw.as_slice(), 0)
        };
        if raw.starts_with(PARSED_BLOB_BINARY_MAGIC) {
            flags |= FLAG_BINARY_BLOB;
        }
        let stored_len = u32::try_from(payload.len()).ok()?;
        let offset = u64::try_from(out.len()).ok()?;
        let crc32 = crc32_ieee(payload);
        out.extend_from_slice(payload);
        entries.push((
            key_hash,
            PackLoc {
                pack_id: 0,
                offset,
                stored_len,
                raw_len,
                flags: flags as u8,
                crc32,
            },
        ));
    }
    if entries.is_empty() {
        return None;
    }
    let index_offset = u64::try_from(out.len()).ok()?;
    let index_start = out.len();
    for &(key_hash, loc) in &entries {
        out.extend_from_slice(&key_hash);
        out.extend_from_slice(&loc.offset.to_le_bytes());
        out.extend_from_slice(&loc.stored_len.to_le_bytes());
        out.extend_from_slice(&loc.raw_len.to_le_bytes());
        out.extend_from_slice(&u32::from(loc.flags).to_le_bytes());
        out.extend_from_slice(&loc.crc32.to_le_bytes());
    }
    let index_end = out.len();
    let mut footer_head = [0u8; 20];
    footer_head[0..8].copy_from_slice(&index_offset.to_le_bytes());
    footer_head[8..12].copy_from_slice(&u32::try_from(entries.len()).ok()?.to_le_bytes());
    footer_head[12..20].copy_from_slice(&PACK_MAGIC);
    let checksum = pack_checksum(
        &out[..HEADER_LEN],
        &out[index_start..index_end],
        &footer_head,
    );
    out.extend_from_slice(&footer_head);
    out.extend_from_slice(&checksum);
    (out.len() as u64 <= MAX_PACK_BYTES).then_some((out, entries))
}

/// Open `name` in `packs_dir` without following links, verify header/footer/index integrity, and return its handle + entries.
fn open_and_index_pack(packs_dir: &OwnedFd, name: &str) -> Option<(File, Vec<PackEntry>)> {
    let file = File::from(open_at(packs_dir.as_raw_fd(), OsStr::new(name), OPEN_FILE).ok()?);
    let meta = file.metadata().ok()?;
    let file_len = meta.len();
    if !meta.is_file() || !(MIN_PACK_LEN..=MAX_PACK_BYTES).contains(&file_len) {
        return None;
    }
    let mut header = [0u8; HEADER_LEN];
    file.read_exact_at(&mut header, 0).ok()?;
    let allowed_flags = match le_u32(&header[8..12])? {
        PACK_VERSION_V1 => FLAG_LZ4,
        PACK_VERSION_V2 => FLAG_LZ4 | FLAG_BINARY_BLOB,
        _ => return None,
    };
    if header[0..8] != PACK_MAGIC || le_u32(&header[12..16])? != PARSE_SCHEMA_VERSION {
        return None;
    }
    let footer_offset = file_len.checked_sub(FOOTER_LEN as u64)?;
    let mut footer = [0u8; FOOTER_LEN];
    file.read_exact_at(&mut footer, footer_offset).ok()?;
    if footer[12..20] != PACK_MAGIC {
        return None;
    }
    let index_offset = le_u64(&footer[0..8])?;
    let entry_count = le_u32(&footer[8..12])? as usize;
    if (entry_count == 0 && index_offset != HEADER_LEN as u64)
        || entry_count > MAX_PACK_ENTRIES
        || index_offset < HEADER_LEN as u64
    {
        return None;
    }
    let index_bytes = (entry_count as u64).checked_mul(INDEX_ENTRY_LEN as u64)?;
    if index_offset.checked_add(index_bytes)? != footer_offset {
        return None;
    }
    let mut index_buf = vec![0u8; usize::try_from(index_bytes).ok()?];
    file.read_exact_at(&mut index_buf, index_offset).ok()?;
    if pack_checksum(&header, &index_buf, &footer[0..20]) != footer[20..52] {
        return None;
    }
    let mut entries = Vec::with_capacity(entry_count);
    let mut prev_key: Option<[u8; 32]> = None;
    for chunk in index_buf.as_chunks::<INDEX_ENTRY_LEN>().0 {
        let key_hash: [u8; 32] = chunk[0..32].try_into().ok()?;
        if prev_key.is_some_and(|prev| key_hash <= prev) {
            return None;
        }
        prev_key = Some(key_hash);
        let (offset, stored_len, raw_len, flags, crc32) = (
            le_u64(&chunk[32..40])?,
            le_u32(&chunk[40..44])?,
            le_u32(&chunk[44..48])?,
            le_u32(&chunk[48..52])?,
            le_u32(&chunk[52..56])?,
        );
        if (flags & !allowed_flags) != 0
            || u64::from(raw_len) > MAX_BLOB_BYTES
            || u64::from(stored_len) > MAX_BLOB_BYTES
            || offset < HEADER_LEN as u64
            || offset.checked_add(u64::from(stored_len))? > index_offset
            || ((flags & FLAG_LZ4) == 0 && stored_len != raw_len)
        {
            return None;
        }
        entries.push((
            key_hash,
            PackLoc {
                pack_id: 0,
                offset,
                stored_len,
                raw_len,
                flags: flags as u8,
                crc32,
            },
        ));
    }
    Some((file, entries))
}

/// Read, CRC-verify, and decompress one blob payload via `pread` (`read_exact_at`).
fn read_blob_at(file: &File, loc: PackLoc) -> Option<Vec<u8>> {
    if u64::from(loc.raw_len) > MAX_BLOB_BYTES || u64::from(loc.stored_len) > MAX_BLOB_BYTES {
        return None;
    }
    let mut stored = vec![0u8; loc.stored_len as usize];
    file.read_exact_at(&mut stored, loc.offset).ok()?;
    if crc32_ieee(&stored) != loc.crc32 {
        return None;
    }
    if u32::from(loc.flags) & FLAG_LZ4 != 0 {
        decompress_lz4_bounded(&stored, loc.raw_len as usize)
    } else {
        (stored.len() == loc.raw_len as usize).then_some(stored)
    }
}

#[cfg(test)]
#[path = "parse_cache_pack_tests.rs"]
mod tests;
