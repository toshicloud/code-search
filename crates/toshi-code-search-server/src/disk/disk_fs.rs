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
    git_index: Option<GitIndexSnapshot>,
    /// Cache root for persisting newly discovered `(git_blob_oid, size) -> content_sha256` mappings lazily.
    cache_root: Option<CacheRoot>,
    /// In-memory `(oid, size) -> sha256` side-table, flushed lazily on drop only when dirty.
    oid_map: Mutex<OidShaMap>,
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
        if let (Some(idx), Some(root)) = (&self.git_index, &self.cache_root) {
            self.oid_map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .flush(root, &idx.repo_id);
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
            oid_map: Mutex::new(OidShaMap::default()),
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
            _ => OidShaMap::default(),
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

    /// `real` as the index names it: below the root under the root's own name, elsewhere as it is.
    fn named(&self, real: &Path) -> String {
        match real.strip_prefix(&self.real_root) {
            Ok(rest) if rest.as_os_str().is_empty() => self.root.clone(),
            Ok(rest) => format!("{}/{}", self.root, rest.to_string_lossy()),
            Err(_) => real.to_string_lossy().into_owned(),
        }
    }

    /// Walk `path` down from `self.pinned` via `O_NOFOLLOW` folders and return `(rel, parent_dir, leaf_name)`.
    fn walk_pinned_parent<'a>(
        &self,
        path: &'a str,
    ) -> Result<(String, Option<OwnedFd>, &'a OsStr), FsError> {
        let refused = |why: &str| FsError::new(FsErrorKind::PolicyDenied, format!("{path}: {why}"));
        let rest = path
            .strip_prefix(self.root.as_str())
            .filter(|rest| rest.starts_with('/') && !rest.contains('\0'))
            .ok_or_else(|| refused("not a plain path below the workspace"))?;
        let rel = rest.trim_start_matches('/');
        let mut parts = Vec::new();
        for part in Path::new(rel).components() {
            let std::path::Component::Normal(part) = part else {
                return Err(refused("not a plain path below the workspace"));
            };
            parts.push(part);
        }
        let Some((name, folders)) = parts.split_last() else {
            return Err(refused("not a regular file"));
        };
        let mut folder: Option<OwnedFd> = None;
        for part in folders {
            let at = folder.as_ref().unwrap_or(&self.pinned).as_raw_fd();
            folder = Some(
                open_at(at, part, OPEN_FOLDER).map_err(|error| pinned_open_error(path, &error))?,
            );
        }
        Ok((rel.to_owned(), folder, *name))
    }

    /// `lstat` `path` relative to `self.pinned` without following symlinks and without opening the file.
    fn lstat_pinned(&self, path: &str) -> Result<PinnedStat, FsError> {
        if path.trim_end_matches('/') == self.root {
            let st = fstat_fd(&self.pinned).map_err(|error| disk_error(path, &error))?;
            return Ok(PinnedStat::Entry(String::new(), st));
        }
        let (rel, folder, raw_name) = self.walk_pinned_parent(path)?;
        let name = CString::new(raw_name.as_encoded_bytes()).expect("the pinned walk rejects NUL");
        let at = folder.as_ref().unwrap_or(&self.pinned);
        let st = crate::disk::git_index::fstatat_nofollow(at, &name)
            .map_err(|error| disk_error(path, &error))?;
        if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
            // Report an absolute link's spelling, never resolve it. A relative, ambiguous or self link
            // gets a non-absolute marker so the walk always records it as escaped.
            let target = at
                .try_clone()
                .ok()
                .and_then(|fd| {
                    toshi_dirfd::readlink_at(&toshi_dirfd::DirFd::from_owned_fd(fd), raw_name).ok()
                })
                .filter(|p| p.as_os_str().as_encoded_bytes().len() < libc::PATH_MAX as usize)
                .and_then(|p| p.into_os_string().into_string().ok())
                .filter(|s| {
                    s.starts_with('/')
                        && !s.split('/').any(|p| p == "..")
                        && Path::new(s) != Path::new(path)
                })
                .unwrap_or_default();
            return Ok(PinnedStat::Link(target));
        }
        Ok(PinnedStat::Entry(rel, st))
    }

    /// Whether a folder, not a link to one, is at `path`; no file is opened.
    pub(crate) fn is_folder(&self, path: &str) -> bool {
        matches!(self.lstat_pinned(path), Ok(PinnedStat::Entry(_, st))
            if st.st_mode & libc::S_IFMT == libc::S_IFDIR)
    }

    /// Open the regular file at `path` by walking down from `self.pinned` one component at a time with `O_NOFOLLOW`,
    /// refusing symlinks, escapes, and non-regular files (such as FIFOs or directories), returning both the handle
    /// and its `fstat` metadata.
    fn open_pinned_file_with_stat(
        &self,
        path: &str,
    ) -> Result<(std::fs::File, libc::stat), FsError> {
        let refused = |why: &str| FsError::new(FsErrorKind::PolicyDenied, format!("{path}: {why}"));
        let (_, folder, name) = self.walk_pinned_parent(path)?;
        let at = folder.as_ref().unwrap_or(&self.pinned).as_raw_fd();
        let fd = open_at(at, name, OPEN_FILE).map_err(|error| pinned_open_error(path, &error))?;
        let file = std::fs::File::from(fd);
        let st = fstat_fd(&file).map_err(|error| disk_error(path, &error))?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(refused("not a regular file"));
        }
        Ok((file, st))
    }

    /// Record `(oid, size) -> sha_hex` only when:
    /// 1) `fstat` before and after reading report the exact same stat identity (dev, ino, size, mtime, ctime),
    /// 2) that identity passes `.git/index`'s stat-clean + racy-git check, AND
    /// 3) the raw working-tree `bytes` hash directly to the indexed Git blob OID (never caching smudged output).
    fn record_clean_oid_with_stat(
        &self,
        path: &str,
        st_after: &libc::stat,
        bytes: &[u8],
        sha_hex: &str,
    ) {
        let Some(idx) = &self.git_index else { return };
        let Some(rel) = path
            .strip_prefix(self.root.as_str())
            .and_then(|r| r.strip_prefix('/'))
        else {
            return;
        };
        if let Some((oid_hex, clean_size)) = idx.clean_oid(rel, st_after)
            && clean_size == bytes.len() as u64
            && git_blob_oid_matches(bytes, oid_hex)
        {
            self.oid_map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(oid_hex, clean_size, sha_hex);
        }
    }

    fn read_with_now(&self, path: &str, now_ns: Option<i128>) -> Result<Contents, FsError> {
        let (file, st_before) = self.open_pinned_file_with_stat(path)?;
        let mut bytes = Vec::new();
        (&file)
            .take(DEFAULT_MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| disk_error(path, &error))?;
        let digest = if bytes.len() <= DEFAULT_MAX_FILE_BYTES {
            let sha_bytes = content_hash(&bytes);
            let sha_hex = hex_encode_32(&sha_bytes);
            if let Some(st_after) = fstat_file(&file)
                && same_stat_identity(&st_before, &st_after)
            {
                self.record_clean_oid_with_stat(path, &st_after, &bytes, &sha_hex);
                if let Some(now_ns) = now_ns {
                    record_stat_digest_at(&st_after, bytes.len() as u64, sha_bytes, now_ns);
                }
            }
            format!("sha256:{sha_hex}")
        } else {
            String::new()
        };
        Ok(Contents {
            bytes,
            digest,
            media_type: String::new(),
        })
    }

    fn scan_one_raw(
        &self,
        idx: usize,
        path: &str,
        max_bytes: usize,
        predicate: &(dyn Fn(usize, &[u8]) -> bool + Sync),
        scratch: &mut Vec<u8>,
        now_ns: Option<i128>,
    ) -> Result<Option<Vec<u8>>, FsError> {
        let (file, st_before) = self.open_pinned_file_with_stat(path)?;
        let limit = max_bytes.min(DEFAULT_MAX_FILE_BYTES);
        let st_size = u64::try_from(st_before.st_size).unwrap_or(u64::MAX);
        if st_size > limit as u64 {
            return Ok(None);
        }
        scratch.clear();
        let want = (st_size as usize).min(limit);
        if scratch.capacity() < want {
            scratch.reserve(want - scratch.len());
        }
        (&file)
            .take(limit as u64 + 1)
            .read_to_end(scratch)
            .map_err(|error| disk_error(path, &error))?;
        if scratch.len() > limit {
            return Ok(None);
        }
        if !predicate(idx, scratch) {
            return Ok(None);
        }
        if (self.git_index.is_some()
            || now_ns.is_some_and(|now| stat_is_past_racy_window(&st_before, now)))
            && let Some(st_after) = fstat_file(&file)
            && same_stat_identity(&st_before, &st_after)
        {
            #[cfg(test)]
            self.scan_raw_hashes.fetch_add(1, Ordering::Relaxed);
            let sha_bytes = content_hash(scratch);
            if self.git_index.is_some() {
                let sha_hex = hex_encode_32(&sha_bytes);
                self.record_clean_oid_with_stat(path, &st_after, scratch, &sha_hex);
            }
            if let Some(now_ns) = now_ns {
                record_stat_digest_at(&st_after, scratch.len() as u64, sha_bytes, now_ns);
            }
        }
        Ok(Some(scratch.clone()))
    }

    fn verify_one_digest_at(
        &self,
        path: &str,
        expected: &str,
        now_ns: Option<i128>,
    ) -> DigestStatus {
        let (rel, st) = match self.lstat_pinned(path) {
            Ok(PinnedStat::Entry(rel, st)) => (rel, st),
            Ok(PinnedStat::Link(_)) => return DigestStatus::Denied,
            Err(error) if is_not_found(&error) => return DigestStatus::Missing,
            Err(error) if is_denied(&error) => return DigestStatus::Denied,
            Err(_) => return DigestStatus::Drifted,
        };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return DigestStatus::Denied;
        }
        let within_limit =
            u64::try_from(st.st_size).is_ok_and(|n| n <= DEFAULT_MAX_FILE_BYTES as u64);
        if within_limit && let Some((expected_hex, expected_bytes)) = parse_sha256_hex(expected) {
            // Tier 1: `.git/index` + `oid_map` (zero-read for stat-clean tracked files).
            if let Some(idx) = &self.git_index
                && let Some((oid_hex, clean_size)) = idx.clean_oid(&rel, &st)
                && self
                    .oid_map
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .lookup(oid_hex, clean_size)
                    == Some(expected_hex)
            {
                #[cfg(test)]
                self.verify_oid_hits.fetch_add(1, Ordering::Relaxed);
                return DigestStatus::Same;
            }
            // Tier 2: process-local racy-safe stat-digest cache (zero-read for files older than 2s).
            if let Some(now_ns) = now_ns
                && lookup_stat_digest_at(&st, now_ns) == Some(expected_bytes)
            {
                #[cfg(test)]
                self.verify_stat_cache_hits.fetch_add(1, Ordering::Relaxed);
                return DigestStatus::Same;
            }
        }
        #[cfg(test)]
        self.verify_fallback_reads.fetch_add(1, Ordering::Relaxed);
        match self.read_with_now(path, now_ns) {
            Ok(contents) => {
                if expected.is_empty() {
                    return DigestStatus::Drifted;
                }
                let actual = if contents.digest.is_empty() {
                    toshi_code_search::sha256::sha256_prefixed(&contents.bytes)
                } else {
                    contents.digest
                };
                if actual == expected {
                    DigestStatus::Same
                } else {
                    DigestStatus::Drifted
                }
            }
            Err(error) if is_not_found(&error) => DigestStatus::Missing,
            Err(error) if is_denied(&error) => DigestStatus::Denied,
            Err(_) => DigestStatus::Drifted,
        }
    }
}

enum PinnedStat {
    Entry(String, libc::stat),
    Link(String),
}

fn fstat_fd(file: &impl AsRawFd) -> io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `file` is an open descriptor and `st` is valid out memory.
    if unsafe { libc::fstat(file.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded.
    Ok(unsafe { st.assume_init() })
}

fn fstat_file(file: &std::fs::File) -> Option<libc::stat> {
    fstat_fd(file).ok()
}

fn same_stat_identity(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_dev == b.st_dev
        && a.st_ino == b.st_ino
        && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_mtime_nsec == b.st_mtime_nsec
        && a.st_ctime == b.st_ctime
        && a.st_ctime_nsec == b.st_ctime_nsec
}

/// `error` on `path` as the tool's `Fs` reports it: a missing path is not found, a refused one denied.
fn disk_error(path: &str, error: &io::Error) -> FsError {
    let message = format!("{path}: {error}");
    match error.kind() {
        io::ErrorKind::NotFound => FsError::new(FsErrorKind::NotFound, message),
        io::ErrorKind::PermissionDenied => FsError::new(FsErrorKind::PolicyDenied, message),
        _ => FsError::internal(message),
    }
}

fn pinned_open_error(path: &str, error: &io::Error) -> FsError {
    match error.raw_os_error() {
        Some(libc::ELOOP | libc::EMLINK | libc::ENOTDIR) => FsError::new(
            FsErrorKind::PolicyDenied,
            format!("{path}: leads through a link or a file"),
        ),
        _ => disk_error(path, error),
    }
}

struct Directory(*mut libc::DIR);

impl Drop for Directory {
    fn drop(&mut self) {
        // SAFETY: fdopendir succeeded, and this is the stream's only owner.
        unsafe { libc::closedir(self.0) };
    }
}

impl Directory {
    fn open(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: a freshly opened directory, transferred to the stream only on success.
        let stream = unsafe { libc::fdopendir(fd.as_raw_fd()) };
        if stream.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _ = fd.into_raw_fd();
        Ok(Self(stream))
    }

    // Distinguish end-of-directory from an error on platforms with an errno accessor.
    fn clear_errno() -> bool {
        #[cfg(target_os = "linux")]
        // SAFETY: the pointer names the calling thread's errno.
        unsafe {
            *libc::__errno_location() = 0
        };
        #[cfg(target_os = "android")]
        // SAFETY: the pointer names the calling thread's errno.
        unsafe {
            *libc::__errno() = 0
        };
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        // SAFETY: the pointer names the calling thread's errno.
        unsafe {
            *libc::__error() = 0
        };
        cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        ))
    }

    fn next(&mut self) -> io::Result<Option<(&CStr, u8)>> {
        let cleared = Self::clear_errno();
        // SAFETY: the mutable borrow excludes any other use of this open stream.
        let entry = unsafe { libc::readdir(self.0) };
        if entry.is_null() {
            if cleared {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(0) {
                    return Err(error);
                }
            }
            return Ok(None);
        }
        // SAFETY: readdir supplies a NUL-terminated name valid until the next call on this stream.
        // Access the fields by pointer since the record need not fill a whole libc::dirent.
        Ok(Some(unsafe {
            (
                CStr::from_ptr((&raw const (*entry).d_name).cast()),
                (*entry).d_type,
            )
        }))
    }

    fn is_dir(dir_fd: libc::c_int, name: &CStr, kind: u8) -> bool {
        match kind {
            libc::DT_DIR => true,
            libc::DT_REG | libc::DT_LNK => false,
            _ => {
                let mut st = MaybeUninit::<libc::stat>::uninit();
                // SAFETY: the open stream owns dir_fd, name is NUL-terminated, and st is writable.
                unsafe {
                    libc::fstatat(
                        dir_fd,
                        name.as_ptr(),
                        st.as_mut_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    ) == 0
                        && st.assume_init().st_mode & libc::S_IFMT == libc::S_IFDIR
                }
            }
        }
    }
}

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

impl Fs for DiskFs {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        let (rel, st) = match self.lstat_pinned(path) {
            Ok(PinnedStat::Entry(rel, st)) => (rel, st),
            Ok(PinnedStat::Link(target)) => {
                return Ok(Some(Stat {
                    path: target,
                    dir: false,
                    size: 0,
                    digest: String::new(),
                }));
            }
            Err(error) if is_not_found(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        let named = self.named(&self.real_root.join(&rel));
        if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
            return Ok(Some(Stat {
                path: named,
                dir: true,
                size: 0,
                digest: String::new(),
            }));
        }
        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Ok(None);
        }
        let mut size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
        let mut digest = String::new();
        if named == path && size <= DEFAULT_MAX_FILE_BYTES as u64 {
            // Zero-read fast path: stat-clean tracked file hitting `(git_blob_oid, size) -> sha256`.
            if let Some(idx) = &self.git_index
                && let Some((oid_hex, clean_size)) = idx.clean_oid(&rel, &st)
                && let Some(sha_hex) = self
                    .oid_map
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .lookup(oid_hex, clean_size)
                    .map(str::to_owned)
            {
                return Ok(Some(Stat {
                    path: named,
                    dir: false,
                    size: clean_size,
                    digest: format!("sha256:{sha_hex}"),
                }));
            }
            // Tier 2: process-local racy-safe stat-digest cache (zero-read for files older than 2s).
            let now_ns = now_unix_nanos();
            if let Some(now_ns) = now_ns
                && let Some(sha_bytes) = lookup_stat_digest_at(&st, now_ns)
            {
                return Ok(Some(Stat {
                    path: named,
                    dir: false,
                    size,
                    digest: format!("sha256:{}", hex_encode_32(&sha_bytes)),
                }));
            }
            if !self.skip_cold_stat_digest {
                match self.open_pinned_file_with_stat(path) {
                    Ok((file, st_before)) => {
                        if u64::try_from(st_before.st_size)
                            .is_ok_and(|n| n <= DEFAULT_MAX_FILE_BYTES as u64)
                        {
                            let mut bytes = Vec::with_capacity(size as usize);
                            if (&file)
                                .take(DEFAULT_MAX_FILE_BYTES as u64 + 1)
                                .read_to_end(&mut bytes)
                                .is_ok()
                            {
                                size = bytes.len() as u64;
                                if bytes.len() <= DEFAULT_MAX_FILE_BYTES {
                                    let sha_bytes = content_hash(&bytes);
                                    let sha_hex = hex_encode_32(&sha_bytes);
                                    if let Some(st_after) = fstat_file(&file)
                                        && same_stat_identity(&st_before, &st_after)
                                    {
                                        self.record_clean_oid_with_stat(
                                            path, &st_after, &bytes, &sha_hex,
                                        );
                                        if let Some(now_ns) = now_ns {
                                            record_stat_digest_at(
                                                &st_after,
                                                bytes.len() as u64,
                                                sha_bytes,
                                                now_ns,
                                            );
                                        }
                                    }
                                    digest = format!("sha256:{sha_hex}");
                                }
                            }
                        }
                    }
                    Err(error) if is_not_found(&error) => return Ok(None),
                    Err(_) => {}
                }
            }
        }
        Ok(Some(Stat {
            path: named,
            dir: false,
            size,
            digest,
        }))
    }

    /// The file at `path`, a name below the root, opened down from the pinned root one part at a time, so no part
    /// is resolved by name again and a part swapped for a link meanwhile reaches nothing: each folder and the file
    /// are opened without following a link, and the file is read only where the handle opened is a regular file.
    fn read(&self, path: &str) -> Result<Contents, FsError> {
        self.read_with_now(path, now_unix_nanos())
    }

    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        let (rel, folder, name) = if path.trim_end_matches('/') == self.root {
            (String::new(), None, OsStr::new("."))
        } else {
            self.walk_pinned_parent(path)?
        };
        let at = folder.as_ref().unwrap_or(&self.pinned).as_raw_fd();
        let fd = open_at(at, name, OPEN_FOLDER).map_err(|error| pinned_open_error(path, &error))?;
        let dir_fd = fd.as_raw_fd();
        let mut stream = Directory::open(fd).map_err(|error| disk_error(path, &error))?;
        let parent = self.real_root.join(rel);
        let mut entries = Vec::new();
        while let Some((name, kind)) = stream.next().map_err(|error| disk_error(path, &error))? {
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let dir = Directory::is_dir(dir_fd, name, kind);
            let named = self.named(&parent.join(name.to_string_lossy().as_ref()));
            entries.push(Stat {
                path: named,
                dir,
                size: 0,
                digest: String::new(),
            });
        }
        Ok(entries)
    }

    fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
        par_map_with(self.pool_priority, paths, |p| self.list(p))
    }

    fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
        par_map_with(self.pool_priority, paths, |p| self.stat(p))
    }

    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        par_map_with(self.pool_priority, paths, |p| self.read(p))
    }

    fn scan_raw_batch(
        &self,
        paths: &[&str],
        max_bytes: usize,
        predicate: &(dyn Fn(usize, &[u8]) -> bool + Sync),
    ) -> Vec<Result<Option<Vec<u8>>, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let now_ns = now_unix_nanos();
        let initial_cap = max_bytes.saturating_add(1).min(64 * 1024);
        par_map_indexed_with_state(
            self.pool_priority,
            paths,
            || Vec::with_capacity(initial_cap),
            |idx, &path, scratch| {
                let res = self.scan_one_raw(idx, path, max_bytes, predicate, scratch, now_ns);
                if scratch.capacity() > 256 * 1024 {
                    *scratch = Vec::with_capacity(initial_cap);
                }
                res
            },
        )
    }

    fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
        if checks.is_empty() {
            return Vec::new();
        }
        let now_ns = now_unix_nanos();
        par_map_slice_with(self.pool_priority, checks, |&(path, expected)| {
            self.verify_one_digest_at(path, expected, now_ns)
        })
    }

    fn write(&self, path: &str, _bytes: &[u8], _if_digest: &str) -> Result<String, FsError> {
        Err(FsError::internal(format!(
            "{path}: the pre-warm walk is read-only"
        )))
    }

    fn delete(&self, path: &str, _if_digest: &str) -> Result<(), FsError> {
        Err(FsError::internal(format!(
            "{path}: the pre-warm walk is read-only"
        )))
    }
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
        if let Ok(meta) = std::fs::metadata(workspace_root)
            && meta.is_dir()
            && meta.dev() == dev
            && meta.ino() == ino
            && fstat_fd(&*fd).is_ok_and(|st| st.st_nlink > 0)
        {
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
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::workspace::FsError;
    use crate::workspace::code_search::WorkspaceCodeSearch;
    use crate::workspace::pack::fs::{
        Contents, Fs, Stat, is_denied as fs_denied, is_not_found as fs_not_found,
    };
    use crate::workspace::parse_cache::{ParseBlobStore, content_hash_hex};
    use crate::workspace::shard_store::IndexShardStore;

    use super::*;
    use crate::disk::parse_cache::DiskParseBlobStore;
    use crate::disk::shard_store::{DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES, DiskShardStore};

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("toshi-disk-fs-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).expect("a temporary folder");
            Folder(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_disk_walk_names_paths_under_the_root_and_writes_nothing() {
        let folder = Folder::new();
        std::fs::create_dir_all(folder.0.join("src")).expect("a source folder");
        let body = "pub fn prewarmed_marker() {}\n";
        std::fs::write(folder.0.join("src/lib.rs"), body).expect("a source file");
        let root = folder.0.to_string_lossy().into_owned();
        let disk = DiskFs::new(&root).expect("the root exists");
        let file = format!("{root}/src/lib.rs");
        let expected_digest = format!("sha256:{}", content_hash_hex(body.as_bytes()));
        let stat = disk
            .stat(&file)
            .expect("a stat")
            .expect("the file is there");
        assert_eq!(
            (stat.path.as_str(), stat.dir, stat.digest.as_str()),
            (file.as_str(), false, expected_digest.as_str())
        );
        let read = disk.read(&file).expect("readable");
        assert_eq!(read.digest, expected_digest);
        assert!(
            disk.stat(&format!("{root}/missing.rs"))
                .expect("a stat")
                .is_none()
        );
        assert!(
            disk.list(&root)
                .expect("a listing")
                .iter()
                .any(|entry| entry.dir && entry.path.ends_with("/src"))
        );
        assert!(fs_not_found(
            &disk
                .read(&format!("{root}/missing.rs"))
                .expect_err("nothing to read")
        ));
        assert!(disk.write(&file, b"x", "").is_err() && disk.delete(&file, "").is_err());
        let mut built = WorkspaceCodeSearch::new(&root).expect("an index");
        let stats = built.index_workspace(&disk, None).expect("the walk");
        assert_eq!(stats.indexed, 1);
        assert_eq!(std::fs::read_to_string(&file).expect("still there"), body);
    }

    #[test]
    fn cold_stat_skips_only_fallback_digest_and_read_populates_clean_oid() {
        let repo = Folder::new();
        let outside = Folder::new();
        let body = b"fn cold_stat() {}\n";
        let file = repo.0.join("lib.rs");
        std::fs::write(&file, body).unwrap();
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        std::fs::File::open(&file)
            .unwrap()
            .set_modified(past)
            .unwrap();
        for args in [["init", "-q"], ["add", "lib.rs"]] {
            assert!(
                std::process::Command::new("git")
                    .current_dir(&repo.0)
                    .env("HOME", &outside.0)
                    .env("XDG_CONFIG_HOME", &outside.0)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let target = outside.0.join("outside.rs");
        std::fs::write(&target, body).unwrap();
        std::os::unix::fs::symlink(&target, repo.0.join("link.rs")).unwrap();
        let root = repo.0.to_str().unwrap();
        let path = file.to_str().unwrap();
        let disk = DiskFs::new(root).unwrap().with_skip_cold_stat_digest(true);
        assert!(disk.stat(root).unwrap().unwrap().dir);
        let link = disk.stat(&format!("{root}/link.rs")).unwrap().unwrap();
        assert_eq!(Path::new(&link.path), target.canonicalize().unwrap());
        assert!(link.digest.is_empty());
        assert!(disk.read(&format!("{root}/link.rs")).is_err());
        let cold = disk.stat(path).unwrap().unwrap();
        assert_eq!(cold.path, path);
        assert!(!cold.dir && cold.digest.is_empty());
        assert_eq!(cold.size, body.len() as u64);
        let expected = format!("sha256:{}", content_hash_hex(body));
        assert_eq!(disk.read(path).unwrap().digest, expected);
        assert_eq!(
            disk.stat(path).unwrap().unwrap().digest,
            expected,
            "clean oid hit"
        );
    }

    #[test]
    fn a_pipe_is_never_stated_as_present_nor_read_and_never_blocks_the_walk() {
        let folder = Folder::new();
        std::fs::write(folder.0.join("lib.rs"), "fn needle() {}\n").expect("a source file");
        let pipe = folder.0.join("pipe.rs");
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .expect("mkfifo runs");
        assert!(made.success(), "a FIFO is made");
        let root = folder.0.to_string_lossy().into_owned();
        let disk = DiskFs::new(&root).expect("the root exists");
        let at = format!("{root}/pipe.rs");
        assert!(
            disk.stat(&at).expect("a stat").is_none(),
            "a FIFO is not there for the walk"
        );
        let refused = disk.read(&at).expect_err("a FIFO is never opened");
        assert!(fs_denied(&refused), "{refused:?}");
        let mut built = WorkspaceCodeSearch::new(&root).expect("an index");
        let stats = built.index_workspace(&disk, None).expect("the walk ends");
        assert_eq!(stats.indexed, 1);
    }

    #[test]
    fn a_read_follows_no_link_out_of_the_root() {
        let (folder, outside) = (Folder::new(), Folder::new());
        std::fs::write(outside.0.join("secret.rs"), "fn outside_secret() {}\n")
            .expect("an outside file");
        std::os::unix::fs::symlink(outside.0.join("secret.rs"), folder.0.join("leak.rs"))
            .expect("a file link");
        std::os::unix::fs::symlink(&outside.0, folder.0.join("away")).expect("a folder link");
        let root = folder.0.to_string_lossy().into_owned();
        let disk = DiskFs::new(&root).expect("the root exists");
        let outside_name = outside
            .0
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let elsewhere = outside.0.join("secret.rs").to_string_lossy().into_owned();
        let through = [
            format!("{root}/leak.rs"),
            format!("{root}/away/secret.rs"),
            elsewhere,
        ];
        for at in through
            .iter()
            .chain([&format!("{root}/../{outside_name}/secret.rs")])
        {
            let refused = disk.read(at).expect_err("never read");
            assert!(fs_denied(&refused), "{at}: {refused:?}");
        }
        // A link's stat reports its resolved target with an empty digest (never hashed across a symlink).
        let leak_stat = disk
            .stat(&format!("{root}/leak.rs"))
            .expect("stat ok")
            .expect("link target exists");
        assert!(
            leak_stat.digest.is_empty(),
            "symlinks must never populate stat digests"
        );
        std::fs::create_dir_all(folder.0.join("src")).expect("a source folder");
        std::fs::write(folder.0.join("src/lib.rs"), "fn inside() {}\n").expect("a source file");
        std::os::unix::fs::symlink(folder.0.join("src"), folder.0.join("inner"))
            .expect("an inner link");
        assert!(disk.read(&format!("{root}/src/lib.rs")).is_ok());
        for at in [
            format!("{root}/inner/lib.rs"),
            format!("{root}/src/lib.rs/x"),
        ] {
            assert!(fs_denied(&disk.read(&at).expect_err("never read")), "{at}");
        }
        let mut built = WorkspaceCodeSearch::new(&root).expect("an index");
        built.index_workspace(&disk, None).expect("the walk");
        assert!(built.search("outside_secret", 10).is_empty());
    }

    #[test]
    fn circular_link_is_escaped_without_interrupting_a_pinned_walk() {
        let folder = Folder::new();
        std::os::unix::fs::symlink("a", folder.0.join("a")).unwrap();
        std::fs::write(folder.0.join("lib.rs"), "fn present() {}").unwrap();
        let root = folder.0.to_str().unwrap();
        let disk = DiskFs::new(root).unwrap();
        let link = format!("{root}/a");
        let stat = disk.stat(&link).unwrap().unwrap();
        assert_ne!(stat.path, link);
        assert!(!stat.dir && stat.digest.is_empty());
        assert!(fs_denied(&disk.list(&link).unwrap_err()));
        assert!(fs_not_found(
            &disk.list(&format!("{root}/missing")).unwrap_err()
        ));
        let entries = disk.list(root).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|entry| entry.path == link && !entry.dir));
        let mut built = WorkspaceCodeSearch::new(root).unwrap();
        let stats = built.index_workspace(&disk, None).unwrap();
        assert_eq!(stats.indexed, 1);
        assert!(built.is_known_escaped(&link));
        assert!(built.has_file("lib.rs"));
    }

    #[test]
    fn par_map_reuses_threads_in_order_and_joins_before_resuming_panics() {
        use std::collections::HashSet;
        use std::sync::Barrier;
        use std::thread;

        assert!(par_map(&[], str::len).is_empty());
        assert_eq!(par_map(&["one"], str::len), [3]);
        let fg_threads = fg_pool_threads();
        let owned: Vec<String> = (0..fg_threads).map(|i| format!("item-{i}")).collect();
        let paths: Vec<&str> = owned.iter().map(String::as_str).collect();
        let batch = || {
            let barrier = Barrier::new(fg_threads);
            let mapped = par_map(&paths, |path| {
                let id = thread::current().id();
                barrier.wait();
                assert_eq!(par_map(&["x", "y"], |_| thread::current().id()), [id; 2]);
                (path.to_owned(), id)
            });
            assert!(
                mapped
                    .iter()
                    .map(|(path, _)| path.as_str())
                    .eq(paths.iter().copied())
            );
            mapped.into_iter().map(|(_, id)| id).collect::<HashSet<_>>()
        };
        let threads = batch();
        assert_eq!(threads.len(), fg_threads);
        let finished = AtomicUsize::new(0);
        let panic = catch_unwind(|| {
            par_map(&paths, |path| {
                assert_ne!(path, "item-1");
                finished.fetch_add(1, Ordering::Relaxed);
            })
        });
        assert!(panic.is_err());
        assert_eq!(finished.load(Ordering::Relaxed), paths.len() - 1);
        assert_eq!(batch(), threads);
    }

    #[test]
    fn batch_operations_preserve_exact_input_order() {
        let folder = Folder::new();
        let mut paths = Vec::new();
        for i in 0..12 {
            let dir = folder.0.join(format!("d{i:02}"));
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join(format!("f{i:02}.rs"));
            std::fs::write(&file, format!("pub fn fn_{i:02}() -> usize {{ {i} }}\n")).unwrap();
            paths.push(file.to_string_lossy().into_owned());
        }
        let root = folder.0.to_string_lossy().into_owned();
        let disk = DiskFs::new(&root).expect("the root exists");
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let stats = disk.stat_batch(&refs);
        let reads = disk.read_batch(&refs);
        assert_eq!(stats.len(), paths.len());
        assert_eq!(reads.len(), paths.len());
        for (i, ((stat, read), expected_path)) in
            stats.into_iter().zip(reads).zip(&paths).enumerate()
        {
            let stat = stat.expect("stat ok").expect("present");
            let read = read.expect("read ok");
            assert_eq!(&stat.path, expected_path);
            assert!(!stat.digest.is_empty());
            assert_eq!(stat.digest, read.digest);
            assert!(String::from_utf8_lossy(&read.bytes).contains(&format!("fn_{i:02}")));
        }
    }

    #[test]
    fn disk_fs_prewarm_reopens_warm_shard_with_zero_file_reads() {
        struct CountingFs {
            inner: DiskFs,
            reads: AtomicUsize,
        }
        impl Fs for CountingFs {
            fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
                self.inner.stat(path)
            }
            fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
                self.inner.stat_batch(paths)
            }
            fn read(&self, path: &str) -> Result<Contents, FsError> {
                self.reads.fetch_add(1, Ordering::AcqRel);
                self.inner.read(path)
            }
            fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
                self.reads.fetch_add(paths.len(), Ordering::AcqRel);
                self.inner.read_batch(paths)
            }
            fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
                self.inner.list(path)
            }
            fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
                self.inner.list_batch(paths)
            }
            fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
                self.inner.write(path, bytes, if_digest)
            }
            fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
                self.inner.delete(path, if_digest)
            }
        }

        let repo = Folder::new();
        let cache = Folder::new();
        std::fs::create_dir_all(repo.0.join("src")).unwrap();
        for i in 0..65 {
            std::fs::write(
                repo.0.join(format!("src/item_{i:02}.rs")),
                format!("pub fn reopen_zero_read_{i:02}() -> usize {{ {i} }}\n"),
            )
            .unwrap();
        }
        let root = std::fs::canonicalize(&repo.0)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let parse_store: Arc<dyn ParseBlobStore> =
            Arc::new(DiskParseBlobStore::new(cache.0.clone()));
        let shard_store: Arc<dyn IndexShardStore> = Arc::new(DiskShardStore::with_limits(
            cache.0.clone(),
            DEFAULT_MAX_SHARDS,
            DEFAULT_MAX_TOTAL_BYTES,
        ));

        let cold = DiskFs::new(&root).unwrap();
        let mut first = WorkspaceCodeSearch::new(&root)
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        assert_eq!(first.index_workspace(&cold, None).unwrap().indexed, 65);

        let warm = CountingFs {
            inner: DiskFs::new(&root).unwrap(),
            reads: AtomicUsize::new(0),
        };
        let mut second = WorkspaceCodeSearch::new(&root)
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        let stats = second.index_workspace(&warm, None).unwrap();
        assert_eq!(stats.indexed, 65);
        assert_eq!(
            warm.reads.load(Ordering::Acquire),
            0,
            "warm shard reopen via DiskFs must perform 0 file reads"
        );
        assert!(!second.search("reopen_zero_read_42", 5).is_empty());
    }

    #[test]
    fn linked_git_worktree_uses_oid_map_and_reopens_sibling_shard_reading_only_delta() {
        use std::process::Command;

        struct CountingFs {
            inner: DiskFs,
            reads: AtomicUsize,
        }
        impl Fs for CountingFs {
            fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
                self.inner.stat(path)
            }
            fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
                self.inner.stat_batch(paths)
            }
            fn read(&self, path: &str) -> Result<Contents, FsError> {
                self.reads.fetch_add(1, Ordering::AcqRel);
                self.inner.read(path)
            }
            fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
                self.reads.fetch_add(paths.len(), Ordering::AcqRel);
                self.inner.read_batch(paths)
            }
            fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
                self.inner.list(path)
            }
            fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
                self.inner.list_batch(paths)
            }
            fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
                self.inner.write(path, bytes, if_digest)
            }
            fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
                self.inner.delete(path, if_digest)
            }
        }

        let base = Folder::new();
        let cache = Folder::new();
        let main_wt = base.0.join("main");
        let side_wt = base.0.join("side");
        std::fs::create_dir_all(main_wt.join("src")).unwrap();
        for i in 0..65 {
            let body = if i == 3 {
                "pub fn xyzzydeletedthree() -> usize { 3 }\n".to_owned()
            } else {
                format!("pub fn wt_shared_{i:02}() -> usize {{ {i} }}\n")
            };
            let path = main_wt.join(format!("src/mod_{i:02}.rs"));
            std::fs::write(&path, body).unwrap();
            // Backdate mtime by 10s so lstat.mtime < index_mtime satisfies the strict racy-git fence.
            let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|f| f.set_modified(past));
        }
        let git = |dir: &Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(dir)
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "test")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "test")
                .args(args)
                .output()
                .expect("git runs");
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&main_wt, &["init", "-q"]);
        git(&main_wt, &["add", "."]);
        git(&main_wt, &["commit", "-q", "-m", "init"]);
        git(
            &main_wt,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "feat",
                side_wt.to_str().unwrap(),
            ],
        );

        let main_root = std::fs::canonicalize(&main_wt)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let side_root = std::fs::canonicalize(&side_wt)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let repo_id =
            crate::disk::git_index::repo_id_for_workspace(&main_root).expect("main repo_id");
        assert_eq!(
            crate::disk::git_index::repo_id_for_workspace(&side_root).as_deref(),
            Some(repo_id.as_str())
        );
        let parse_store: Arc<dyn ParseBlobStore> =
            Arc::new(DiskParseBlobStore::new(cache.0.clone()));
        let shard_store: Arc<dyn IndexShardStore> = Arc::new(DiskShardStore::with_limits(
            cache.0.clone(),
            DEFAULT_MAX_SHARDS,
            DEFAULT_MAX_TOTAL_BYTES,
        ));

        // Walk main worktree: seals shard, records lineage, and flushes oid-map on drop.
        {
            let disk = DiskFs::new(&main_root)
                .unwrap()
                .with_cache_root(CacheRoot::Direct(cache.0.clone()));
            let mut idx = WorkspaceCodeSearch::new(&main_root)
                .unwrap()
                .with_parse_cache(Arc::clone(&parse_store))
                .with_shard_store(Arc::clone(&shard_store));
            assert_eq!(idx.index_workspace(&disk, None).unwrap().indexed, 65);
        }
        assert!(
            cache
                .0
                .join("shards/lineage")
                .join(format!("oid-map-{repo_id}.json"))
                .is_file(),
            "clean tracked files must persist (oid, size) -> sha256 map on drop"
        );

        // Mutate 2 files, delete 1, add 1 in sibling linked worktree.
        std::fs::write(
            side_wt.join("src/mod_01.rs"),
            "pub fn side_edited_one() -> usize { 111 }\n",
        )
        .unwrap();
        std::fs::write(
            side_wt.join("src/mod_02.rs"),
            "pub fn side_edited_two() -> usize { 222 }\n",
        )
        .unwrap();
        std::fs::remove_file(side_wt.join("src/mod_03.rs")).unwrap();
        std::fs::write(
            side_wt.join("src/added.rs"),
            "pub fn side_added_sym() -> usize { 333 }\n",
        )
        .unwrap();

        let side_disk = CountingFs {
            inner: DiskFs::new(&side_root)
                .unwrap()
                .with_cache_root(CacheRoot::Direct(cache.0.clone())),
            reads: AtomicUsize::new(0),
        };
        let mut side_idx = WorkspaceCodeSearch::new(&side_root)
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        let stats = side_idx.index_workspace(&side_disk, None).unwrap();
        assert_eq!(stats.indexed, 65);
        assert_eq!(
            side_disk.reads.load(Ordering::Acquire),
            3,
            "only the 2 edited + 1 added files are read"
        );
        assert!(!side_idx.has_file("src/mod_03.rs"));
        assert!(
            side_idx.search("xyzzydeletedthree", 5).is_empty(),
            "deleted file must return 0 hits"
        );
        assert!(!side_idx.search("side_edited_one", 5).is_empty());
        assert!(!side_idx.search("side_added_sym", 5).is_empty());
        assert!(!side_idx.search("wt_shared_42", 5).is_empty());
    }

    #[test]
    fn verify_digests_uses_git_oid_map_without_reading_clean_tracked_files() {
        let repo = Folder::new();
        let outside = Folder::new();
        let cache = Folder::new();
        let body = b"pub fn tracked_verify_fast() -> usize { 7 }\n";
        let file = repo.0.join("lib.rs");
        std::fs::write(&file, body).unwrap();
        let past = SystemTime::now() - std::time::Duration::from_secs(10);
        std::fs::File::open(&file)
            .unwrap()
            .set_modified(past)
            .unwrap();
        for args in [["init", "-q"], ["add", "lib.rs"]] {
            assert!(
                std::process::Command::new("git")
                    .current_dir(&repo.0)
                    .env("HOME", &outside.0)
                    .env("XDG_CONFIG_HOME", &outside.0)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let root = std::fs::canonicalize(&repo.0)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let path = format!("{root}/lib.rs");
        let expected = format!("sha256:{}", content_hash_hex(body));

        // Populate and flush oid_map via an initial read; note ctime is fresh so Tier 2 will not cache it.
        {
            let first = DiskFs::new(&root)
                .unwrap()
                .with_cache_root(CacheRoot::Direct(cache.0.clone()));
            assert_eq!(first.read(&path).unwrap().digest, expected);
        }

        // Fresh DiskFs reloads oid_map and verifies `Same` via Tier 1 with zero file reads.
        let disk = DiskFs::new(&root)
            .unwrap()
            .with_cache_root(CacheRoot::Direct(cache.0.clone()));
        assert_eq!(
            disk.verify_digests(&[(path.as_str(), expected.as_str())]),
            vec![DigestStatus::Same]
        );
        assert_eq!(disk.verify_oid_hits.load(Ordering::Relaxed), 1);
        assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 0);
        assert_eq!(disk.verify_fallback_reads.load(Ordering::Relaxed), 0);

        // Same-length modification breaks `.git/index` stat-clean match and reports Drifted.
        std::fs::write(&file, b"pub fn tracked_verify_fast() -> usize { 8 }\n").unwrap();
        assert_eq!(
            disk.verify_digests(&[(path.as_str(), expected.as_str())]),
            vec![DigestStatus::Drifted]
        );
        assert_eq!(disk.verify_oid_hits.load(Ordering::Relaxed), 1);
        assert_eq!(disk.verify_fallback_reads.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn verify_digests_stat_cache_hits_for_older_files_and_detects_drift_missing_and_denied() {
        let folder = Folder::new();
        let outside = Folder::new();
        let body = b"pub fn aged_untracked_file() -> usize { 11 }\n";
        let file = folder.0.join("aged.rs");
        let subdir = folder.0.join("subdir");
        std::fs::write(&file, body).unwrap();
        std::fs::create_dir(&subdir).unwrap();
        let outside_file = outside.0.join("secret.rs");
        std::fs::write(&outside_file, body).unwrap();
        let link = folder.0.join("link.rs");
        std::os::unix::fs::symlink(&outside_file, &link).unwrap();

        // Wait past the strict 2s racy window so both kernel mtime and ctime are strictly older than now - 2s.
        std::thread::sleep(std::time::Duration::from_millis(2_100));

        let root = std::fs::canonicalize(&folder.0)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let path = format!("{root}/aged.rs");
        let missing = format!("{root}/missing.rs");
        let link_path = format!("{root}/link.rs");
        let dir_path = format!("{root}/subdir");
        let expected = format!("sha256:{}", content_hash_hex(body));
        let disk = DiskFs::new(&root).unwrap();

        // First check falls back to reading bytes and populates STAT_DIGEST_CACHE.
        assert_eq!(
            disk.verify_digests(&[
                (path.as_str(), expected.as_str()),
                (missing.as_str(), expected.as_str()),
                (link_path.as_str(), expected.as_str()),
                (dir_path.as_str(), expected.as_str()),
                (path.as_str(), ""),
            ]),
            vec![
                DigestStatus::Same,
                DigestStatus::Missing,
                DigestStatus::Denied,
                DigestStatus::Denied,
                DigestStatus::Drifted,
            ]
        );
        let reads_after_first = disk.verify_fallback_reads.load(Ordering::Relaxed);
        assert_eq!(reads_after_first, 2);

        // Second check on the unchanged aged file hits STAT_DIGEST_CACHE with zero file reads.
        assert_eq!(
            disk.verify_digests(&[(path.as_str(), expected.as_str())]),
            vec![DigestStatus::Same]
        );
        assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 1);
        assert_eq!(
            disk.verify_fallback_reads.load(Ordering::Relaxed),
            reads_after_first
        );

        // Modify the file (same length) -> immediately reports Drifted.
        std::fs::write(&file, b"pub fn aged_untracked_file() -> usize { 12 }\n").unwrap();
        assert_eq!(
            disk.verify_digests(&[(path.as_str(), expected.as_str())]),
            vec![DigestStatus::Drifted]
        );

        // Delete the file -> immediately reports Missing.
        std::fs::remove_file(&file).unwrap();
        assert_eq!(
            disk.verify_digests(&[(path.as_str(), expected.as_str())]),
            vec![DigestStatus::Missing]
        );

        // Swap the path for a symlink pointing at matching bytes -> Denied.
        std::os::unix::fs::symlink(&outside_file, &file).unwrap();
        assert_eq!(
            disk.verify_digests(&[(path.as_str(), expected.as_str())]),
            vec![DigestStatus::Denied]
        );

        // Swap the path for a directory -> Denied.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert_eq!(
            disk.verify_digests(&[(path.as_str(), expected.as_str())]),
            vec![DigestStatus::Denied]
        );
    }

    #[test]
    fn verify_digests_never_caches_within_racy_window_on_same_length_write() {
        let folder = Folder::new();
        let file = folder.0.join("racy.rs");
        let v1 = b"pub fn same_len() -> u32 { 1 }\n";
        let v2 = b"pub fn same_len() -> u32 { 2 }\n";
        assert_eq!(v1.len(), v2.len());
        std::fs::write(&file, v1).unwrap();

        let root = std::fs::canonicalize(&folder.0)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let path = format!("{root}/racy.rs");
        let expected_v1 = format!("sha256:{}", content_hash_hex(v1));
        let disk = DiskFs::new(&root).unwrap();

        // Both read() and verify_digests() within 2s must not trust or store a stat cache entry.
        assert_eq!(disk.read(&path).unwrap().digest, expected_v1);
        assert_eq!(
            disk.verify_digests(&[(path.as_str(), expected_v1.as_str())]),
            vec![DigestStatus::Same]
        );
        assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 0);

        // Rapid same-second overwrite with identical length (even with backdated mtime, ctime is fresh).
        std::fs::write(&file, v2).unwrap();
        let past = SystemTime::now() - std::time::Duration::from_secs(10);
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .and_then(|f| f.set_modified(past));

        assert_eq!(
            disk.verify_digests(&[(path.as_str(), expected_v1.as_str())]),
            vec![DigestStatus::Drifted]
        );
        assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn stat_digest_cache_enforces_capacity_and_second_chance_eviction() {
        let make_key = |ino: u64| StatKey {
            dev: 1,
            ino,
            mode: 0o100644,
            size: 16,
            mtime: 100,
            mtime_nsec: 0,
            ctime: 100,
            ctime_nsec: 0,
        };
        let mut cache = StatDigestCache::with_capacity(2);
        cache.insert(make_key(1), [1u8; 32]);
        cache.insert(make_key(2), [2u8; 32]);
        // Re-touching key 1 keeps it alive on eviction when key 3 arrives.
        assert_eq!(cache.get(&make_key(1)), Some([1u8; 32]));
        cache.insert(make_key(3), [3u8; 32]);
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.get(&make_key(3)), Some([3u8; 32]));
    }

    #[test]
    fn disk_content_backing_caches_root_fd_and_refreshes_when_root_changes() {
        let scratch = Folder::new();
        let ws = scratch.0.join("ws_cached_root");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        let text_v1 = "pub fn cached_root_v1() {}\n";
        let sha_v1 = content_hash(text_v1.as_bytes());
        std::fs::write(ws.join("src/lib.rs"), text_v1).unwrap();
        let root = ws.to_str().unwrap();

        let backing = DiskContentBacking;
        assert_eq!(
            backing
                .read_verified(root, "src/lib.rs", &sha_v1)
                .as_deref(),
            Some(text_v1)
        );
        assert_eq!(
            backing
                .read_verified(root, "src/lib.rs", &sha_v1)
                .as_deref(),
            Some(text_v1)
        );
        {
            let cache = root_fd_cache()
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = cache.entries.get(root).expect("root fd cached");
            assert!(entry.hits >= 1, "expected cached root fd reuse");
        }

        // Replace workspace root directory with a fresh inode at the exact same path.
        std::fs::remove_dir_all(&ws).unwrap();
        std::fs::create_dir_all(ws.join("src")).unwrap();
        let text_v2 = "pub fn cached_root_v2() {}\n";
        let sha_v2 = content_hash(text_v2.as_bytes());
        std::fs::write(ws.join("src/lib.rs"), text_v2).unwrap();

        assert_eq!(backing.read_verified(root, "src/lib.rs", &sha_v1), None);
        assert_eq!(
            backing
                .read_verified(root, "src/lib.rs", &sha_v2)
                .as_deref(),
            Some(text_v2)
        );

        // Removing the root directory drops the stale entry and returns None.
        std::fs::remove_dir_all(&ws).unwrap();
        assert_eq!(backing.read_verified(root, "src/lib.rs", &sha_v2), None);
        assert!(
            !root_fd_cache()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entries
                .contains_key(root)
        );

        // Verify RootFdCache strictly enforces its capacity cap.
        let mut small = RootFdCache::with_capacity(2);
        let dir_fd = Arc::new(
            crate::disk::code_search_prewarm::open_dir_nofollow(
                &std::fs::canonicalize(&scratch.0).unwrap(),
            )
            .unwrap(),
        );
        small.insert("r1".into(), 1, 1, Arc::clone(&dir_fd));
        small.insert("r2".into(), 1, 2, Arc::clone(&dir_fd));
        assert!(small.get("r1").is_some());
        small.insert("r3".into(), 1, 3, Arc::clone(&dir_fd));
        assert_eq!(small.entries.len(), 2);
        assert!(small.entries.contains_key("r1"));
        assert!(!small.entries.contains_key("r2"));
        assert!(small.entries.contains_key("r3"));
    }

    #[test]
    fn verify_digests_matches_fallback_parity_for_oversized_file() {
        let folder = Folder::new();
        let file = folder.0.join("oversized.rs");
        let bytes = vec![b'a'; DEFAULT_MAX_FILE_BYTES + 1];
        std::fs::write(&file, &bytes).unwrap();

        let root = std::fs::canonicalize(&folder.0)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let path = format!("{root}/oversized.rs");
        let disk = DiskFs::new(&root).unwrap();

        let read = disk.read(&path).unwrap();
        assert_eq!(read.bytes.len(), DEFAULT_MAX_FILE_BYTES + 1);
        assert!(read.digest.is_empty());

        let expected = toshi_code_search::sha256::sha256_prefixed(&read.bytes);
        let wrong = format!("sha256:{}", "0".repeat(64));
        let checks = [
            (path.as_str(), expected.as_str()),
            (path.as_str(), wrong.as_str()),
            (path.as_str(), ""),
        ];
        let via_fallback =
            crate::workspace::pack::fs::verify_digests_via_read_batch(&disk, &checks);
        let actual = disk.verify_digests(&checks);
        assert_eq!(actual, via_fallback);
        assert_eq!(
            actual,
            vec![
                DigestStatus::Same,
                DigestStatus::Drifted,
                DigestStatus::Drifted,
            ]
        );
        assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn scan_raw_batch_skips_hashing_non_matches_enforces_limits_and_populates_oid_map_for_matches()
    {
        use std::process::Command;

        let repo = Folder::new();
        let outside = Folder::new();
        let cache = Folder::new();
        std::fs::create_dir_all(repo.0.join("src")).unwrap();
        std::fs::create_dir_all(repo.0.join("subdir")).unwrap();

        let past = SystemTime::now() - std::time::Duration::from_secs(10);
        let mut paths = Vec::new();
        for i in 0..24 {
            let file = repo.0.join(format!("src/item_{i:02}.rs"));
            let body = if i == 3 || i == 17 {
                format!("pub fn raw_needle_match_{i:02}() -> usize {{ {i} }}\n")
            } else {
                format!("pub fn unrelated_file_{i:02}() -> usize {{ {i} }}\n")
            };
            std::fs::write(&file, &body).unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&file)
                .and_then(|f| f.set_modified(past))
                .unwrap();
            paths.push(file);
        }
        let oversized = repo.0.join("src/oversized.rs");
        std::fs::write(
            &oversized,
            format!(
                "pub fn raw_needle_match_big() {{ /* {} */ }}\n",
                "a".repeat(256)
            ),
        )
        .unwrap();
        let outside_file = outside.0.join("outside.rs");
        std::fs::write(&outside_file, "pub fn raw_needle_match_link() {}\n").unwrap();
        let link = repo.0.join("src/link.rs");
        std::os::unix::fs::symlink(&outside_file, &link).unwrap();

        for args in [["init", "-q"], ["add", "src"]] {
            assert!(
                Command::new("git")
                    .current_dir(&repo.0)
                    .env("HOME", &outside.0)
                    .env("XDG_CONFIG_HOME", &outside.0)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        let root = std::fs::canonicalize(&repo.0)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let mut batch_paths: Vec<String> = paths
            .iter()
            .enumerate()
            .map(|(i, _)| format!("{root}/src/item_{i:02}.rs"))
            .collect();
        batch_paths.push(format!("{root}/src/oversized.rs")); // idx 24
        batch_paths.push(format!("{root}/src/link.rs")); // idx 25
        batch_paths.push(format!("{root}/subdir")); // idx 26
        batch_paths.push(format!("{root}/src/missing.rs")); // idx 27
        let refs: Vec<&str> = batch_paths.iter().map(String::as_str).collect();

        let matched_3_digest = format!(
            "sha256:{}",
            content_hash_hex(b"pub fn raw_needle_match_03() -> usize { 3 }\n")
        );
        let matched_17_digest = format!(
            "sha256:{}",
            content_hash_hex(b"pub fn raw_needle_match_17() -> usize { 17 }\n")
        );
        let unmatched_0_digest = format!(
            "sha256:{}",
            content_hash_hex(b"pub fn unrelated_file_00() -> usize { 0 }\n")
        );

        let predicate_calls = AtomicUsize::new(0);
        {
            let disk = DiskFs::new(&root)
                .unwrap()
                .with_cache_root(CacheRoot::Direct(cache.0.clone()));
            let results = disk.scan_raw_batch(&refs, 128, &|idx, bytes| {
                assert!(
                    idx < 24,
                    "oversized/link/dir/missing must not reach predicate (idx={idx})"
                );
                predicate_calls.fetch_add(1, Ordering::Relaxed);
                bytes
                    .windows(b"raw_needle_match_".len())
                    .any(|w| w == b"raw_needle_match_")
            });
            assert_eq!(results.len(), refs.len());
            assert_eq!(predicate_calls.load(Ordering::Relaxed), 24);
            assert_eq!(
                disk.scan_raw_hashes.load(Ordering::Relaxed),
                2,
                "only the 2 matching files may be hashed"
            );

            for (idx, res) in results.iter().enumerate().take(24) {
                let maybe = res.as_ref().expect("regular file scan succeeds");
                if idx == 3 || idx == 17 {
                    let bytes = maybe.as_ref().expect("matching file returns bytes");
                    assert!(
                        std::str::from_utf8(bytes)
                            .unwrap()
                            .contains(&format!("raw_needle_match_{idx:02}"))
                    );
                } else {
                    assert!(maybe.is_none(), "non-matching file {idx} must return None");
                }
            }
            assert!(
                results[24].as_ref().unwrap().is_none(),
                "oversized file must return Ok(None)"
            );
            assert!(fs_denied(results[25].as_ref().unwrap_err()));
            assert!(fs_denied(results[26].as_ref().unwrap_err()));
            assert!(fs_not_found(results[27].as_ref().unwrap_err()));
        }

        // Fresh DiskFs reloads flushed oid-map: matched files hit Tier 1 with 0 fallback reads,
        // while non-matching files were never inserted into oid-map.
        let reloaded = DiskFs::new(&root)
            .unwrap()
            .with_cache_root(CacheRoot::Direct(cache.0.clone()));
        assert_eq!(
            reloaded.verify_digests(&[
                (batch_paths[3].as_str(), matched_3_digest.as_str()),
                (batch_paths[17].as_str(), matched_17_digest.as_str()),
            ]),
            vec![DigestStatus::Same, DigestStatus::Same]
        );
        assert_eq!(reloaded.verify_oid_hits.load(Ordering::Relaxed), 2);
        assert_eq!(reloaded.verify_fallback_reads.load(Ordering::Relaxed), 0);

        assert_eq!(
            reloaded.verify_digests(&[(batch_paths[0].as_str(), unmatched_0_digest.as_str())]),
            vec![DigestStatus::Same]
        );
        assert_eq!(
            reloaded.verify_oid_hits.load(Ordering::Relaxed),
            2,
            "unmatched file must not have been recorded in oid-map"
        );
    }

    #[test]
    fn foreground_and_background_pools_run_independently() {
        use std::sync::{Barrier, Condvar};
        use std::time::Duration;

        let folder = Folder::new();
        let mut paths = Vec::new();
        for i in 0..8 {
            let file = folder.0.join(format!("fg_{i}.rs"));
            std::fs::write(&file, format!("pub fn fg_fn_{i}() {{}}\n")).unwrap();
            paths.push(file.to_string_lossy().into_owned());
        }
        let root = std::fs::canonicalize(&folder.0)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let fg_paths: Vec<String> = (0..8).map(|i| format!("{root}/fg_{i}.rs")).collect();

        let bg_slots = bg_pool_threads();
        assert!((2..=4).contains(&bg_slots));
        assert!((4..=16).contains(&fg_pool_threads()));

        let all_bg_entered = Arc::new(Barrier::new(bg_slots + 1));
        let release_gate = Arc::new((Mutex::new(false), Condvar::new()));

        struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                let (lock, cv) = &*self.0;
                *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
                cv.notify_all();
            }
        }
        let _release_guard = ReleaseOnDrop(Arc::clone(&release_gate));

        let entered_bg = Arc::clone(&all_bg_entered);
        let gate_bg = Arc::clone(&release_gate);
        let bg_holder = std::thread::spawn(move || {
            let items: Vec<usize> = (0..bg_slots).collect();
            par_map_slice_with(PoolPriority::Background, &items, |_| {
                entered_bg.wait();
                let (lock, cv) = &*gate_bg;
                let mut done = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while !*done {
                    done = cv.wait(done).unwrap_or_else(PoisonError::into_inner);
                }
            });
        });

        // Wait until every single BG_POOL worker thread is blocked.
        all_bg_entered.wait();

        // While BG_POOL is 100% saturated, foreground stat_batch and scan_raw_batch must complete immediately.
        let (tx, rx) = mpsc::channel();
        let fg_root = root.clone();
        let fg_paths_clone = fg_paths.clone();
        let fg_runner = std::thread::spawn(move || {
            let fg_disk = DiskFs::new(&fg_root).unwrap();
            assert_eq!(fg_disk.pool_priority, PoolPriority::Foreground);
            let refs: Vec<&str> = fg_paths_clone.iter().map(String::as_str).collect();
            let stats = fg_disk.stat_batch(&refs);
            let scans = fg_disk.scan_raw_batch(&refs, 1024, &|idx, bytes| {
                idx == 2 && bytes.starts_with(b"pub fn fg_fn_2")
            });
            let _ = tx.send((
                stats.len(),
                scans
                    .into_iter()
                    .filter(|r| matches!(r, Ok(Some(_))))
                    .count(),
            ));
        });

        let (stat_len, scan_hits) = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("foreground pool must not be blocked by saturated background pool");
        assert_eq!(stat_len, 8);
        assert_eq!(scan_hits, 1);
        fg_runner.join().unwrap();

        // Unblock BG_POOL and verify with_background_priority sets Background mode cleanly.
        drop(_release_guard);
        bg_holder.join().unwrap();

        let bg_disk = DiskFs::new(&root).unwrap().with_background_priority();
        assert_eq!(bg_disk.pool_priority, PoolPriority::Background);
        let refs: Vec<&str> = fg_paths.iter().map(String::as_str).collect();
        let bg_scans = bg_disk.scan_raw_batch(&refs, 1024, &|idx, _| idx == 5);
        assert_eq!(bg_scans.len(), 8);
        assert!(bg_scans[5].as_ref().unwrap().is_some());
    }
}
