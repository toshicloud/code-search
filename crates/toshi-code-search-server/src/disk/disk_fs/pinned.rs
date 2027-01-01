//! Pinned filesystem traversal, reads and batched disk operations.

use super::*;

impl DiskFs {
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
            let mut map = self.oid_map.lock().unwrap_or_else(PoisonError::into_inner);
            if map.lookup(oid_hex, clean_size) != Some(sha_hex) {
                Arc::make_mut(&mut map).insert(oid_hex, clean_size, sha_hex);
            }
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

pub(super) fn fstat_fd(file: &impl AsRawFd) -> io::Result<libc::stat> {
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
