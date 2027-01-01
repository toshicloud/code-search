//! Directory-relative operations shared by the parse cache and shard store, delegated to `toshi-dirfd`.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use toshi_dirfd::{DirFd, FileStat};

pub(crate) use toshi_dirfd::{FILE_MODE, FileKind, TMP_PREFIX, is_regular, mtime_of, size_of};

/// Bounded buffer size for streaming atomic writes.
const STREAM_BUF_BYTES: usize = 64 * 1024;

/// Best-effort hint letting Linux reclaim clean pages of a scratch or pack
/// file without evicting hot `.tshidx` shard mappings from page cache.
#[cfg(target_os = "linux")]
pub(crate) fn advise_scratch_dontneed(file: &File) {
    // SAFETY: `file` owns a live descriptor and `posix_fadvise` is advisory
    // only; it cannot corrupt file contents or invalidate Rust references.
    unsafe {
        let _ = libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
    }
}

/// No-op on non-Linux targets where `POSIX_FADV_DONTNEED` is unavailable.
#[cfg(not(target_os = "linux"))]
pub(crate) fn advise_scratch_dontneed(_file: &File) {}

/// Tracks bytes written and rejects any write that would exceed `limit`.
struct LimitedWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
}

impl<W: io::Write> io::Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.written);
        if (buf.len() as u64) > remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "streamed file exceeds size limit",
            ));
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Create separate read and write handles, then unlink before returning.
#[cfg(unix)]
pub(crate) fn scratch_pair(dir: OwnedFd) -> Option<(File, File)> {
    use std::hash::{BuildHasher, RandomState};
    let dir = DirFd::from_owned_fd(dir);
    let nonce = RandomState::new().hash_one(std::process::id());
    let name = format!("{TMP_PREFIX}run.{nonce:016x}");
    let name = OsStr::new(&name);
    let writer = dir.create_excl_nofollow(name, FILE_MODE).ok()?;
    let reader = dir.open_file_nofollow(name);
    dir.unlink_file(name).ok()?;
    Some((File::from(writer), File::from(reader.ok()?)))
}

#[cfg(unix)]
struct TempGuard<'a> {
    dir: &'a DirFd,
    name: &'a OsStr,
    armed: bool,
}

#[cfg(unix)]
impl Drop for TempGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.dir.unlink_file(self.name);
        }
    }
}

/// The folder `name` in `at`, opened never through a link, made private first where `create` asks and it is missing.
pub(crate) fn sub_dir(at: &OwnedFd, name: &str, create: bool) -> Option<OwnedFd> {
    let os_name = OsStr::new(name);
    match toshi_dirfd::openat_dir_nofollow(at.as_raw_fd(), os_name) {
        Ok(dir) => return Some(dir.into()),
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let parent = DirFd::from_owned_fd(at.try_clone().ok()?);
    toshi_dirfd::sub_dir(&parent, os_name, true)
        .ok()
        .map(OwnedFd::from)
}

/// The names in the folder `dir`, without `.` and `..`; none where it can't be listed.
pub(crate) fn list_dir(dir: &OwnedFd) -> Vec<CString> {
    toshi_dirfd::list_dir(dir).unwrap_or_default()
}

/// What `name` in `dir` is, never through a link.
pub(crate) fn stat_at(dir: &OwnedFd, name: &CStr) -> io::Result<FileStat> {
    toshi_dirfd::fstatat_cstr_nofollow(dir.as_raw_fd(), name)
}

/// `bytes` written to `name` in `dir` by rename from a fresh private file in `dir`, where `name` is missing or a
/// regular file; nothing is left behind on failure.
pub(crate) fn write_atomic(dir: &OwnedFd, name: &CStr, bytes: &[u8]) -> Option<()> {
    write_atomic_capped(dir, name, bytes, u64::MAX)
}

/// Stream bytes directly into a fresh private temporary file in `dir` through
/// a bounded 64 KiB `BufWriter`, sync it, mark it read-only (`0444`), and
/// atomically rename it onto `name` where `name` is missing or a regular file.
///
/// Rejects empty output, writes exceeding `max_bytes`, and (when `total_len != 0`)
/// any length mismatch against `total_len`. Cleans up the temporary file on any
/// error, mismatch, or panic.
#[cfg(unix)]
pub(crate) fn write_atomic_streaming(
    dir: &OwnedFd,
    name: &CStr,
    total_len: u64,
    max_bytes: u64,
    write_body: &mut dyn FnMut(&mut dyn io::Write) -> io::Result<()>,
) -> Option<()> {
    use std::fs::Permissions;
    use std::hash::{BuildHasher, RandomState};
    use std::io::{BufWriter, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if max_bytes == 0 || total_len > max_bytes {
        return None;
    }
    match stat_at(dir, name) {
        Ok(stat) if is_regular(&stat) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return None,
    }
    let dest = OsStr::new(name.to_str().ok()?);
    let dir = DirFd::from_owned_fd(dir.try_clone().ok()?);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = RandomState::new().hash_one((name, seq));
    let tmp = format!("{TMP_PREFIX}{}.{nonce:016x}", std::process::id());
    let tmp = OsStr::new(&tmp);
    let file = File::from(dir.create_excl_nofollow(tmp, FILE_MODE).ok()?);
    let mut guard = TempGuard {
        dir: &dir,
        name: tmp,
        armed: true,
    };
    let limit = if total_len != 0 { total_len } else { max_bytes };
    let result = (|| -> io::Result<()> {
        let mut writer = LimitedWriter {
            inner: BufWriter::with_capacity(STREAM_BUF_BYTES, file),
            written: 0,
            limit,
        };
        write_body(&mut writer)?;
        writer.flush()?;
        let written = writer.written;
        if written == 0 || written > max_bytes || (total_len != 0 && written != total_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "streamed shard length mismatch",
            ));
        }
        let file = writer
            .inner
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        file.set_permissions(Permissions::from_mode(0o444))?;
        drop(file);
        dir.rename_at(tmp, &dir, dest)?;
        guard.armed = false;
        Ok(())
    })();
    result.ok()
}

/// Non-Unix fallback that buffers within `max_bytes` before delegating to `write_atomic_capped`.
#[cfg(not(unix))]
pub(crate) fn write_atomic_streaming(
    dir: &OwnedFd,
    name: &CStr,
    total_len: u64,
    max_bytes: u64,
    write_body: &mut dyn FnMut(&mut dyn io::Write) -> io::Result<()>,
) -> Option<()> {
    use std::io::Write;

    if max_bytes == 0 || total_len > max_bytes {
        return None;
    }
    let limit = if total_len != 0 { total_len } else { max_bytes };
    let mut bytes = Vec::new();
    if total_len != 0 {
        let cap = usize::try_from(total_len).ok()?;
        bytes.try_reserve_exact(cap).ok()?;
    }
    let mut writer = LimitedWriter {
        inner: &mut bytes,
        written: 0,
        limit,
    };
    write_body(&mut writer).ok()?;
    writer.flush().ok()?;
    let written = writer.written;
    if written == 0 || written > max_bytes || (total_len != 0 && written != total_len) {
        return None;
    }
    write_atomic_capped(dir, name, &bytes, max_bytes)
}

/// `bytes` written to `name` in `dir` by rename from a fresh private file in `dir`, where `name` is missing or a
/// regular file and `bytes.len() <= max_bytes`; nothing is left behind on failure.
pub(crate) fn write_atomic_capped(
    dir: &OwnedFd,
    name: &CStr,
    bytes: &[u8],
    max_bytes: u64,
) -> Option<()> {
    let dir_fd = DirFd::from_owned_fd(dir.try_clone().ok()?);
    toshi_dirfd::write_atomic_cstr_capped(&dir_fd, name, bytes, max_bytes).ok()
}
