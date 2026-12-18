//! Directory-relative operations shared by the parse cache and shard store.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::disk::{OPEN_FOLDER, open_at};

/// The prefix of a write's temporary file, never taken for a pack, manifest or shard.
pub(crate) const TMP_PREFIX: &str = ".tmp.";

/// How a write's temporary file is made: fresh, never through a link.
const OPEN_NEW: libc::c_int =
    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
/// The mode of a written file: the daemon's own.
pub(crate) const FILE_MODE: libc::c_uint = 0o600;
/// The mode of a made folder: the daemon's own.
const DIR_MODE: libc::mode_t = 0o700;

/// The next temporary file's number, unique in this process.
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// The folder `name` in `at`, opened never through a link, made private first where `create` asks and it is missing.
pub(crate) fn sub_dir(at: &OwnedFd, name: &str, create: bool) -> Option<OwnedFd> {
    match open_at(at.as_raw_fd(), OsStr::new(name), OPEN_FOLDER) {
        Ok(dir) => return Some(dir),
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    let c_name = CString::new(name).ok()?;
    // SAFETY: `at` is an open folder and `c_name` a NUL-terminated string that outlives the call. A race that made it
    // meanwhile is as good; the open below decides.
    let _ = unsafe { libc::mkdirat(at.as_raw_fd(), c_name.as_ptr(), DIR_MODE) };
    open_at(at.as_raw_fd(), OsStr::new(name), OPEN_FOLDER).ok()
}

/// The names in the folder `dir`, without `.` and `..`; none where it can't be listed.
pub(crate) fn list_dir(dir: &OwnedFd) -> Vec<CString> {
    // A handle of its own, so the listing's position is never shared with `dir`.
    let Ok(own) = open_at(dir.as_raw_fd(), OsStr::new("."), OPEN_FOLDER) else {
        return Vec::new();
    };
    let raw = own.into_raw_fd();
    // SAFETY: `raw` is an open folder nothing else owns; on success the stream owns it.
    let stream = unsafe { libc::fdopendir(raw) };
    if stream.is_null() {
        // SAFETY: the stream did not take `raw`, so it is still ours to close.
        drop(unsafe { OwnedFd::from_raw_fd(raw) });
        return Vec::new();
    }
    let mut names = Vec::new();
    loop {
        // SAFETY: `stream` is an open stream, read by this thread alone.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `entry` points at the entry just read, whose name is NUL-terminated and valid until the next read.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name != c"." && name != c".." {
            names.push(name.to_owned());
        }
    }
    // SAFETY: `stream` is open, and closed once here.
    unsafe { libc::closedir(stream) };
    names
}

/// What `name` in `dir` is, never through a link.
pub(crate) fn stat_at(dir: &OwnedFd, name: &CStr) -> io::Result<libc::stat> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir` is an open folder, `name` a NUL-terminated string and `stat` room for the answer.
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
    // SAFETY: `fstatat` succeeded, so it filled `stat`.
    Ok(unsafe { stat.assume_init() })
}

pub(crate) fn is_regular(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFREG
}

pub(crate) fn size_of(stat: &libc::stat) -> u64 {
    u64::try_from(stat.st_size).unwrap_or(u64::MAX)
}

pub(crate) fn mtime_of(stat: &libc::stat) -> SystemTime {
    let secs = u64::try_from(stat.st_mtime).unwrap_or(0);
    let nanos = u32::try_from(stat.st_mtime_nsec).unwrap_or(0);
    UNIX_EPOCH + Duration::new(secs, nanos)
}

/// `bytes` written to `name` in `dir` by rename from a fresh private file in `dir`, where `name` is missing or a
/// regular file; nothing is left behind on failure.
pub(crate) fn write_atomic(dir: &OwnedFd, name: &CStr, bytes: &[u8]) -> Option<()> {
    write_atomic_capped(dir, name, bytes, u64::MAX)
}

/// `bytes` written to `name` in `dir` by rename from a fresh private file in `dir`, where `name` is missing or a
/// regular file and `bytes.len() <= max_bytes`; nothing is left behind on failure.
pub(crate) fn write_atomic_capped(
    dir: &OwnedFd,
    name: &CStr,
    bytes: &[u8],
    max_bytes: u64,
) -> Option<()> {
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = CString::new(format!("{TMP_PREFIX}{}.{seq}", std::process::id())).ok()?;
    // SAFETY: `dir` is an open folder and `tmp` a NUL-terminated string that outlives the call.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), tmp.as_ptr(), OPEN_NEW, FILE_MODE) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` was just opened, and nothing else owns it.
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if write_then_rename(file, dir, &tmp, name, bytes).is_err() {
        // SAFETY: as above; `tmp` is the file this call made.
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
        return None;
    }
    Some(())
}

/// `bytes` into `file`, the fresh `tmp` in `dir`, then `tmp` renamed over `dest` where `dest` is missing or a
/// regular file.
fn write_then_rename(
    mut file: File,
    dir: &OwnedFd,
    tmp: &CStr,
    dest: &CStr,
    bytes: &[u8],
) -> io::Result<()> {
    file.write_all(bytes)?;
    drop(file);
    match stat_at(dir, dest) {
        Ok(stat) if is_regular(&stat) => {}
        Ok(_) => return Err(io::Error::other("the destination is not a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let at = dir.as_raw_fd();
    // SAFETY: `at` is an open folder and both names NUL-terminated strings that outlive the call.
    if unsafe { libc::renameat(at, tmp.as_ptr(), at, dest.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
