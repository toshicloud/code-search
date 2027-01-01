//! Directory-relative operations shared by the parse cache and shard store, delegated to `toshi-dirfd`.

use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use toshi_dirfd::{DirFd, FileStat};

pub(crate) use toshi_dirfd::{FILE_MODE, FileKind, TMP_PREFIX, is_regular, mtime_of, size_of};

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

/// Publish only closed, read-only inodes for the shard mapper. Other cache
/// files keep the ordinary private writable mode.
#[cfg(unix)]
pub(crate) fn write_shard_atomic(dir: &OwnedFd, name: &CStr, bytes: &[u8]) -> Option<()> {
    use std::fs::{File, Permissions};
    use std::hash::{BuildHasher, RandomState};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    match stat_at(dir, name) {
        Ok(stat) if is_regular(&stat) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return None,
    }
    let dest = OsStr::new(name.to_str().ok()?);
    let dir = DirFd::from_owned_fd(dir.try_clone().ok()?);
    let nonce = RandomState::new().hash_one(name);
    let tmp = format!("{TMP_PREFIX}{}.{nonce:016x}", std::process::id());
    let tmp = OsStr::new(&tmp);
    let mut file = File::from(dir.create_excl_nofollow(tmp, FILE_MODE).ok()?);
    let result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        file.set_permissions(Permissions::from_mode(0o444))?;
        drop(file);
        dir.rename_at(tmp, &dir, dest)
    })();
    if result.is_err() {
        let _ = dir.unlink_file(tmp);
    }
    result.ok()
}

#[cfg(not(unix))]
pub(crate) use write_atomic as write_shard_atomic;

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
