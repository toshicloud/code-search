//! Secure per-user Unix domain socket listener, single-instance lock election,
//! and same-UID peer authentication for shared `toshi-code-search serve --socket` daemons.

use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Safe cross-platform byte ceiling for `sockaddr_un.sun_path` (104 on macOS, 108 on Linux).
pub(crate) const MAX_SOCKET_PATH_BYTES: usize = 100;

const LOCK_FILE_MODE: libc::c_uint = 0o600;
const DIR_OPEN_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const LOCK_OPEN_FLAGS: libc::c_int =
    libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// Result of attempting to elect this process as the owner of a socket path.
pub(crate) enum BindOutcome {
    /// This process holds the exclusive `.lock` and is bound to the socket.
    Bound(BoundSocket),
    /// Another daemon instance already holds the exclusive `.lock` for this socket.
    AlreadyRunning,
}

/// Result of a single non-blocking `accept` attempt with same-UID verification.
pub(crate) enum AcceptResult {
    /// Accepted connection authenticated as belonging to the same effective UID.
    Stream(UnixStream),
    /// Connection was dropped because its peer UID did not match `geteuid()`.
    RejectedPeer,
    /// No further pending connections are ready right now.
    WouldBlock,
}

/// Bound Unix domain socket together with its exclusive instance lock file.
///
/// The lock file remains open until after [`Drop`] checks `(dev, ino)` and
/// unlinks the socket path, preventing races with newly spawned daemons.
pub(crate) struct BoundSocket {
    listener: UnixListener,
    path: PathBuf,
    bound_id: (u64, u64),
    _lock_file: File,
}

impl BoundSocket {
    /// Wait up to `timeout` for incoming connections to become readable on the listener.
    pub(crate) fn poll_readable(&self, timeout: Duration) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: `pfd` points to one valid `libc::pollfd` entry for the duration of `poll`.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(err);
        }
        Ok(rc > 0)
    }

    /// Perform one non-blocking accept and authenticate the peer's effective UID.
    pub(crate) fn accept_same_uid(&self) -> io::Result<AcceptResult> {
        match self.listener.accept() {
            Ok((stream, _addr)) => {
                if !is_same_uid_peer(&stream) {
                    return Ok(AcceptResult::RejectedPeer);
                }
                stream.set_nonblocking(false)?;
                Ok(AcceptResult::Stream(stream))
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(AcceptResult::WouldBlock)
            }
            Err(err) => Err(err),
        }
    }

    /// Whether the socket path on disk still refers to the exact `(dev, ino)` we bound.
    pub(crate) fn still_bound(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            meta.file_type().is_socket() && (meta.dev(), meta.ino()) == self.bound_id
        })
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        // `_lock_file` is still held open while `Drop::drop` runs, so checking `(dev, ino)`
        // and unlinking here cannot race with another daemon binding the same socket path.
        if self.still_bound() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Validate `socket_path`, pin its private `0o700` parent directory, acquire the single-instance
/// `.lock` via non-blocking `flock`, clean up any stale socket file, and bind the listener.
pub(crate) fn bind(socket_path: &Path) -> io::Result<BindOutcome> {
    let (parent, file_name) = validate_socket_path(socket_path)?;
    let (dir_fd, dir_id) = open_or_create_private_parent(parent)?;

    let lock_file = open_lock_file(&dir_fd, file_name)?;
    if !try_lock_exclusive(&lock_file)? {
        return Ok(BindOutcome::AlreadyRunning);
    }

    let c_sock_name = os_str_to_cstring(file_name)?;
    remove_stale_socket(&dir_fd, &c_sock_name)?;
    verify_parent_unchanged(parent, dir_id)?;

    // Reject if `socket_path` resolves to something outside `dir_fd` (e.g. a swapped ancestor).
    match fs::symlink_metadata(socket_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "socket path resolved unexpectedly outside pinned parent directory",
            ));
        }
        Err(err) => return Err(err),
    }

    let listener = UnixListener::bind(socket_path)?;
    let bind_result = (|| -> io::Result<(u64, u64)> {
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let meta = fs::symlink_metadata(socket_path)?;
        if !meta.file_type().is_socket() {
            return Err(io::Error::other("bound path is not a Unix socket"));
        }
        let bound_id = (meta.dev(), meta.ino());
        let st = fstatat_nofollow(dir_fd.as_raw_fd(), &c_sock_name)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK || stat_id(&st) != bound_id {
            return Err(io::Error::other(
                "bound socket inode does not match pinned parent directory",
            ));
        }
        Ok(bound_id)
    })();

    let bound_id = match bind_result {
        Ok(id) => id,
        Err(err) => {
            let _ = unlink_if_socket(&dir_fd, &c_sock_name);
            return Err(err);
        }
    };

    Ok(BindOutcome::Bound(BoundSocket {
        listener,
        path: socket_path.to_path_buf(),
        bound_id,
        _lock_file: lock_file,
    }))
}

fn validate_socket_path(socket_path: &Path) -> io::Result<(&Path, &OsStr)> {
    let raw = socket_path.as_os_str().as_bytes();
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path must not be empty",
        ));
    }
    if raw.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path must not contain NUL bytes",
        ));
    }
    if raw.len() > MAX_SOCKET_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "socket path length {} exceeds {MAX_SOCKET_PATH_BYTES}-byte limit",
                raw.len()
            ),
        ));
    }
    if raw.ends_with(b"/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path must name a file, not a directory",
        ));
    }
    if socket_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path must not contain parent-directory traversal",
        ));
    }
    let Some(Component::Normal(file_name)) = socket_path.components().next_back() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path must end with a normal file name",
        ));
    };
    let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path must include a parent directory",
        ));
    };
    Ok((parent, file_name))
}

fn open_or_create_private_parent(parent: &Path) -> io::Result<(OwnedFd, (u64, u64))> {
    let dir_fd = match open_dir_nofollow(parent) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => create_leaf_private_dir(parent)?,
        Err(err) => return Err(err),
    };
    let st = fstat_fd(dir_fd.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket parent is not a directory",
        ));
    }
    let euid = current_euid();
    if st.st_uid != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "socket parent directory is owned by uid {}, expected {euid}",
                st.st_uid
            ),
        ));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "socket parent directory has unsafe mode {:o}; expected 0700",
                st.st_mode & 0o7777
            ),
        ));
    }
    let dir_id = stat_id(&st);
    verify_parent_unchanged(parent, dir_id)?;
    Ok((dir_fd, dir_id))
}

fn create_leaf_private_dir(parent: &Path) -> io::Result<OwnedFd> {
    let Some(Component::Normal(leaf)) = parent.components().next_back() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket parent directory must end with a normal directory name",
        ));
    };
    let grandparent = match parent.parent() {
        Some(gp) if !gp.as_os_str().is_empty() => gp,
        _ => Path::new("."),
    };
    let gp_fd = open_dir_nofollow(grandparent)?;
    let c_leaf = os_str_to_cstring(leaf)?;
    // SAFETY: `c_leaf` is NUL-terminated and `gp_fd` is an open directory descriptor.
    let rc = unsafe { libc::mkdirat(gp_fd.as_raw_fd(), c_leaf.as_ptr(), 0o700) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err);
        }
    }
    // SAFETY: `c_leaf` is NUL-terminated and `gp_fd` is an open directory descriptor.
    let fd = unsafe { libc::openat(gp_fd.as_raw_fd(), c_leaf.as_ptr(), DIR_OPEN_FLAGS) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and has no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = os_str_to_cstring(path.as_os_str())?;
    // SAFETY: `c_path` is a valid NUL-terminated string.
    let fd = unsafe { libc::open(c_path.as_ptr(), DIR_OPEN_FLAGS) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and has no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn verify_parent_unchanged(parent: &Path, expected_id: (u64, u64)) -> io::Result<()> {
    let meta = fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket parent directory must not be a symlink",
        ));
    }
    if (meta.dev(), meta.ino()) != expected_id {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket parent directory changed concurrently",
        ));
    }
    Ok(())
}

fn open_lock_file(dir_fd: &OwnedFd, socket_name: &OsStr) -> io::Result<File> {
    let mut lock_bytes = socket_name.as_bytes().to_vec();
    lock_bytes.extend_from_slice(b".lock");
    let c_lock = CString::new(lock_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "lock name contains NUL byte"))?;
    // SAFETY: `c_lock` is NUL-terminated and `dir_fd` is an open directory descriptor;
    // `LOCK_FILE_MODE` is passed as `c_uint` matching C varargs promotion for `mode_t`.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_lock.as_ptr(),
            LOCK_OPEN_FLAGS,
            LOCK_FILE_MODE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and has no other owner.
    let file = unsafe { File::from_raw_fd(fd) };
    let st = fstat_fd(file.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket lock path is not a regular file",
        ));
    }
    if st.st_uid != current_euid() || (st.st_mode & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket lock file has unsafe ownership or permissions",
        ));
    }
    Ok(file)
}

fn try_lock_exclusive(lock_file: &File) -> io::Result<bool> {
    loop {
        // SAFETY: `lock_file` holds a valid open file descriptor.
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Ok(false);
        }
        return Err(err);
    }
}

fn remove_stale_socket(dir_fd: &OwnedFd, c_sock_name: &CStr) -> io::Result<()> {
    match fstatat_nofollow(dir_fd.as_raw_fd(), c_sock_name) {
        Ok(st) => {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "refusing to unlink non-socket entry at socket path",
                ));
            }
            // SAFETY: `c_sock_name` is NUL-terminated and `dir_fd` is our pinned private directory.
            let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_sock_name.as_ptr(), 0) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err);
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn unlink_if_socket(dir_fd: &OwnedFd, c_sock_name: &CStr) -> io::Result<()> {
    if let Ok(st) = fstatat_nofollow(dir_fd.as_raw_fd(), c_sock_name)
        && (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
    {
        // SAFETY: `c_sock_name` is NUL-terminated and `dir_fd` is our pinned private directory.
        let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_sock_name.as_ptr(), 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn is_same_uid_peer(stream: &UnixStream) -> bool {
    peer_uid(stream).is_ok_and(|uid| uid == current_euid())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` is writable memory of size `len` for `SO_PEERCRED` on `stream`'s descriptor.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::other("unexpected SO_PEERCRED payload length"));
    }
    Ok(cred.uid)
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: `euid` and `egid` are valid writable pointers for `getpeereid`.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(euid)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
fn peer_uid(_stream: &UnixStream) -> io::Result<libc::uid_t> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "peer UID authentication is unsupported on this platform",
    ))
}

fn current_euid() -> libc::uid_t {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

fn os_str_to_cstring(value: &OsStr) -> io::Result<CString> {
    CString::new(value.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))
}

fn fstat_fd(fd: libc::c_int) -> io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `st` points to writable memory for `libc::stat`.
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded and initialized `st`.
    Ok(unsafe { st.assume_init() })
}

fn fstatat_nofollow(dir_fd: libc::c_int, name: &CStr) -> io::Result<libc::stat> {
    let mut st = MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `name` is NUL-terminated and `st` points to writable memory for `libc::stat`.
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    Ok(unsafe { st.assume_init() })
}

#[allow(clippy::unnecessary_cast)]
fn stat_id(st: &libc::stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "tcs-sock-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn refuses_non_socket_file_at_socket_path() {
        let dir = TempDir::new("nonsock");
        let target = dir.0.join("v1.sock");
        fs::write(&target, b"keep-me").unwrap();
        let err = match bind(&target) {
            Ok(_) => panic!("must refuse existing regular file"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"keep-me");
    }

    #[test]
    fn refuses_overlong_socket_path() {
        let long = PathBuf::from(format!("/{}/v1.sock", "a".repeat(MAX_SOCKET_PATH_BYTES)));
        let err = match bind(&long) {
            Ok(_) => panic!("must reject >100-byte socket path"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn creates_missing_leaf_dir_with_0700_and_cleans_up_socket_on_drop() {
        let dir = TempDir::new("leaf");
        let sock = dir.0.join("sub/v1.sock");
        let bound = match bind(&sock).expect("bind in new leaf") {
            BindOutcome::Bound(bound) => bound,
            BindOutcome::AlreadyRunning => panic!("unexpected lock contention"),
        };
        let parent_mode = fs::symlink_metadata(sock.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(parent_mode, 0o700);
        let sock_mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);
        assert!(bound.still_bound());
        drop(bound);
        assert!(!sock.exists(), "clean drop must unlink owned socket");
    }
}
