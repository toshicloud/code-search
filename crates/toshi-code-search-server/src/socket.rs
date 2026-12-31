//! Secure per-user Unix domain socket listener, single-instance lock election,
//! private session token publication, and same-UID peer authentication for
//! shared `toshi-code-search serve --socket` daemons.

use std::ffi::{CStr, CString, OsStr};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Safe cross-platform byte ceiling for `sockaddr_un.sun_path` (104 on macOS, 108 on Linux).
pub(crate) const MAX_SOCKET_PATH_BYTES: usize = 100;

const PRIVATE_FILE_MODE: libc::c_uint = 0o600;
const DIR_OPEN_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const LOCK_OPEN_FLAGS: libc::c_int =
    libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const TOKEN_TMP_OPEN_FLAGS: libc::c_int =
    libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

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

/// Bound Unix domain socket together with its pinned parent directory, session token,
/// and exclusive instance lock file.
///
/// The lock file remains open until after [`Drop`] checks `(dev, ino)` relative to
/// `dir_fd` and unlinks both the socket and token file via `unlinkat`, preventing
/// races with newly spawned daemons or replaced ancestor directories.
pub(crate) struct BoundSocket {
    listener: UnixListener,
    dir_fd: OwnedFd,
    sock_name: CString,
    token_name: CString,
    path: PathBuf,
    bound_id: (u64, u64),
    token_id: (u64, u64),
    token: String,
    _lock_file: File,
}

impl BoundSocket {
    /// Session token written to `<socket_name>.token` (`0o600`) and returned in `"ping"`.
    pub(crate) fn token(&self) -> &str {
        &self.token
    }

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

    /// Whether the socket entry inside our pinned `dir_fd` AND the visible path still
    /// refer to the exact `(dev, ino)` we bound.
    pub(crate) fn still_bound(&self) -> bool {
        let pinned_ok =
            fstatat_nofollow(self.dir_fd.as_raw_fd(), &self.sock_name).is_ok_and(|st| {
                (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK && stat_id(&st) == self.bound_id
            });
        if !pinned_ok {
            return false;
        }
        fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            meta.file_type().is_socket() && (meta.dev(), meta.ino()) == self.bound_id
        })
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        // Anchor all cleanup strictly to `self.dir_fd` while `_lock_file` is still held,
        // never performing path-based unlink that could follow a replaced ancestor symlink.
        unlink_if_matching(
            &self.dir_fd,
            &self.sock_name,
            libc::S_IFSOCK,
            Some(self.bound_id),
        );
        unlink_if_matching(
            &self.dir_fd,
            &self.token_name,
            libc::S_IFREG,
            Some(self.token_id),
        );
    }
}

/// Validate `socket_path`, pin its private `0o700` parent directory, acquire the single-instance
/// `.lock` via non-blocking `flock`, publish `<socket_name>.token` (`0o600`), clean up any stale
/// socket file, and bind the listener with `0o600` mode anchored to `dir_fd`.
pub(crate) fn bind(socket_path: &Path) -> io::Result<BindOutcome> {
    let (parent, file_name) = validate_socket_path(socket_path)?;
    let (dir_fd, dir_id) = open_or_create_private_parent(parent)?;

    let lock_file = open_lock_file(&dir_fd, file_name)?;
    if !try_lock_exclusive(&lock_file)? {
        return Ok(BindOutcome::AlreadyRunning);
    }

    let c_sock_name = os_str_to_cstring(file_name)?;
    let c_token_name = suffixed_cstring(file_name, b".token")?;
    // Validate the socket path and any preexisting token file before mutating anything on disk.
    check_socket_slot(&dir_fd, &c_sock_name)?;
    check_existing_token_file(&dir_fd, &c_token_name)?;
    let token = generate_session_token()?;
    let token_id = write_token_file(&dir_fd, file_name, &c_token_name, &token)?;

    let bind_result = (|| -> io::Result<(UnixListener, (u64, u64))> {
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
        let st_before_chmod = fstatat_nofollow(dir_fd.as_raw_fd(), &c_sock_name)?;
        if (st_before_chmod.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(io::Error::other(
                "bound entry in pinned parent directory is not a Unix socket",
            ));
        }
        let bound_id = stat_id(&st_before_chmod);
        let meta = fs::symlink_metadata(socket_path)?;
        if !meta.file_type().is_socket() || (meta.dev(), meta.ino()) != bound_id {
            return Err(io::Error::other(
                "bound socket inode does not match pinned parent directory",
            ));
        }

        fchmodat_socket(&dir_fd, &c_sock_name)?;
        let st_after_chmod = fstatat_nofollow(dir_fd.as_raw_fd(), &c_sock_name)?;
        if (st_after_chmod.st_mode & libc::S_IFMT) != libc::S_IFSOCK
            || stat_id(&st_after_chmod) != bound_id
            || st_after_chmod.st_uid != current_euid()
            || (st_after_chmod.st_mode & 0o077) != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "bound socket failed post-chmod ownership or permission check",
            ));
        }
        listener.set_nonblocking(true)?;
        Ok((listener, bound_id))
    })();

    let (listener, bound_id) = match bind_result {
        Ok(pair) => pair,
        Err(err) => {
            unlink_if_matching(&dir_fd, &c_sock_name, libc::S_IFSOCK, None);
            unlink_if_matching(&dir_fd, &c_token_name, libc::S_IFREG, Some(token_id));
            return Err(err);
        }
    };

    Ok(BindOutcome::Bound(BoundSocket {
        listener,
        dir_fd,
        sock_name: c_sock_name,
        token_name: c_token_name,
        path: socket_path.to_path_buf(),
        bound_id,
        token_id,
        token,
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
    let c_lock = suffixed_cstring(socket_name, b".lock")?;
    // SAFETY: `c_lock` is NUL-terminated and `dir_fd` is an open directory descriptor;
    // `PRIVATE_FILE_MODE` is passed as `c_uint` matching C varargs promotion for `mode_t`.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_lock.as_ptr(),
            LOCK_OPEN_FLAGS,
            PRIVATE_FILE_MODE,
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

fn check_socket_slot(dir_fd: &OwnedFd, c_sock_name: &CStr) -> io::Result<()> {
    match fstatat_nofollow(dir_fd.as_raw_fd(), c_sock_name) {
        Ok(st) if (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "refusing to unlink non-socket entry at socket path",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// If `<socket_name>.token` already exists inside `dir_fd`, refuse startup unless it is a
/// private (`0o600`), same-UID regular file containing only a valid 64-hex-char session token.
fn check_existing_token_file(dir_fd: &OwnedFd, c_token_name: &CStr) -> io::Result<()> {
    let st = match fstatat_nofollow(dir_fd.as_raw_fd(), c_token_name) {
        Ok(st) => st,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_uid != current_euid()
        || (st.st_mode & 0o077) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "refusing to overwrite non-regular or unsafe file at socket token path",
        ));
    }
    if st.st_size != 64 && st.st_size != 65 {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "refusing to overwrite unrelated file at socket token path",
        ));
    }
    // SAFETY: `c_token_name` is NUL-terminated and `dir_fd` is our pinned private directory.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_token_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and has no other owner.
    let file = unsafe { File::from_raw_fd(fd) };
    let open_st = fstat_fd(file.as_raw_fd())?;
    if (open_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || stat_id(&open_st) != stat_id(&st)
        || open_st.st_uid != current_euid()
        || (open_st.st_mode & 0o077) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "socket token file changed concurrently",
        ));
    }
    let mut buf = Vec::with_capacity(66);
    file.take(66).read_to_end(&mut buf)?;
    let valid_token = (buf.len() == 64 && buf.iter().all(u8::is_ascii_hexdigit))
        || (buf.len() == 65 && buf[64] == b'\n' && buf[..64].iter().all(u8::is_ascii_hexdigit));
    if !valid_token {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "refusing to overwrite unrelated file at socket token path",
        ));
    }
    Ok(())
}

fn generate_session_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Atomically publish `token` at `<socket_name>.token` (`0o600`) inside the pinned `dir_fd`.
fn write_token_file(
    dir_fd: &OwnedFd,
    socket_name: &OsStr,
    c_token_name: &CStr,
    token: &str,
) -> io::Result<(u64, u64)> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp_suffix = format!(".t.{}.{seq}", std::process::id());
    let c_tmp = suffixed_cstring(socket_name, tmp_suffix.as_bytes())?;

    // SAFETY: `c_tmp` is NUL-terminated and `dir_fd` is our pinned private directory;
    // `PRIVATE_FILE_MODE` is passed as `c_uint` matching C varargs promotion for `mode_t`.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            TOKEN_TMP_OPEN_FLAGS,
            PRIVATE_FILE_MODE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened exclusively and has no other owner.
    let mut tmp_file = unsafe { File::from_raw_fd(fd) };
    let write_res = (|| -> io::Result<(u64, u64)> {
        // SAFETY: `tmp_file` is an open regular file descriptor; enforce 0600 explicitly.
        if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        tmp_file.write_all(token.as_bytes())?;
        tmp_file.write_all(b"\n")?;
        tmp_file.flush()?;
        let st = fstat_fd(tmp_file.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || st.st_uid != current_euid()
            || (st.st_mode & 0o077) != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "token file has unsafe ownership or permissions",
            ));
        }
        Ok(stat_id(&st))
    })();

    let token_id = match write_res {
        Ok(id) => id,
        Err(err) => {
            drop(tmp_file);
            // SAFETY: `c_tmp` is NUL-terminated and `dir_fd` is our pinned private directory.
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err(err);
        }
    };
    drop(tmp_file);

    // SAFETY: `c_tmp` and `c_token_name` are NUL-terminated names in `dir_fd`.
    let rc = unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            dir_fd.as_raw_fd(),
            c_token_name.as_ptr(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `c_tmp` is NUL-terminated and `dir_fd` is our pinned private directory.
        unsafe {
            libc::unlinkat(dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(err);
    }

    let st = fstatat_nofollow(dir_fd.as_raw_fd(), c_token_name)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || stat_id(&st) != token_id
        || st.st_uid != current_euid()
        || (st.st_mode & 0o077) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "published token file changed unexpectedly",
        ));
    }
    Ok(token_id)
}

fn fchmodat_socket(dir_fd: &OwnedFd, c_sock_name: &CStr) -> io::Result<()> {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    // Linux rejects AT_SYMLINK_NOFOLLOW on fchmodat with ENOTSUP; `dir_fd` is already pinned
    // at 0700 under our exclusive flock and `c_sock_name` was verified S_IFSOCK via fstatat.
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    let flags = 0;

    // SAFETY: `c_sock_name` is NUL-terminated and `dir_fd` is our pinned private directory.
    let rc = unsafe { libc::fchmodat(dir_fd.as_raw_fd(), c_sock_name.as_ptr(), 0o600, flags) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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

fn unlink_if_matching(
    dir_fd: &OwnedFd,
    name: &CStr,
    expected_kind: libc::mode_t,
    expected_id: Option<(u64, u64)>,
) {
    if let Ok(st) = fstatat_nofollow(dir_fd.as_raw_fd(), name)
        && (st.st_mode & libc::S_IFMT) == expected_kind
        && expected_id.is_none_or(|id| stat_id(&st) == id)
    {
        // SAFETY: `name` is NUL-terminated and `dir_fd` is our pinned private directory.
        unsafe {
            libc::unlinkat(dir_fd.as_raw_fd(), name.as_ptr(), 0);
        }
    }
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

fn suffixed_cstring(base: &OsStr, suffix: &[u8]) -> io::Result<CString> {
    let mut bytes = base.as_bytes().to_vec();
    bytes.extend_from_slice(suffix);
    CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL byte"))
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
    use std::os::unix::fs::PermissionsExt;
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
        assert!(
            !dir.0.join("v1.sock.token").exists(),
            "failed bind must clean up published token file"
        );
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
    fn refuses_unrelated_or_symlink_token_file_without_overwriting() {
        let dir = TempDir::new("tokguard");
        let sock = dir.0.join("v1.sock");
        let tok = dir.0.join("v1.sock.token");

        // 1. Unrelated regular 0600 file at `<sock>.token` must be rejected untouched.
        fs::write(&tok, b"user-important-data\n").unwrap();
        fs::set_permissions(&tok, fs::Permissions::from_mode(0o600)).unwrap();
        let err = match bind(&sock) {
            Ok(_) => panic!("must refuse unrelated token file"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&tok).unwrap(), b"user-important-data\n");
        assert!(!sock.exists());

        // 2. World-readable (0644) 64-hex token file must also be rejected untouched.
        let hex64 = format!("{}\n", "a".repeat(64));
        fs::write(&tok, &hex64).unwrap();
        fs::set_permissions(&tok, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(bind(&sock).is_err());
        assert_eq!(fs::read_to_string(&tok).unwrap(), hex64);

        // 3. Symlink at `<sock>.token` must be rejected untouched.
        let victim = dir.0.join("victim");
        fs::write(&victim, b"do-not-clobber").unwrap();
        fs::remove_file(&tok).unwrap();
        std::os::unix::fs::symlink(&victim, &tok).unwrap();
        assert!(bind(&sock).is_err());
        assert!(fs::symlink_metadata(&tok).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&victim).unwrap(), b"do-not-clobber");
        fs::remove_file(&tok).unwrap();

        // 4. Valid private (0600) 64-hex token left by a crashed prior daemon may be replaced.
        fs::write(&tok, &hex64).unwrap();
        fs::set_permissions(&tok, fs::Permissions::from_mode(0o600)).unwrap();
        let bound = match bind(&sock).expect("valid prior token should be replaceable") {
            BindOutcome::Bound(bound) => bound,
            BindOutcome::AlreadyRunning => panic!("unexpected lock contention"),
        };
        assert_ne!(bound.token(), "a".repeat(64));
        drop(bound);
    }

    #[test]
    fn creates_missing_leaf_dir_with_0700_publishes_0600_token_and_cleans_up_on_drop() {
        let dir = TempDir::new("leaf");
        let sock = dir.0.join("sub/v1.sock");
        let token_path = dir.0.join("sub/v1.sock.token");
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
        let token_meta = fs::symlink_metadata(&token_path).unwrap();
        assert!(token_meta.file_type().is_file());
        assert_eq!(token_meta.permissions().mode() & 0o777, 0o600);
        let disk_token = fs::read_to_string(&token_path).unwrap();
        assert_eq!(disk_token.trim(), bound.token());
        assert_eq!(bound.token().len(), 64);
        assert!(bound.still_bound());
        drop(bound);
        assert!(!sock.exists(), "clean drop must unlink owned socket");
        assert!(
            !token_path.exists(),
            "clean drop must unlink owned token file"
        );
    }
}
