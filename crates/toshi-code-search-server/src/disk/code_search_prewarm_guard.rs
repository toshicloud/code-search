//! Daemon opt-in, eligibility and descriptor pinning for background walks.

use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

const PREWARM_ENV: &str = "TOSHI_CODE_SEARCH_PREWARM";

pub(super) fn prewarm_enabled() -> bool {
    prewarm_enabled_for(std::env::var(PREWARM_ENV).ok().as_deref())
}

pub(super) fn prewarm_enabled_for(value: Option<&str>) -> bool {
    !value.is_some_and(|s| {
        ["0", "false", "no", "off"]
            .iter()
            .any(|v| s.trim().eq_ignore_ascii_case(v))
    })
}

/// Folders too broad to be a project, whatever they hold.
pub(super) const BROAD_ROOTS: [&str; 7] =
    ["/tmp", "/var/tmp", "/var", "/etc", "/usr", "/opt", "/root"];
/// An entry that marks a folder as a project root.
const MARKERS: [&str; 14] = [
    ".git",
    ".jj",
    ".hg",
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "Makefile",
    "CMakeLists.txt",
    "flake.nix",
    "mise.toml",
    "toshi.json",
];

/// Whether the first positional command after the program name and global options is `serve`.
pub(crate) fn is_serve_argv<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut args = args.into_iter().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_ref().as_encoded_bytes() {
            b"" => continue,
            b"--" => break,
            b"--home" | b"--config" | b"--profile" | b"--log-level" | b"--log-format"
            | b"--dir" | b"-C" => {
                args.next();
            }
            [b'-', _, ..] => continue,
            positional => return positional == b"serve",
        }
    }
    false
}

/// Whether this process is the `serve` daemon.
pub(crate) fn is_serve_process() -> bool {
    is_serve_argv(std::env::args_os())
}

/// Open every component of canonical absolute path `canonical` from `/` with `O_NOFOLLOW | O_DIRECTORY`, so no
/// ancestor or leaf swapped for a symlink after canonicalization can redirect the pinned directory handle.
pub(crate) fn open_dir_nofollow(canonical: &Path) -> io::Result<OwnedFd> {
    let mut components = canonical.components();
    if components.next() != Some(Component::RootDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not absolute",
        ));
    }
    let mut cur = crate::disk::open_at(libc::AT_FDCWD, OsStr::new("/"), crate::disk::OPEN_FOLDER)?;
    for component in components {
        let Component::Normal(part) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is not canonical",
            ));
        };
        cur = crate::disk::open_at(cur.as_raw_fd(), part, crate::disk::OPEN_FOLDER)?;
    }
    Ok(cur)
}

/// Whether the pinned directory handle `dir` contains any project-root marker entry (checked via `fstatat` with
/// `AT_SYMLINK_NOFOLLOW`, never re-resolving by pathname).
fn has_marker_at(dir: &OwnedFd) -> bool {
    MARKERS.iter().any(|marker| {
        let Ok(name) = CString::new(*marker) else {
            return false;
        };
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `dir` is an open directory fd, `name` is NUL-terminated, and `st` is valid out memory.
        unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            ) == 0
        }
    })
}

/// Whether canonical path `real` is outside `/`, `home` (and its ancestors), and `BROAD_ROOTS`.
fn is_non_broad_root_with_home(real: &Path, home: Option<&Path>) -> bool {
    if real.parent().is_none() || home.is_some_and(|h| h == real || h.starts_with(real)) {
        return false;
    }
    !BROAD_ROOTS
        .iter()
        .map(Path::new)
        .any(|b| b == real || std::fs::canonicalize(b).is_ok_and(|c| c == real))
}

/// Whether `real` (a canonical path) and its securely opened handle `dir` may be pre-warmed given `home`.
pub(crate) fn is_prewarm_eligible_dir_with_home(
    real: &Path,
    dir: &OwnedFd,
    home: Option<&Path>,
) -> bool {
    is_non_broad_root_with_home(real, home) && has_marker_at(dir)
}

/// [`is_prewarm_eligible_dir_with_home`] with the `HOME` this process has.
pub(crate) fn is_prewarm_eligible_dir(real: &Path, dir: &OwnedFd) -> bool {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| std::fs::canonicalize(&h).unwrap_or(h));
    is_prewarm_eligible_dir_with_home(real, dir, home.as_deref())
}

/// Whether `real` (a canonical path) may be pre-warmed given `home`: not `/`, not `home` or one of its
/// ancestors, not a broad system folder, and holding a project marker.
#[cfg(test)]
pub(crate) fn is_prewarm_eligible_root_with_home(real: &Path, home: Option<&Path>) -> bool {
    is_non_broad_root_with_home(real, home)
        && MARKERS
            .iter()
            .any(|m| std::fs::symlink_metadata(real.join(m)).is_ok())
}
