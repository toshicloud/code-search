//! One connection per invocation. The daemon checks the peer UID on accept;
//! protocol v2 authenticates the daemon by matching its ping to the sibling token.
use std::env;
use std::fs;
use std::io::{self, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

use super::Options;
use crate::protocol::{
    FrameRead, MAX_FRAME_BYTES, PROTOCOL_VERSION, Request, Response, read_line_capped,
};
use crate::socket::MAX_SOCKET_PATH_BYTES;

pub(super) fn socket_path(options: &Options) -> Option<PathBuf> {
    if let Some(path) = &options.socket {
        return Some(path.clone());
    }
    if let Ok(value) = env::var("TOSHI_CODE_SEARCH_SHARED_DAEMON")
        && ["0", "false", "no", "off"]
            .iter()
            .any(|v| value.trim().eq_ignore_ascii_case(v))
    {
        return None;
    }
    if let Some(path) = env::var_os("TOSHI_CODE_SEARCH_SOCKET").filter(|p| !p.is_empty()) {
        return Some(path.into());
    }
    let dir = PathBuf::from(env::var_os("XDG_RUNTIME_DIR")?);
    if !dir.is_absolute()
        || dir.components().any(|part| part == Component::ParentDir)
        || !dir.is_dir()
    {
        return None;
    }
    let path = dir.join("toshi-index/v1.sock");
    (path.as_os_str().len() <= MAX_SOCKET_PATH_BYTES).then_some(path)
}

fn token(path: &Path) -> io::Result<String> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing socket directory"))?;
    let dir = fs::symlink_metadata(parent)?;
    let owner = dir.uid();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if owner != fs::metadata("/proc/self")?.uid() {
        return Err(io::Error::other("socket directory belongs to another user"));
    }
    if !dir.is_dir() || dir.mode() & 0o077 != 0 {
        return Err(io::Error::other("socket directory must be private (0700)"));
    }
    let socket = fs::symlink_metadata(path)?;
    if !socket.file_type().is_socket() || socket.uid() != owner || socket.mode() & 0o077 != 0 {
        return Err(io::Error::other("expected a private Unix socket"));
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".token");
    let file = fs::symlink_metadata(&name)?;
    if !file.is_file() || file.uid() != owner || file.mode() & 0o077 != 0 || file.len() > 256 {
        return Err(io::Error::other("expected a private socket token file"));
    }
    let raw = fs::read_to_string(name)?;
    let token = raw.trim_end_matches(['\r', '\n']);
    if token.len() < 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("invalid socket token"));
    }
    Ok(token.into())
}

fn authenticated(path: &Path) -> io::Result<BufReader<UnixStream>> {
    let expected = token(path)?;
    let mut reader = BufReader::new(UnixStream::connect(path)?);
    let response = call(
        &mut reader,
        &Request {
            id: 1,
            method: "ping".into(),
            params: json!({}),
        },
    )?;
    let result = response.result;
    if response.error.is_some()
        || result["ok"] != true
        || result["protocol"] != PROTOCOL_VERSION
        || result["version"] != env!("CARGO_PKG_VERSION")
    {
        return Err(io::Error::other(
            "incompatible daemon; restart it or use --standalone",
        ));
    }
    if result["token"] != expected {
        return Err(io::Error::other("daemon token mismatch"));
    }
    Ok(reader)
}

fn not_ready(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}

pub(super) fn connect(path: &Path, no_spawn: bool) -> io::Result<BufReader<UnixStream>> {
    if path.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
        return Err(io::Error::other("socket path exceeds 100 bytes"));
    }
    match authenticated(path) {
        Err(err) if !no_spawn && not_ready(&err) => {}
        result => return result,
    }
    let mut child = Command::new(env::current_exe()?)
        .args(["serve", "--socket"])
        .arg(path)
        .args(["--idle-secs", "600"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        std::thread::sleep(Duration::from_millis(25));
        match authenticated(path) {
            Err(err) if not_ready(&err) => {
                if let Some(status) = child.try_wait()?
                    && !status.success()
                {
                    return Err(io::Error::other(format!(
                        "daemon exited with {status}; check the socket directory"
                    )));
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("daemon not ready: {err}"),
                    ));
                }
            }
            result => return result,
        }
    }
}

pub(super) fn call(reader: &mut BufReader<UnixStream>, request: &Request) -> io::Result<Response> {
    let timeout = Duration::from_secs(if request.method == "ping" { 5 } else { 120 });
    let stream = reader.get_mut();
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut bytes = serde_json::to_vec(request)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(io::Error::other("request exceeds frame limit"));
    }
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    let response: Response = match read_line_capped(reader, MAX_FRAME_BYTES)? {
        FrameRead::Line(line) => serde_json::from_slice(&line)?,
        FrameRead::TooLarge => return Err(io::Error::other("response exceeds frame limit")),
        FrameRead::Eof => return Err(io::Error::other("daemon closed the connection")),
    };
    if response.id != request.id {
        return Err(io::Error::other("unexpected daemon response id"));
    }
    Ok(response)
}
