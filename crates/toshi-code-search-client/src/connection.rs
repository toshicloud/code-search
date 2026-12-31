//! Transport ownership (stdio child process or shared Unix domain socket),
//! peer ownership/token verification, `ping` handshake negotiation, and pipe draining.

#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::BufReader;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::protocol::{PROTOCOL_VERSION, RpcResponse, frame, read_responses};
#[cfg(unix)]
use crate::protocol::{read_one_unix_response_before, read_responses_buffered};
use crate::{
    Action, ClientConfig, Dispatch, MAX_SOCKET_PATH_BYTES, Pending, QUEUE_SIZE, SpawnLimits, lock,
    next_id,
};

const STDERR_LIMIT: usize = 4096;
#[cfg(unix)]
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(unix)]
const MAX_TOKEN_FILE_BYTES: u64 = 256;

#[derive(Default)]
struct Stderr {
    tail: Arc<Mutex<Vec<u8>>>,
    done: Option<mpsc::Receiver<()>>,
}

impl Stderr {
    fn drain(&mut self, mut pipe: impl Read + Send + 'static) -> io::Result<()> {
        let tail = self.tail.clone();
        let (done, rx) = mpsc::channel();
        thread::Builder::new()
            .name("search-stderr".into())
            .spawn(move || {
                let mut buf = [0; STDERR_LIMIT];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let mut bytes = lock(&tail);
                            let excess = (bytes.len() + n).saturating_sub(STDERR_LIMIT);
                            bytes.drain(..excess);
                            bytes.extend_from_slice(&buf[..n]);
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                let _ = done.send(());
            })?;
        self.done = Some(rx);
        Ok(())
    }

    fn diagnostic(&mut self, message: &str) -> String {
        // A descendant can inherit the pipe. Never join its reader indefinitely.
        if let Some(done) = self.done.take() {
            let _ = done.recv_timeout(Duration::from_millis(50));
        }
        let bytes = lock(&self.tail);
        let text = String::from_utf8_lossy(&bytes);
        if text.trim().is_empty() {
            message.to_owned()
        } else {
            format!("{message}; stderr: {}", text.trim())
        }
    }
}

enum Transport {
    Stdio(Child),
    #[cfg(unix)]
    Unix(UnixStream),
}

pub(crate) struct Connection {
    transport: Transport,
    pub(crate) pending: Pending,
    pub(crate) writer: mpsc::SyncSender<Vec<u8>>,
    stderr: Stderr,
    config: Arc<ClientConfig>,
}

pub(crate) fn spawn_args_with_limits(config: &ClientConfig, limits: SpawnLimits) -> Vec<String> {
    let mut args = vec![
        "serve".to_owned(),
        "--idle-secs".to_owned(),
        config.idle_secs.to_string(),
    ];
    if let Some(pool_capacity) = limits.pool_capacity {
        args.push("--pool-capacity".to_owned());
        args.push(pool_capacity.to_string());
    }
    if let Some(prewarm_max_bytes) = limits.prewarm_max_bytes {
        args.push("--prewarm-max-bytes".to_owned());
        args.push(prewarm_max_bytes.to_string());
    }
    args
}

#[cfg(unix)]
pub(crate) fn spawn_socket_args(
    config: &ClientConfig,
    limits: SpawnLimits,
    socket_path: &Path,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = spawn_args_with_limits(config, limits)
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(OsString::from("--socket"));
    args.push(socket_path.as_os_str().to_owned());
    args
}

#[cfg(unix)]
fn validate_socket_path(socket_path: &Path) -> io::Result<()> {
    let bytes = socket_path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() > MAX_SOCKET_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Unix domain socket path",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn token_path_for(socket_path: &Path) -> Option<PathBuf> {
    let parent = socket_path.parent().filter(|p| !p.as_os_str().is_empty())?;
    let mut name = socket_path.file_name()?.to_os_string();
    name.push(".token");
    Some(parent.join(name))
}

#[cfg(unix)]
enum PreConnect {
    /// Socket, private parent dir, ownership, and `.token` file all passed verification.
    Ready(String),
    /// Parent dir is safe (or leaf missing for daemon to create) and socket/token is not ready yet.
    NeedsSpawn,
}

/// Safe (`#![forbid(unsafe_code)]`) pre-connect validation of parent directory, socket inode,
/// ownership, and private `<socket_name>.token` file before connecting or sending any RPC.
#[cfg(unix)]
fn inspect_before_connect(socket_path: &Path) -> io::Result<PreConnect> {
    let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path missing parent directory",
        ));
    };
    let parent_meta = match fs::symlink_metadata(parent) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(PreConnect::NeedsSpawn),
        Err(err) => return Err(err),
    };
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket parent is a symlink or not a directory",
        ));
    }
    if (parent_meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket parent directory is not private (mode & 0o077 != 0)",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let self_uid = fs::metadata("/proc/self")?.uid();
        if parent_meta.uid() != self_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket parent directory is not owned by current effective UID",
            ));
        }
    }

    let sock_meta = match fs::symlink_metadata(socket_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(PreConnect::NeedsSpawn),
        Err(err) => return Err(err),
    };
    if sock_meta.file_type().is_symlink() || !sock_meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket path is a symlink or not a Unix socket",
        ));
    }
    if (sock_meta.mode() & 0o077) != 0 || sock_meta.uid() != parent_meta.uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket inode has unsafe permissions or mismatched owner",
        ));
    }

    let Some(token_path) = token_path_for(socket_path) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid socket file name",
        ));
    };
    let token_meta = match fs::symlink_metadata(&token_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(PreConnect::NeedsSpawn),
        Err(err) => return Err(err),
    };
    if token_meta.file_type().is_symlink() || !token_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket token path is a symlink or not a regular file",
        ));
    }
    if (token_meta.mode() & 0o077) != 0 || token_meta.uid() != parent_meta.uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket token file has unsafe permissions or mismatched owner",
        ));
    }
    if token_meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "socket token file exceeds size limit",
        ));
    }
    let raw = fs::read_to_string(&token_path)?;
    let token = raw.trim_end_matches(['\r', '\n']);
    if token.len() < 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "socket token file has invalid format",
        ));
    }
    Ok(PreConnect::Ready(token.to_owned()))
}

#[cfg(unix)]
fn connect_unix_bounded(socket_path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Unix socket connect timed out",
        ));
    }
    let path = socket_path.to_path_buf();
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("search-sock-connect".into())
        .spawn(move || {
            let res = UnixStream::connect(&path);
            let _ = tx.send(res);
        })?;
    match rx.recv_timeout(timeout) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Unix socket connect timed out",
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(
            "Unix socket connect helper terminated unexpectedly",
        )),
    }
}

#[cfg(unix)]
fn reap_detached_child(mut child: Child) {
    let _ = thread::Builder::new()
        .name("search-daemon-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
}

fn validate_ping_response(
    response: RpcResponse,
    label: &str,
    expected_version: Option<&str>,
    expected_token: Option<&str>,
) -> io::Result<()> {
    let result = response.result.unwrap_or_default();
    if result.get("protocol").and_then(Value::as_u64) != Some(u64::from(PROTOCOL_VERSION)) {
        let protocol = result
            .get("protocol")
            .map(ToString::to_string)
            .unwrap_or_else(|| "missing".into());
        return Err(io::Error::other(format!(
            "incompatible {label} protocol {protocol}; expected {PROTOCOL_VERSION}"
        )));
    }
    if let Some(want_ver) = expected_version
        && result.get("version").and_then(Value::as_str) != Some(want_ver)
    {
        let version = result
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("missing");
        return Err(io::Error::other(format!(
            "incompatible {label} version {version}; expected {want_ver}"
        )));
    }
    if let Some(want_token) = expected_token
        && result.get("token").and_then(Value::as_str) != Some(want_token)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{label} socket token mismatch"),
        ));
    }
    if response.error.is_some() || result.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(io::Error::other(format!("invalid {label} ping response")));
    }
    Ok(())
}

impl Connection {
    pub(crate) fn connect_or_spawn(
        bin: PathBuf,
        dispatch: &Dispatch,
        config: &Arc<ClientConfig>,
        limits: SpawnLimits,
        socket_path: Option<&Path>,
    ) -> io::Result<Self> {
        #[cfg(unix)]
        if let Some(socket_path) = socket_path
            && let Ok(conn) = Self::connect_unix(&bin, dispatch, config, limits, socket_path)
        {
            return Ok(conn);
        }
        #[cfg(not(unix))]
        let _ = socket_path;
        Self::spawn_stdio(bin, dispatch, config, limits)
    }

    #[cfg(unix)]
    fn connect_unix(
        bin: &Path,
        dispatch: &Dispatch,
        config: &Arc<ClientConfig>,
        limits: SpawnLimits,
        socket_path: &Path,
    ) -> io::Result<Self> {
        validate_socket_path(socket_path)?;
        let deadline = Instant::now() + config.ping_timeout;
        let (stream, expected_token) = match inspect_before_connect(socket_path)? {
            PreConnect::Ready(token) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match connect_unix_bounded(socket_path, remaining) {
                    Ok(stream) => (stream, token),
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        Self::spawn_and_connect_unix(bin, config, limits, socket_path, deadline)?
                    }
                    Err(err) => return Err(err),
                }
            }
            PreConnect::NeedsSpawn => {
                Self::spawn_and_connect_unix(bin, config, limits, socket_path, deadline)?
            }
        };
        Self::attach_unix(stream, dispatch, config, &expected_token)
    }

    #[cfg(unix)]
    fn spawn_and_connect_unix(
        bin: &Path,
        config: &ClientConfig,
        limits: SpawnLimits,
        socket_path: &Path,
        deadline: Instant,
    ) -> io::Result<(UnixStream, String)> {
        let mut command = Command::new(bin);
        command
            .args(spawn_socket_args(config, limits, socket_path))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // Detach from caller's process group so terminal SIGINT never kills the shared daemon.
            .process_group(0);
        let mut child = Some(command.spawn()?);
        let backoffs_ms = [10u64, 20, 40, 80, 100];
        let mut attempt = 0usize;
        let result = loop {
            let delay = Duration::from_millis(backoffs_ms[attempt.min(backoffs_ms.len() - 1)]);
            attempt += 1;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                thread::sleep(delay.min(remaining));
            }
            let connect_attempt = match inspect_before_connect(socket_path) {
                Ok(PreConnect::Ready(token)) => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    connect_unix_bounded(socket_path, rem).map(|stream| (stream, token))
                }
                Ok(PreConnect::NeedsSpawn) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "socket not ready"))
                }
                Err(err) => break Err(err),
            };
            match connect_attempt {
                Ok(pair) => break Ok(pair),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    if let Some(proc) = child.as_mut()
                        && let Ok(Some(status)) = proc.try_wait()
                    {
                        child = None;
                        if !status.success() {
                            break Err(io::Error::other(format!(
                                "socket daemon exited with status {status}"
                            )));
                        }
                        // Status 0 indicates another concurrent instance won the lock; keep waiting.
                    }
                    if Instant::now() >= deadline {
                        break Err(err);
                    }
                }
                Err(err) => break Err(err),
            }
        };
        if let Some(proc) = child {
            reap_detached_child(proc);
        }
        result
    }

    #[cfg(unix)]
    fn attach_unix(
        mut stream: UnixStream,
        dispatch: &Dispatch,
        config: &Arc<ClientConfig>,
        expected_token: &str,
    ) -> io::Result<Self> {
        let ping_deadline = Instant::now() + config.ping_timeout;
        let write_budget = ping_deadline.saturating_duration_since(Instant::now());
        if write_budget.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ping handshake timed out",
            ));
        }
        stream.set_write_timeout(Some(write_budget))?;

        let ping = next_id();
        let bytes = frame(ping, "ping", json!({})).expect("fixed ping frame");
        stream.write_all(&bytes)?;

        let mut reader = BufReader::new(stream.try_clone()?);
        let mut line = Vec::new();
        let response = read_one_unix_response_before(&mut reader, &mut line, ping_deadline)?;
        if response.id != ping {
            return Err(io::Error::other(format!(
                "unexpected {} ping response id",
                config.binary_label
            )));
        }
        validate_ping_response(
            response,
            &config.binary_label,
            Some(env!("CARGO_PKG_VERSION")),
            Some(expected_token),
        )?;

        // Clear the handshake read timeout BEFORE spawning the long-lived reader thread so
        // an in-progress blocking read never inherits the short ping timeout.
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT))?;

        let mut write_stream = stream.try_clone()?;
        let (writer, frames) = mpsc::sync_channel(QUEUE_SIZE);
        let mut connection = Self {
            transport: Transport::Unix(stream),
            pending: Pending::default(),
            writer,
            stderr: Stderr::default(),
            config: config.clone(),
        };
        let reading = connection.pending.clone();
        let writing = connection.pending.clone();
        let reader_done = dispatch.clone();
        let writer_done = dispatch.clone();
        let spawn_res = thread::Builder::new()
            .name("search-reader".into())
            .spawn(move || {
                let _ = read_responses_buffered(reader, &reading);
                let _ = reader_done.send(Action::Closed(reading));
            })
            .and_then(|_| {
                thread::Builder::new()
                    .name("search-writer".into())
                    .spawn(move || {
                        for frame in frames {
                            if write_stream.write_all(&frame).is_err() {
                                let _ = writer_done.send(Action::Closed(writing));
                                break;
                            }
                        }
                    })
            });
        if let Err(err) = spawn_res {
            connection.stop();
            return Err(err);
        }
        Ok(connection)
    }

    fn spawn_stdio(
        bin: PathBuf,
        dispatch: &Dispatch,
        config: &Arc<ClientConfig>,
        limits: SpawnLimits,
    ) -> io::Result<Self> {
        let mut command = Command::new(bin);
        command.args(spawn_args_with_limits(config, limits));
        // Linux servers get a signal when their parent dies; on macOS they have to be told whom to watch.
        if cfg!(target_os = "macos") {
            command.args(["--parent-pid", &std::process::id().to_string()]);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr_pipe = child.stderr.take().expect("piped stderr");
        let (writer, frames) = mpsc::sync_channel(QUEUE_SIZE);
        let mut connection = Self {
            transport: Transport::Stdio(child),
            pending: Pending::default(),
            writer,
            stderr: Stderr::default(),
            config: config.clone(),
        };
        if let Err(err) = connection
            .stderr
            .drain(stderr_pipe)
            .and_then(|()| connection.start_stdio_io(stdout, stdin, dispatch, frames))
        {
            connection.stop();
            return Err(io::Error::other(
                connection.stderr.diagnostic(&err.to_string()),
            ));
        }
        Ok(connection)
    }

    fn start_stdio_io<R, W>(
        &mut self,
        reader: R,
        mut writer: W,
        dispatch: &Dispatch,
        frames: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let reading = self.pending.clone();
        let writing = self.pending.clone();
        let reader_done = dispatch.clone();
        let writer_done = dispatch.clone();
        let ping = next_id();
        let (reply, rx) = mpsc::channel();
        lock(&self.pending).insert(ping, reply);

        // The supervisor itself is waiting for ping, so wake it directly on early EOF.
        thread::Builder::new()
            .name("search-reader".into())
            .spawn(move || {
                let _ = read_responses(reader, &reading);
                lock(&reading).remove(&ping);
                let _ = reader_done.send(Action::Closed(reading));
            })?;
        thread::Builder::new()
            .name("search-writer".into())
            .spawn(move || {
                for frame in frames {
                    if writer.write_all(&frame).is_err() {
                        let _ = writer_done.send(Action::Closed(writing));
                        break;
                    }
                }
            })?;
        let bytes = frame(ping, "ping", json!({})).expect("fixed ping frame");
        self.writer
            .try_send(bytes)
            .map_err(|_| io::Error::other("ping write failed"))?;
        let response = rx
            .recv_timeout(self.config.ping_timeout)
            .map_err(|err| io::Error::other(format!("ping failed: {err}")))?
            .map_err(io::Error::other)?;
        validate_ping_response(response, &self.config.binary_label, None, None)
    }

    pub(crate) fn shutdown(mut self) {
        match &mut self.transport {
            Transport::Stdio(child) => {
                if let Ok(bytes) = frame(next_id(), "shutdown", json!({})) {
                    let _ = self.writer.try_send(bytes);
                }
                let deadline = Instant::now() + Duration::from_secs(1);
                while Instant::now() < deadline {
                    match child.try_wait() {
                        Ok(Some(_)) => return,
                        Ok(None) => thread::sleep(Duration::from_millis(10)),
                        Err(_) => break,
                    }
                }
            }
            #[cfg(unix)]
            Transport::Unix(_) => {
                // Close only this client's stream so the shared daemon keeps serving peers.
                self.stop();
            }
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn test_with_writer(
        writer: mpsc::SyncSender<Vec<u8>>,
        config: Arc<ClientConfig>,
    ) -> Self {
        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        Self {
            transport: Transport::Stdio(child),
            pending: Pending::default(),
            writer,
            stderr: Stderr::default(),
            config,
        }
    }

    fn stop(&mut self) {
        match &mut self.transport {
            Transport::Stdio(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(unix)]
            Transport::Unix(stream) => {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.stop();
        let message = self
            .stderr
            .diagnostic(&format!("{} server disconnected", self.config.binary_label));
        for (_, reply) in lock(&self.pending).drain() {
            let _ = reply.send(Err(message.clone()));
        }
    }
}
