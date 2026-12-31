//! Transport ownership (stdio child process or shared Unix domain socket),
//! `ping` handshake negotiation, and pipe draining.

#[cfg(unix)]
use std::ffi::OsString;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::protocol::{PROTOCOL_VERSION, frame, read_responses};
use crate::{
    Action, ClientConfig, Dispatch, MAX_SOCKET_PATH_BYTES, Pending, QUEUE_SIZE, SpawnLimits, lock,
    next_id,
};

const STDERR_LIMIT: usize = 4096;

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
fn reap_detached_child(mut child: Child) {
    let _ = thread::Builder::new()
        .name("search-daemon-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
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
        let stream = match UnixStream::connect(socket_path) {
            Ok(stream) => stream,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Self::spawn_and_connect_unix(bin, config, limits, socket_path)?
            }
            Err(err) => return Err(err),
        };
        Self::attach_unix(stream, dispatch, config)
    }

    #[cfg(unix)]
    fn spawn_and_connect_unix(
        bin: &Path,
        config: &ClientConfig,
        limits: SpawnLimits,
        socket_path: &Path,
    ) -> io::Result<UnixStream> {
        let mut child = Some(
            Command::new(bin)
                .args(spawn_socket_args(config, limits, socket_path))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let deadline = Instant::now() + config.ping_timeout;
        let backoffs_ms = [10u64, 20, 40, 80, 100];
        let mut attempt = 0usize;
        let result = loop {
            let delay = Duration::from_millis(backoffs_ms[attempt.min(backoffs_ms.len() - 1)]);
            attempt += 1;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                thread::sleep(delay.min(remaining));
            }
            match UnixStream::connect(socket_path) {
                Ok(stream) => break Ok(stream),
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
        stream: UnixStream,
        dispatch: &Dispatch,
        config: &Arc<ClientConfig>,
    ) -> io::Result<Self> {
        let read_stream = stream.try_clone()?;
        let write_stream = stream.try_clone()?;
        let (writer, frames) = mpsc::sync_channel(QUEUE_SIZE);
        let mut connection = Self {
            transport: Transport::Unix(stream),
            pending: Pending::default(),
            writer,
            stderr: Stderr::default(),
            config: config.clone(),
        };
        if let Err(err) = connection.start_io(read_stream, write_stream, dispatch, frames, true) {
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
            .and_then(|()| connection.start_io(stdout, stdin, dispatch, frames, false))
        {
            connection.stop();
            return Err(io::Error::other(
                connection.stderr.diagnostic(&err.to_string()),
            ));
        }
        Ok(connection)
    }

    fn start_io<R, W>(
        &mut self,
        reader: R,
        mut writer: W,
        dispatch: &Dispatch,
        frames: mpsc::Receiver<Vec<u8>>,
        require_exact_version: bool,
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
        let result = response.result.unwrap_or_default();
        if result.get("protocol").and_then(Value::as_u64) != Some(u64::from(PROTOCOL_VERSION)) {
            let protocol = result
                .get("protocol")
                .map(ToString::to_string)
                .unwrap_or_else(|| "missing".into());
            return Err(io::Error::other(format!(
                "incompatible {} protocol {protocol}; expected {PROTOCOL_VERSION}",
                self.config.binary_label
            )));
        }
        if require_exact_version
            && result.get("version").and_then(Value::as_str) != Some(env!("CARGO_PKG_VERSION"))
        {
            let version = result
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("missing");
            return Err(io::Error::other(format!(
                "incompatible {} version {version}; expected {}",
                self.config.binary_label,
                env!("CARGO_PKG_VERSION")
            )));
        }
        if response.error.is_some() || result.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(io::Error::other(format!(
                "invalid {} ping response",
                self.config.binary_label
            )));
        }
        Ok(())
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
