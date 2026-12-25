//! Child process ownership, `ping` handshake negotiation, and pipe draining.

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::protocol::{PROTOCOL_VERSION, frame, read_responses};
use crate::{Action, ClientConfig, Dispatch, Pending, QUEUE_SIZE, SpawnLimits, lock, next_id};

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

pub(crate) struct Connection {
    child: Child,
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

impl Connection {
    pub(crate) fn spawn(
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
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (writer, frames) = mpsc::sync_channel(QUEUE_SIZE);
        let mut connection = Self {
            child,
            pending: Pending::default(),
            writer,
            stderr: Stderr::default(),
            config: config.clone(),
        };
        if let Err(err) = connection.start_io(dispatch, frames) {
            connection.stop();
            return Err(io::Error::other(
                connection.stderr.diagnostic(&err.to_string()),
            ));
        }
        Ok(connection)
    }

    fn start_io(&mut self, dispatch: &Dispatch, frames: mpsc::Receiver<Vec<u8>>) -> io::Result<()> {
        self.stderr
            .drain(self.child.stderr.take().expect("piped stderr"))?;
        let mut stdin = self.child.stdin.take().expect("piped stdin");
        let stdout = self.child.stdout.take().expect("piped stdout");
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
                let _ = read_responses(stdout, &reading);
                lock(&reading).remove(&ping);
                let _ = reader_done.send(Action::Closed(reading));
            })?;
        thread::Builder::new()
            .name("search-writer".into())
            .spawn(move || {
                for frame in frames {
                    if stdin.write_all(&frame).is_err() {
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
        if response.error.is_some() || result.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(io::Error::other(format!(
                "invalid {} ping response",
                self.config.binary_label
            )));
        }
        Ok(())
    }

    pub(crate) fn shutdown(mut self) {
        if let Ok(bytes) = frame(next_id(), "shutdown", json!({})) {
            let _ = self.writer.try_send(bytes);
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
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
            child,
            pending: Pending::default(),
            writer,
            stderr: Stderr::default(),
            config,
        }
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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
