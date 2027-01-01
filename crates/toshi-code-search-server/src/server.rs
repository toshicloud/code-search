//! Worker threads handle queued searches and outlines without blocking dispatchers.
//! Cancellation is registered before enqueueing, including for work not yet started.

use std::collections::{BTreeSet, HashMap, VecDeque};
#[cfg(unix)]
use std::io::BufReader;
use std::io::{self, Write};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(unix)]
use std::sync::Weak;
#[cfg(unix)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::disk;
use crate::disk::read_policy::effective_policy;
use crate::process_exit::{ExitDeadline, HARD_EXIT_AFTER, ParentGone};
use crate::workspace::FsError;
use crate::workspace::FsErrorKind;
use crate::workspace::{ReadPolicy, ToolCall};
use crate::workspace::{
    code_search::CodeSearchCache,
    pack::{
        CODE_SEARCH, CodeSearchArgs, CodeSearchServices, Done, Failure,
        code_search::{
            CancellableFs, SearchMode, code_search_args, resolve_search_folder,
            run_code_search_with_cancel,
        },
        fs::{Contents, DigestStatus, Fs, Stat, is_denied, is_not_found},
        provenance::Provenance,
        sandbox_fs,
    },
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::protocol::{
    CancelParams, FrameRead, GitSnapshotParams, HitSeed, InvalidateParams, MAX_FRAME_BYTES,
    OutlineParams, OutlineResult, PROTOCOL_VERSION, PROVENANCE_VERSION, PrewarmParams,
    ProvenanceBlock, Request, Response, SearchParams, SearchProvenance, SearchResult,
    read_line_capped, write_response,
};
use toshi_code_search::engine::is_denied_secret_path;

const MAX_SEARCHES: usize = 4;
const MAX_PENDING_SEARCHES: usize = 16;
#[cfg(unix)]
const MAX_SOCKET_SEARCHES: usize = 8;
#[cfg(unix)]
const MAX_SOCKET_PENDING_SEARCHES: usize = 64;
#[cfg(unix)]
const MAX_SOCKET_CLIENTS: usize = 64;
#[cfg(unix)]
const SOCKET_CLIENT_REPLY_QUEUE: usize = 64;
#[cfg(unix)]
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OUTLINE_CONTENT_BYTES: usize = 2 * 1024 * 1024;
/// The most hits a reply offers for follow-up by position.
const MAX_HIT_SEEDS: usize = 3;
const TICK: Duration = Duration::from_millis(200);
const STDIO_CONN_ID: u64 = 0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServeMode {
    Stdio,
    #[cfg(unix)]
    Socket,
}

impl ServeMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            #[cfg(unix)]
            Self::Socket => "socket",
        }
    }
}

fn write_response_bounded<W: Write>(writer: &mut W, resp: &Response) -> io::Result<()> {
    match write_response(writer, resp) {
        Err(error) if error.kind() == io::ErrorKind::InvalidData => write_response(
            writer,
            &Response::error(resp.id, "frame_too_large", "response exceeds frame limit"),
        ),
        result => result,
    }
}

enum ReplySink {
    Direct(Mutex<Box<dyn Write + Send>>),
    #[cfg(unix)]
    Channel {
        tx: mpsc::SyncSender<Response>,
        stream: UnixStream,
        server: Weak<Server>,
        conn_id: u64,
    },
}

impl ReplySink {
    fn new<W: Write + Send + 'static>(writer: W) -> Arc<Self> {
        Arc::new(Self::Direct(Mutex::new(Box::new(writer))))
    }

    #[cfg(unix)]
    fn socket(
        server: &Arc<Server>,
        conn_id: u64,
        write_stream: UnixStream,
    ) -> io::Result<Arc<Self>> {
        let shutdown_stream = write_stream.try_clone()?;
        write_stream.set_write_timeout(Some(SOCKET_WRITE_TIMEOUT))?;
        let (tx, rx) = mpsc::sync_channel::<Response>(SOCKET_CLIENT_REPLY_QUEUE);
        let writer_server = Arc::downgrade(server);
        let mut writer = write_stream;
        thread::Builder::new()
            .name(format!("search-writer-{conn_id}"))
            .spawn(move || {
                for resp in rx {
                    if write_response_bounded(&mut writer, &resp).is_err() {
                        let _ = writer.shutdown(Shutdown::Both);
                        if let Some(srv) = writer_server.upgrade() {
                            srv.cancel_connection(conn_id);
                        }
                        break;
                    }
                }
                let _ = writer.shutdown(Shutdown::Both);
            })?;
        Ok(Arc::new(Self::Channel {
            tx,
            stream: shutdown_stream,
            server: Arc::downgrade(server),
            conn_id,
        }))
    }

    fn send(&self, resp: Response) -> io::Result<()> {
        match self {
            Self::Direct(writer) => {
                let mut writer = writer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                write_response_bounded(&mut *writer, &resp)
            }
            #[cfg(unix)]
            Self::Channel {
                tx,
                stream,
                server,
                conn_id,
            } => match tx.try_send(resp) {
                Ok(()) => Ok(()),
                Err(mpsc::TrySendError::Full(_) | mpsc::TrySendError::Disconnected(_)) => {
                    let _ = stream.shutdown(Shutdown::Both);
                    if let Some(srv) = server.upgrade() {
                        srv.cancel_connection(*conn_id);
                    }
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "client reply queue full or closed",
                    ))
                }
            },
        }
    }
}

enum Incoming {
    Frame(Vec<u8>),
    TooLarge,
    Eof,
    IoError,
}

/// Requests from stdin, and the end of them, which `parent_gone` brings about too. Either end arms `exit` at once: the
/// thread that serves the requests may be stuck writing a reply no one reads.
fn input(exit: &ExitDeadline, parent_gone: Option<ParentGone>) -> mpsc::Receiver<Incoming> {
    let (tx, rx) = mpsc::sync_channel(16);
    if let Some(parent_gone) = parent_gone {
        let (tx, exit) = (tx.clone(), exit.clone());
        thread::spawn(move || {
            parent_gone();
            exit.arm();
            let _ = tx.send(Incoming::Eof);
        });
    }
    let exit = exit.clone();
    thread::spawn(move || {
        let mut reader = io::stdin().lock();
        loop {
            let incoming = match read_line_capped(&mut reader, MAX_FRAME_BYTES) {
                Ok(FrameRead::Line(bytes)) => Incoming::Frame(bytes),
                Ok(FrameRead::TooLarge) => Incoming::TooLarge,
                Ok(FrameRead::Eof) => Incoming::Eof,
                Err(_) => Incoming::IoError,
            };
            let done = matches!(incoming, Incoming::Eof | Incoming::IoError);
            if done {
                exit.arm();
            }
            if tx.send(incoming).is_err() || done {
                break;
            }
        }
    });
    rx
}

enum Work {
    Search(SearchParams),
    Outline(OutlineParams),
    GitSnapshot(GitSnapshotParams),
}

type RequestKey = (u64, u64);

struct QueuedRequest {
    conn_id: u64,
    id: u64,
    work: Work,
    cancelled: Arc<AtomicBool>,
    sink: Arc<ReplySink>,
}

#[derive(Default)]
struct Queue {
    pending: VecDeque<QueuedRequest>,
    cancels: HashMap<RequestKey, Arc<AtomicBool>>,
    stopping: bool,
}

struct Server {
    queue: Mutex<Queue>,
    ready: Condvar,
    in_flight: AtomicUsize,
    last_activity: Mutex<Instant>,
    cache: CodeSearchCache,
    freshness: disk::freshness::DiskFreshnessStore,
    mode: ServeMode,
    max_pending: usize,
    socket_token: Option<String>,
}

impl Server {
    fn new(mode: ServeMode, max_pending: usize, socket_token: Option<String>) -> Self {
        Self {
            queue: Mutex::default(),
            ready: Condvar::new(),
            in_flight: AtomicUsize::new(0),
            last_activity: Mutex::new(Instant::now()),
            cache: new_server_cache(),
            freshness: disk::freshness::DiskFreshnessStore::default(),
            mode,
            max_pending,
            socket_token,
        }
    }

    fn touch(&self) {
        *self
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    fn process_queue(&self) {
        loop {
            let mut queue = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while queue.pending.is_empty() && !queue.stopping {
                queue = self
                    .ready
                    .wait(queue)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            if queue.stopping {
                return;
            }
            let QueuedRequest {
                conn_id,
                id,
                work,
                cancelled,
                sink,
            } = queue.pending.pop_front().unwrap();
            drop(queue);
            let response = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if cancelled.load(Ordering::Relaxed) {
                    return Response::error(id, "cancelled", "search cancelled");
                }
                match work {
                    Work::Search(params) => {
                        search(&self.cache, &self.freshness, id, params, &cancelled)
                    }
                    Work::Outline(params) => {
                        let outline = crate::outline::render_ast_outline(
                            &params.path,
                            &params.content,
                            params.max_bytes,
                        );
                        Response::success(id, json!(OutlineResult { outline }))
                    }
                    Work::GitSnapshot(params) => handle_git_snapshot(id, params),
                }
            }))
            .unwrap_or_else(|_| Response::error(id, "internal", "search failed"));
            let mut queue = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let was_cancelled = queue
                .cancels
                .remove(&(conn_id, id))
                .is_none_or(|flag| flag.load(Ordering::Relaxed));
            drop(queue);
            let _ = sink.send(if was_cancelled {
                Response::error(id, "cancelled", "search cancelled")
            } else {
                response
            });
            self.touch();
            self.in_flight.fetch_sub(1, Ordering::Release);
            self.ready.notify_all();
        }
    }

    #[cfg(unix)]
    fn cancel_connection(&self, conn_id: u64) {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (&(cid, _), flag) in &queue.cancels {
            if cid == conn_id {
                flag.store(true, Ordering::Relaxed);
            }
        }
        let before = queue.pending.len();
        let mut removed_keys = Vec::new();
        queue.pending.retain(|item| {
            if item.conn_id == conn_id {
                removed_keys.push((item.conn_id, item.id));
                false
            } else {
                true
            }
        });
        let removed = before - queue.pending.len();
        for key in removed_keys {
            queue.cancels.remove(&key);
        }
        if removed > 0 {
            self.in_flight.fetch_sub(removed, Ordering::Release);
            self.ready.notify_all();
        }
    }

    fn stop(&self) {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        queue.stopping = true;
        for flag in queue.cancels.values() {
            flag.store(true, Ordering::Relaxed);
        }
        let dropped = queue.pending.len();
        let mut dropped_keys = Vec::with_capacity(dropped);
        for item in queue.pending.drain(..) {
            dropped_keys.push((item.conn_id, item.id));
        }
        for key in dropped_keys {
            queue.cancels.remove(&key);
        }
        self.in_flight.fetch_sub(dropped, Ordering::Release);
        self.ready.notify_all();
    }

    fn dispatch(
        &self,
        conn_id: u64,
        sink: &Arc<ReplySink>,
        request: Request,
    ) -> Result<Option<Response>, Response> {
        let Request { id, method, params } = request;
        if !params.is_object() {
            return Err(Response::error(
                id,
                "invalid_argument",
                "expected params object",
            ));
        }
        let result = match method.as_str() {
            "ping" => match &self.socket_token {
                Some(token) => json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "protocol": PROTOCOL_VERSION,
                    "mode": self.mode.as_str(),
                    "token": token,
                }),
                None => json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "protocol": PROTOCOL_VERSION,
                    "mode": self.mode.as_str(),
                }),
            },
            "prewarm" => {
                let params: PrewarmParams = decode(id, params)?;
                match params.sandbox {
                    Some(policy) => {
                        disk::prewarm(&params.cwd, policy);
                        json!({"ok": true})
                    }
                    // What the coming session may read isn't known, so nothing is walked for it.
                    None => json!({"ok": true, "skipped": "no_policy"}),
                }
            }
            "invalidate" => {
                let params = decode(id, params)?;
                invalidate(&self.cache, &self.freshness, params);
                json!({"ok": true})
            }
            "cancel" => {
                let params: CancelParams = decode(id, params)?;
                let queue = self
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let flag = queue.cancels.get(&(conn_id, params.request_id));
                if let Some(flag) = flag {
                    flag.store(true, Ordering::Relaxed);
                }
                json!({"cancelled": flag.is_some()})
            }
            "search" | "outline" | "git_snapshot" => {
                let work = match method.as_str() {
                    "outline" => {
                        let params: OutlineParams = decode(id, params)?;
                        if params.content.len() > MAX_OUTLINE_CONTENT_BYTES {
                            return Ok(Some(Response::success(
                                id,
                                json!(OutlineResult { outline: None }),
                            )));
                        }
                        Work::Outline(params)
                    }
                    "git_snapshot" => Work::GitSnapshot(decode(id, params)?),
                    _ => Work::Search(decode(id, params)?),
                };
                let mut queue = self
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if queue.stopping {
                    return Err(Response::error(id, "unavailable", "server stopping"));
                }
                let key = (conn_id, id);
                if queue.cancels.contains_key(&key) {
                    return Err(Response::error(
                        id,
                        "invalid_argument",
                        "duplicate search id",
                    ));
                }
                if queue.pending.len() >= self.max_pending {
                    return Err(Response::error(id, "unavailable", "search queue full"));
                }
                let cancelled = Arc::new(AtomicBool::new(false));
                queue.cancels.insert(key, cancelled.clone());
                self.in_flight.fetch_add(1, Ordering::Release);
                queue.pending.push_back(QueuedRequest {
                    conn_id,
                    id,
                    work,
                    cancelled,
                    sink: sink.clone(),
                });
                self.ready.notify_one();
                return Ok(None);
            }
            _ => return Err(Response::error(id, "invalid_argument", "unknown method")),
        };
        Ok(Some(Response::success(id, result)))
    }
}

fn handle_git_snapshot(id: u64, params: GitSnapshotParams) -> Response {
    let policy = params.sandbox.map(|wire| {
        // A folder that can't be resolved is reported by the snapshot itself.
        let cwd = Path::new(&params.cwd);
        let real = cwd.canonicalize().unwrap_or_else(|_| cwd.to_owned());
        effective_policy(&wire, &params.cwd, &real)
    });
    let policy = match policy.transpose() {
        Ok(policy) => policy,
        Err(error) => return Response::error(id, "invalid_argument", error),
    };
    match disk::git_snapshot::git_snapshot(&params.cwd, policy.as_ref()) {
        Ok(result) => Response::success(id, json!(result)),
        Err(disk::git_snapshot::SnapshotError::InvalidArgument(msg)) => {
            Response::error(id, "invalid_argument", msg)
        }
        Err(disk::git_snapshot::SnapshotError::PermissionDenied(msg)) => {
            Response::error(id, "permission_denied", msg)
        }
        Err(disk::git_snapshot::SnapshotError::Unavailable(msg)) => {
            Response::error(id, "unavailable", msg)
        }
    }
}

fn idle_exit_due(
    idle_secs: u64,
    in_flight: usize,
    prewarm_in_flight: usize,
    elapsed: Duration,
) -> bool {
    idle_secs > 0
        && in_flight == 0
        && prewarm_in_flight == 0
        && elapsed >= Duration::from_secs(idle_secs)
}

fn decode<T: DeserializeOwned>(id: u64, params: Value) -> Result<T, Response> {
    serde_json::from_value(params)
        .map_err(|error| Response::error(id, "invalid_argument", error.to_string()))
}

fn new_server_cache() -> CodeSearchCache {
    CodeSearchCache::default()
        .with_git_history(disk::shared_git_history())
        .with_prewarm_coordinator(disk::shared_prewarm_coordinator())
}

/// Default idle timeout in seconds for `toshi-code-search serve`.
pub const DEFAULT_IDLE_SECS: u64 = 300;

/// Runtime configuration for [`serve_with_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeConfig {
    /// Exit cleanly after this many idle seconds (`0` disables idle exit).
    pub idle_secs: u64,
    /// Maximum workspace indexes retained in the shared pool (`1..=16`; `0` uses the default `2`).
    pub pool_capacity: usize,
    /// Maximum bytes of text indexed by a background pre-warm walk
    /// (`1 MiB..=512 MiB`; `0` uses the default `64 MiB`).
    pub prewarm_max_bytes: usize,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            idle_secs: DEFAULT_IDLE_SECS,
            pool_capacity: disk::code_search_prewarm::DEFAULT_SHARED_POOL_CAPACITY,
            prewarm_max_bytes: disk::code_search_prewarm::DEFAULT_PREWARM_MAX_BYTES,
        }
    }
}

impl ServeConfig {
    /// Construct a [`ServeConfig`] using `idle_secs` and resolving memory caps from
    /// `TOSHI_CODE_SEARCH_POOL_CAPACITY` and `TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES`.
    pub fn from_env(idle_secs: u64) -> Self {
        Self {
            idle_secs,
            pool_capacity: disk::code_search_prewarm::pool_capacity_from_env(),
            prewarm_max_bytes: disk::code_search_prewarm::prewarm_max_bytes_from_env(),
        }
    }
}

pub fn serve(idle_secs: u64) -> i32 {
    serve_with_config(ServeConfig::from_env(idle_secs))
}

/// Serve stdin until it ends, inside a process that goes on afterwards: a thread that is stuck is left behind.
pub fn serve_with_config(config: ServeConfig) -> i32 {
    serve_until(config, &ExitDeadline::disabled(), None)
}

/// Serve multiple same-UID clients concurrently over a Unix domain socket at `socket_path`,
/// inside a process that continues afterwards.
#[cfg(unix)]
pub fn serve_socket_with_config(config: ServeConfig, socket_path: &Path) -> i32 {
    serve_socket_until(config, socket_path, &ExitDeadline::disabled())
}

/// [`serve_with_config`] as all this process does: it also stops once `parent_gone` returns, and exits the process itself
/// where stopping takes longer than [`HARD_EXIT_AFTER`].
pub(crate) fn serve_process(config: ServeConfig, parent_gone: Option<ParentGone>) -> i32 {
    serve_until(config, &ExitDeadline::after(HARD_EXIT_AFTER), parent_gone)
}

/// [`serve_socket_with_config`] as all this process does, arming [`HARD_EXIT_AFTER`] once
/// shutdown begins so a stuck background thread cannot keep the daemon alive.
#[cfg(unix)]
pub(crate) fn serve_socket_process(config: ServeConfig, socket_path: &Path) -> i32 {
    serve_socket_until(config, socket_path, &ExitDeadline::after(HARD_EXIT_AFTER))
}

fn serve_until(config: ServeConfig, exit: &ExitDeadline, parent_gone: Option<ParentGone>) -> i32 {
    disk::configure_limits(config.pool_capacity, config.prewarm_max_bytes);
    let idle_secs = config.idle_secs;
    let server = Arc::new(Server::new(ServeMode::Stdio, MAX_PENDING_SEARCHES, None));
    let sink = ReplySink::new(io::stdout());
    for _ in 0..MAX_SEARCHES {
        let server = server.clone();
        thread::spawn(move || server.process_queue());
    }
    let rx = input(exit, parent_gone);
    let mut work_was_active = false;
    loop {
        let incoming = match rx.recv_timeout(TICK) {
            Ok(frame) => {
                work_was_active = false;
                frame
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let in_flight = server.in_flight.load(Ordering::Acquire);
                let prewarm_in_flight = disk::prewarm_in_flight();
                if in_flight > 0 || prewarm_in_flight > 0 {
                    // The idle window starts once queued work and prewarms finish.
                    server.touch();
                    work_was_active = true;
                    continue;
                }
                if work_was_active {
                    server.touch();
                    work_was_active = false;
                }
                let elapsed = server
                    .last_activity
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .elapsed();
                if idle_exit_due(idle_secs, in_flight, prewarm_in_flight, elapsed) {
                    break;
                }
                continue;
            }
        };
        server.touch();
        let reply = match incoming {
            Incoming::Eof | Incoming::IoError => break,
            Incoming::TooLarge => {
                Response::error(0, "frame_too_large", "request exceeds frame limit")
            }
            Incoming::Frame(frame) => match serde_json::from_slice::<Request>(&frame) {
                Err(error) => Response::error(0, "invalid_argument", error.to_string()),
                Ok(req) if req.method == "shutdown" && req.params.is_object() => {
                    exit.arm();
                    server.stop();
                    let _ = sink.send(Response::success(req.id, json!({"ok": true})));
                    disk::shutdown_if_started();
                    return 0;
                }
                Ok(req) => match server.dispatch(STDIO_CONN_ID, &sink, req) {
                    Ok(None) => continue,
                    Ok(Some(resp)) | Err(resp) => resp,
                },
            },
        };
        if sink.send(reply).is_err() {
            break;
        }
    }
    exit.arm();
    server.stop();
    let _ = server.ready.wait_timeout_while(
        server
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        TICK,
        |_| server.in_flight.load(Ordering::Acquire) != 0,
    );
    disk::shutdown_if_started();
    0
}

#[cfg(unix)]
struct ClientGuard {
    server: Arc<Server>,
    active_clients: Arc<AtomicUsize>,
    conn_id: u64,
}

#[cfg(unix)]
impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.server.cancel_connection(self.conn_id);
        self.server.touch();
        self.active_clients.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
fn try_acquire_client(active_clients: &AtomicUsize, max_clients: usize) -> bool {
    let mut current = active_clients.load(Ordering::Acquire);
    while current < max_clients {
        match active_clients.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
    false
}

#[cfg(unix)]
fn handle_socket_client(
    server: Arc<Server>,
    stream: UnixStream,
    conn_id: u64,
    _guard: ClientGuard,
) {
    let Ok(write_stream) = stream.try_clone() else {
        return;
    };
    let Ok(sink) = ReplySink::socket(&server, conn_id, write_stream) else {
        return;
    };
    let mut reader = BufReader::new(stream);
    loop {
        let incoming = match read_line_capped(&mut reader, MAX_FRAME_BYTES) {
            Ok(FrameRead::Line(bytes)) => Incoming::Frame(bytes),
            Ok(FrameRead::TooLarge) => Incoming::TooLarge,
            Ok(FrameRead::Eof) => Incoming::Eof,
            Err(_) => Incoming::IoError,
        };
        server.touch();
        let reply = match incoming {
            Incoming::Eof | Incoming::IoError => break,
            Incoming::TooLarge => {
                Response::error(0, "frame_too_large", "request exceeds frame limit")
            }
            Incoming::Frame(frame) => match serde_json::from_slice::<Request>(&frame) {
                Err(error) => Response::error(0, "invalid_argument", error.to_string()),
                Ok(req) if req.method == "shutdown" && req.params.is_object() => {
                    // Shared socket mode: shutdown closes only this client's connection.
                    let _ = sink.send(Response::success(req.id, json!({"ok": true})));
                    break;
                }
                Ok(req) => match server.dispatch(conn_id, &sink, req) {
                    Ok(None) => continue,
                    Ok(Some(resp)) | Err(resp) => resp,
                },
            },
        };
        if sink.send(reply).is_err() {
            break;
        }
    }
}

#[cfg(unix)]
fn serve_socket_until(config: ServeConfig, socket_path: &Path, exit: &ExitDeadline) -> i32 {
    let bound = match crate::socket::bind(socket_path) {
        Ok(crate::socket::BindOutcome::Bound(bound)) => bound,
        Ok(crate::socket::BindOutcome::AlreadyRunning) => return 0,
        Err(error) => {
            eprintln!(
                "toshi-code-search: socket {}: {error}",
                socket_path.display()
            );
            return 1;
        }
    };
    disk::configure_limits(config.pool_capacity, config.prewarm_max_bytes);
    let idle_secs = config.idle_secs;
    let server = Arc::new(Server::new(
        ServeMode::Socket,
        MAX_SOCKET_PENDING_SEARCHES,
        Some(bound.token().to_owned()),
    ));
    for _ in 0..MAX_SOCKET_SEARCHES {
        let server = server.clone();
        thread::spawn(move || server.process_queue());
    }
    let active_clients = Arc::new(AtomicUsize::new(0));
    let next_conn_id = AtomicU64::new(1);
    let mut work_was_active = false;
    loop {
        match bound.poll_readable(TICK) {
            Ok(true) => loop {
                match bound.accept_same_uid() {
                    Ok(crate::socket::AcceptResult::Stream(stream)) => {
                        if !try_acquire_client(&active_clients, MAX_SOCKET_CLIENTS) {
                            continue;
                        }
                        server.touch();
                        work_was_active = true;
                        let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                        let guard = ClientGuard {
                            server: server.clone(),
                            active_clients: active_clients.clone(),
                            conn_id,
                        };
                        let client_server = server.clone();
                        let _ = thread::Builder::new()
                            .name(format!("search-client-{conn_id}"))
                            .spawn(move || {
                                handle_socket_client(client_server, stream, conn_id, guard);
                            });
                    }
                    Ok(crate::socket::AcceptResult::RejectedPeer) => continue,
                    Ok(crate::socket::AcceptResult::WouldBlock) => break,
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                        break;
                    }
                }
            },
            Ok(false) => {}
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
            }
        }
        let clients = active_clients.load(Ordering::Acquire);
        let in_flight = server.in_flight.load(Ordering::Acquire);
        let prewarm_in_flight = disk::prewarm_in_flight();
        if clients > 0 || in_flight > 0 || prewarm_in_flight > 0 {
            server.touch();
            work_was_active = true;
            continue;
        }
        if work_was_active {
            server.touch();
            work_was_active = false;
        }
        let elapsed = server
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .elapsed();
        if !bound.still_bound() || idle_exit_due(idle_secs, in_flight, prewarm_in_flight, elapsed) {
            break;
        }
    }
    exit.arm();
    server.stop();
    let _ = server.ready.wait_timeout_while(
        server
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        TICK,
        |_| server.in_flight.load(Ordering::Acquire) != 0,
    );
    drop(bound);
    disk::shutdown_if_started();
    0
}

fn invalidate(
    cache: &CodeSearchCache,
    freshness: &disk::freshness::DiskFreshnessStore,
    params: InvalidateParams,
) {
    let root = Path::new(&params.root);
    let real = root.canonicalize().unwrap_or_else(|_| root.to_owned());
    let whole_workspace = params.paths.is_empty();
    let paths: Vec<_> = if whole_workspace {
        vec![real.clone()]
    } else {
        params
            .paths
            .iter()
            .map(|path| {
                real.join(
                    Path::new(path)
                        .strip_prefix(root)
                        .unwrap_or(Path::new(path)),
                )
            })
            .collect()
    };
    let touches_gitignore = paths.iter().any(|p| p.ends_with(".gitignore"));
    let shared_indexes = disk::existing_shared_code_searches(&real);
    let mut preserved_shared = false;
    for search in &shared_indexes {
        if whole_workspace && !touches_gitignore {
            let preserved = {
                let index = search
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                index.is_workspace_indexed()
                    && freshness.mark_force_sync(search, &real, index.generation())
            };
            if preserved {
                preserved_shared = true;
                continue;
            }
        }
        let mut index = search
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if whole_workspace || touches_gitignore {
            index.reset();
            freshness.remove_search(search);
        } else {
            let old_gen = index.generation();
            for path in &paths {
                index.remove_path(&path.to_string_lossy());
            }
            let new_gen = index.generation();
            if freshness.mark_invalidated(search, &real, &paths, old_gen, new_gen) {
                preserved_shared = true;
            } else {
                index.reset();
                freshness.remove_search(search);
            }
        }
    }
    if shared_indexes.is_empty() && (whole_workspace || touches_gitignore) {
        freshness.clear_root(&real);
    }
    let path_strs: Vec<&str> = paths.iter().filter_map(|path| path.to_str()).collect();
    if preserved_shared {
        disk::cancel_prewarms_and_evict_other_roots(&real, &path_strs);
        // This notification has no originating session. Two distinct exclusions also
        // evict unnamed sessions from the per-session cache without dropping preserved pools.
        for except in ["", "invalidate"] {
            cache.evict_other_sessions_local(except, path_strs.iter().copied());
        }
    } else {
        // This notification has no originating session. Two distinct exclusions also
        // evict unnamed sessions. The coordinator drops overlapping pools and walks.
        for except in ["", "invalidate"] {
            cache.evict_other_sessions(except, path_strs.iter().copied());
        }
    }
}

struct SandboxCheckedFs<'a> {
    disk: disk::DiskFs,
    policy: Option<&'a ReadPolicy>,
    requested_root: String,
    real_root: String,
    // The canonical prefix leased for this walk, not necessarily the pinned workspace.
    search_root: &'a Path,
}

fn rebase(path: &str, from: &str, to: &str) -> Option<String> {
    let tail = Path::new(path).strip_prefix(from).ok()?;
    if tail.as_os_str().is_empty() {
        return Some(to.to_owned());
    }
    Some(Path::new(to).join(tail).to_string_lossy().into_owned())
}

impl SandboxCheckedFs<'_> {
    fn check_both(&self, path: &str) -> Result<(), FsError> {
        sandbox_fs::check_read(self.policy, path)?;
        if self.policy.is_some() && self.requested_root != self.real_root {
            for (from, to) in [
                (&self.requested_root, &self.real_root),
                (&self.real_root, &self.requested_root),
            ] {
                if let Some(other) = rebase(path, from, to) {
                    sandbox_fs::check_read(self.policy, &other)?;
                }
            }
        }
        Ok(())
    }

    fn check_subtree(&self, path: &str) -> Result<(), FsError> {
        if Path::new(path)
            .strip_prefix(self.search_root)
            .is_ok_and(|tail| {
                tail.components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
            })
        {
            return Ok(());
        }
        Err(FsError::new(
            FsErrorKind::PolicyDenied,
            format!("{path}: outside the search prefix"),
        ))
    }

    fn file_path<'a>(&self, path: &'a str) -> Result<std::borrow::Cow<'a, str>, FsError> {
        self.check_both(path)?;
        let real = self.disk_path(path);
        // F7: index_subtree stats and reads the workspace .gitignore before walking
        // the prefix. Nested ignore files are only read in directories it visits.
        if Path::new(real.as_ref()).strip_prefix(&self.real_root).ok()
            != Some(Path::new(".gitignore"))
        {
            self.check_subtree(&real)?;
        }
        // Before the stat, which reads the file for its digest.
        if Path::new(real.as_ref())
            .strip_prefix(&self.real_root)
            .is_ok_and(|rel| is_denied_secret_path(&rel.to_string_lossy()))
            && !self.disk.is_folder(&real)
        {
            return Err(FsError::new(
                FsErrorKind::PolicyDenied,
                format!("{path}: a secret file is never read"),
            ));
        }
        Ok(real)
    }

    fn dir_path<'a>(&self, path: &'a str) -> Result<std::borrow::Cow<'a, str>, FsError> {
        self.check_both(path)?;
        let real = self.disk_path(path);
        self.check_subtree(&real)?;
        Ok(real)
    }

    fn disk_path<'a>(&self, path: &'a str) -> std::borrow::Cow<'a, str> {
        if self.requested_root != self.real_root
            && let Some(real) = rebase(path, &self.requested_root, &self.real_root)
        {
            return real.into();
        }
        path.into()
    }
}

impl Fs for SandboxCheckedFs<'_> {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        let real = self.file_path(path)?;
        let mut stat = self.disk.stat(&real)?;
        if let Some(entry) = &mut stat
            && entry.path == real
            && real != path
        {
            entry.path = path.to_owned();
        }
        Ok(stat)
    }

    fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Option<Result<Option<Stat>, FsError>>> =
            (0..paths.len()).map(|_| None).collect();
        let mut allowed = Vec::with_capacity(paths.len());
        for (idx, &path) in paths.iter().enumerate() {
            match self.file_path(path) {
                Ok(real) => allowed.push((idx, path, real)),
                Err(error) => out[idx] = Some(Err(error)),
            }
        }
        if !allowed.is_empty() {
            let real_paths: Vec<&str> = allowed.iter().map(|(_, _, real)| real.as_ref()).collect();
            let results = self.disk.stat_batch(&real_paths);
            for ((idx, orig, real), res) in allowed.into_iter().zip(results) {
                let res = res.map(|mut stat| {
                    if let Some(entry) = &mut stat
                        && entry.path == real
                        && real != orig
                    {
                        entry.path = orig.to_owned();
                    }
                    stat
                });
                out[idx] = Some(res);
            }
        }
        out.into_iter()
            .map(|slot| slot.expect("every path answered"))
            .collect()
    }

    fn read(&self, path: &str) -> Result<Contents, FsError> {
        self.disk.read(&self.file_path(path)?)
    }

    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Option<Result<Contents, FsError>>> =
            (0..paths.len()).map(|_| None).collect();
        let mut allowed = Vec::with_capacity(paths.len());
        for (idx, &path) in paths.iter().enumerate() {
            match self.file_path(path) {
                Ok(real) => allowed.push((idx, real)),
                Err(error) => out[idx] = Some(Err(error)),
            }
        }
        if !allowed.is_empty() {
            let real_paths: Vec<&str> = allowed.iter().map(|(_, real)| real.as_ref()).collect();
            let results = self.disk.read_batch(&real_paths);
            for ((idx, _), res) in allowed.into_iter().zip(results) {
                out[idx] = Some(res);
            }
        }
        out.into_iter()
            .map(|slot| slot.expect("every path answered"))
            .collect()
    }

    fn scan_raw_batch(
        &self,
        paths: &[&str],
        max_bytes: usize,
        predicate: &(dyn Fn(usize, &[u8]) -> bool + Sync),
    ) -> Vec<Result<Option<Vec<u8>>, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Option<Result<Option<Vec<u8>>, FsError>>> =
            (0..paths.len()).map(|_| None).collect();
        let mut allowed = Vec::with_capacity(paths.len());
        for (idx, &path) in paths.iter().enumerate() {
            match self.file_path(path) {
                Ok(real) => allowed.push((idx, real)),
                Err(error) => out[idx] = Some(Err(error)),
            }
        }
        if !allowed.is_empty() {
            let orig_indices: Vec<usize> = allowed.iter().map(|(idx, _)| *idx).collect();
            let real_paths: Vec<&str> = allowed.iter().map(|(_, real)| real.as_ref()).collect();
            let mapped =
                |allowed_idx: usize, bytes: &[u8]| predicate(orig_indices[allowed_idx], bytes);
            let results = self.disk.scan_raw_batch(&real_paths, max_bytes, &mapped);
            for ((idx, _), res) in allowed.into_iter().zip(results) {
                out[idx] = Some(res);
            }
        }
        out.into_iter()
            .map(|slot| slot.expect("every path answered"))
            .collect()
    }

    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        let real = self.dir_path(path)?;
        let mut entries = self.disk.list(&real)?;
        if real != path {
            for entry in &mut entries {
                if let Some(name) = rebase(&entry.path, &real, path) {
                    entry.path = name;
                }
            }
        }
        Ok(entries)
    }

    fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Option<Result<Vec<Stat>, FsError>>> =
            (0..paths.len()).map(|_| None).collect();
        let mut allowed = Vec::with_capacity(paths.len());
        for (idx, &path) in paths.iter().enumerate() {
            match self.dir_path(path) {
                Ok(real) => allowed.push((idx, path, real)),
                Err(error) => out[idx] = Some(Err(error)),
            }
        }
        if !allowed.is_empty() {
            let real_paths: Vec<&str> = allowed.iter().map(|(_, _, real)| real.as_ref()).collect();
            let results = self.disk.list_batch(&real_paths);
            for ((idx, orig, real), res) in allowed.into_iter().zip(results) {
                let res = res.map(|mut entries| {
                    if real != orig {
                        for entry in &mut entries {
                            if let Some(name) = rebase(&entry.path, &real, orig) {
                                entry.path = name;
                            }
                        }
                    }
                    entries
                });
                out[idx] = Some(res);
            }
        }
        out.into_iter()
            .map(|slot| slot.expect("every path answered"))
            .collect()
    }

    fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
        if checks.is_empty() {
            return Vec::new();
        }
        let mut out = vec![DigestStatus::Drifted; checks.len()];
        let mut allowed = Vec::with_capacity(checks.len());
        for (idx, &(path, expected)) in checks.iter().enumerate() {
            match self.file_path(path) {
                Ok(real) => allowed.push((idx, real, expected)),
                Err(error) if is_not_found(&error) => out[idx] = DigestStatus::Missing,
                Err(error) if is_denied(&error) => out[idx] = DigestStatus::Denied,
                Err(_) => out[idx] = DigestStatus::Drifted,
            }
        }
        if !allowed.is_empty() {
            let disk_checks: Vec<(&str, &str)> = allowed
                .iter()
                .map(|(_, real, expected)| (real.as_ref(), *expected))
                .collect();
            let statuses = self.disk.verify_digests(&disk_checks);
            for ((idx, _, _), status) in allowed.into_iter().zip(statuses) {
                out[idx] = status;
            }
        }
        out
    }

    fn write(&self, path: &str, bytes: &[u8], digest: &str) -> Result<String, FsError> {
        self.disk.write(path, bytes, digest)
    }

    fn delete(&self, path: &str, digest: &str) -> Result<(), FsError> {
        self.disk.delete(path, digest)
    }
}

/// Whether a cold workspace request requires a full index walk rather than a cold fast path
/// (Lazy-AST `auto`/`search` or indexless `skeleton`).
fn needs_cold_full_index(args: &CodeSearchArgs) -> bool {
    if args.diff_kind().ok().flatten().is_some() {
        return true;
    }
    match args.mode() {
        Ok(SearchMode::Trace | SearchMode::Atlas | SearchMode::Slice) => true,
        Ok(SearchMode::Auto) => args.to.as_deref().is_some_and(|to| !to.trim().is_empty()),
        Ok(SearchMode::Search | SearchMode::Skeleton) | Err(_) => false,
    }
}

fn search(
    cache: &CodeSearchCache,
    freshness: &disk::freshness::DiskFreshnessStore,
    id: u64,
    params: SearchParams,
    cancelled: &AtomicBool,
) -> Response {
    let is_cancelled = || cancelled.load(Ordering::Relaxed);
    let call = ToolCall {
        name: CODE_SEARCH.into(),
        arguments: params.args.to_string(),
    };
    let args = match code_search_args(Some(&call)) {
        Ok((_, args)) => args,
        Err(error) => return Response::error(id, "invalid_argument", error.message),
    };
    let cwd = params.cwd.as_deref();
    let root = match resolve_search_folder(args.path_prefix.as_deref(), cwd) {
        Ok(root) => root,
        Err(error) => match cwd {
            Some(cwd) => cwd.to_owned(),
            None => return Response::error(id, "invalid_argument", error.message),
        },
    };
    let path = Path::new(&root);
    let Some(workspace) = cwd.filter(|cwd| !cwd.is_empty() && path.starts_with(cwd)) else {
        return Response::error(id, "invalid_argument", "expected a folder in the workspace");
    };
    // Pinning a prefix as a root must not turn a link below the workspace
    // into an independent walk of another directory.
    let io_error = |error: io::Error| {
        let code = if error.kind() == io::ErrorKind::PermissionDenied {
            "permission_denied"
        } else {
            "unavailable"
        };
        Response::error(id, code, error.to_string())
    };
    let base = match Path::new(workspace).canonicalize() {
        Ok(base) => base,
        Err(error) => return io_error(error),
    };
    let sandbox = match params
        .sandbox
        .map(|wire| effective_policy(&wire, workspace, &base))
        .transpose()
    {
        Ok(sandbox) => sandbox,
        Err(error) => return Response::error(id, "invalid_argument", error),
    };
    let policy = sandbox.as_ref();
    if let Err(error) = sandbox_fs::check_read(policy, &root) {
        return Response::error(id, "permission_denied", error.message);
    }
    let real_root = match path.canonicalize() {
        Ok(target) => target,
        Err(error) => return io_error(error),
    };
    if real_root != base.join(path.strip_prefix(workspace).unwrap()) {
        return Response::error(id, "permission_denied", "search prefix crosses a link");
    }
    let Some(real_root_str) = real_root.to_str() else {
        return Response::error(id, "permission_denied", "non-UTF-8 search root");
    };
    if let Err(error) = sandbox_fs::check_read(policy, real_root_str) {
        return Response::error(id, "permission_denied", error.message);
    }
    let Some(base_str) = base.to_str() else {
        return Response::error(id, "permission_denied", "non-UTF-8 workspace root");
    };
    // Subtree (`path_prefix`) requests skip `.git/index` loading so opening `DiskFs` never reads
    // workspace-wide `.git/` metadata or sibling `.gitattributes` files outside the leased subtree.
    let disk = if root == workspace {
        disk::DiskFs::open_readable(base_str, policy)
    } else {
        disk::DiskFs::open_without_git_index(base_str)
    };
    let disk = match disk {
        Ok(disk) => disk,
        Err(error) => return io_error(error),
    };
    // Only sessions reading under one and the same policy share an index. A request that names no policy hasn't said it
    // may read everything, so it starts no background walk, joins none, and leaves nothing on disk for others.
    // A subtree prefix query reuses an already-warm shared index of the workspace (never starting an unleased walk).
    // Keep references workspace-relative even when only a subtree is walked.
    let existing_shared = policy.and_then(|policy| {
        if (root == workspace && root == real_root_str)
            || (root != workspace && workspace == base_str)
        {
            disk::existing_indexed_shared_code_search(&base, policy)
        } else {
            None
        }
    });
    let already_warm = existing_shared.is_some()
        || cache
            .warm_covering(&params.session_id, policy, workspace)
            .is_some_and(|idx| {
                idx.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_workspace_indexed()
            });
    let active_shard_store = if policy.is_some() && root == workspace && root == real_root_str {
        disk::shared_shard_store()
    } else {
        cache.shard_store()
    };
    let seed_guard = if root == workspace
        && !already_warm
        && needs_cold_full_index(&args)
        && let Some(store) = active_shard_store
        && let Some(repo_id) = disk::git_index::repo_id_for_workspace(base_str)
    {
        let partition = sandbox_fs::policy_partition(policy);
        let partitioned_repo_id = crate::workspace::code_search::partitioned_lineage(
            repo_id.clone(),
            partition.as_deref(),
        );
        let has_existing_shard = !store.repo_shards(&partitioned_repo_id).is_empty();
        match disk::repo_seed::shared_repo_seed_gate().acquire_or_wait(
            repo_id,
            partition,
            has_existing_shard,
            &is_cancelled,
        ) {
            disk::repo_seed::SeedRole::Leader(guard) => Some(guard),
            disk::repo_seed::SeedRole::Proceed => None,
            disk::repo_seed::SeedRole::Cancelled => {
                return Response::error(id, "cancelled", "search cancelled");
            }
        }
    } else {
        None
    };
    let shared = existing_shared.or_else(|| {
        policy.and_then(|policy| {
            if root == workspace && root == real_root_str {
                disk::shared_code_search(path, policy, || true)
            } else {
                None
            }
        })
    });
    let search = match shared {
        Some(index) => Ok(index),
        None => cache.workspace(&params.session_id, policy, workspace),
    };
    let search = match search {
        Ok(index) => index,
        Err(error) => return Response::error(id, "unavailable", error),
    };
    let checked = SandboxCheckedFs {
        disk,
        policy,
        requested_root: workspace.to_owned(),
        real_root: base_str.to_owned(),
        search_root: &real_root,
    };
    freshness.sync_if_indexed(&search, &base, &checked.disk, policy);
    let fs = CancellableFs::new(&checked, &is_cancelled);
    let outcome = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, cache),
        &args,
        &fs,
        &params.session_id,
        policy,
        cwd,
        &is_cancelled,
    );
    drop(seed_guard);
    freshness.capture_if_stale_with_disk(&search, &base, &checked.disk, policy);
    let result = match outcome {
        Ok(done) => rendered(done),
        Err(Failure::Host(error)) if error.kind == FsErrorKind::Cancelled => {
            return Response::error(id, "cancelled", error.message);
        }
        Err(failure) => {
            let (code, text) = match failure {
                Failure::Refused(text) => ("invalid_argument", text),
                Failure::OutcomeUnknown(text) => ("internal", text),
                Failure::Host(error) => {
                    let code = match error.kind {
                        FsErrorKind::PolicyDenied | FsErrorKind::NotGranted => "permission_denied",
                        FsErrorKind::InvalidArgument => "invalid_argument",
                        FsErrorKind::Unreachable => "unavailable",
                        _ => "internal",
                    };
                    (code, error.message)
                }
            };
            let mut result = rendered(Done {
                blocks: vec![(text.clone(), Provenance::default()).into()],
                ..Done::text(text)
            });
            result.is_error = true;
            result.error_code = Some(code.into());
            result
        }
    };
    Response::success(id, json!(result))
}

/// The reply for an answer: everything in it that names a file comes from the blocks the text was rendered in.
fn rendered(done: Done) -> SearchResult {
    let mut paths = BTreeSet::new();
    let mut hits = Vec::new();
    let mut blocks = Vec::with_capacity(done.blocks.len());
    let mut start = 0;
    for block in done.blocks {
        let provenance = block.provenance;
        paths.extend(provenance.paths().map(str::to_owned));
        let hit = provenance.seed.map(|seed| HitSeed {
            path: seed.path,
            symbol: seed.symbol,
            line: seed.line,
            column: seed.column,
        });
        if hits.len() < MAX_HIT_SEEDS
            && let Some(hit) = &hit
        {
            hits.push(hit.clone());
        }
        let end = start + block.text.len();
        blocks.push(ProvenanceBlock {
            start,
            end,
            primary: provenance.primary.into_iter().collect(),
            via: provenance.via.into_iter().collect(),
            evidence: provenance.evidence.into_iter().collect(),
            metadata: provenance.metadata.into_iter().collect(),
            hit,
        });
        start = end;
    }
    debug_assert_eq!(start, done.text.len(), "the blocks are the text");
    SearchResult {
        provenance: SearchProvenance {
            version: PROVENANCE_VERSION,
            complete: start == done.text.len(),
            blocks,
        },
        text: done.text,
        truncated: done.truncated,
        is_error: false,
        error_code: None,
        referenced_paths: paths.into_iter().collect(),
        hits,
    }
}

#[cfg(test)]
mod correctness_tests;
#[cfg(test)]
mod path_prefix_tests;
#[cfg(test)]
mod policy_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_prewarm_blocks_idle_exit_until_it_finishes() {
        let elapsed = Duration::from_secs(60);
        let guard = crate::disk::code_search_prewarm::begin_prewarm_guard();
        let active = disk::prewarm_in_flight();
        assert!(active >= 1, "the guard counts its prewarm job as active");
        assert!(
            !idle_exit_due(1, 0, active, elapsed),
            "an active prewarm prevents premature idle exit"
        );
        drop(guard);
        assert!(
            idle_exit_due(1, 0, 0, elapsed),
            "once no prewarm is active the idle window may expire"
        );
        assert!(!idle_exit_due(0, 0, 0, elapsed), "idle exit disabled");
        assert!(!idle_exit_due(1, 1, 0, elapsed), "search in flight");
        assert!(!idle_exit_due(1, 0, 1, elapsed), "prewarm in flight");
    }
}
