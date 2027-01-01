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
            let started = Instant::now();
            let is_trace = matches!(&work, Work::Search(params) if is_trace_search_request(params));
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
            let elapsed = started.elapsed();
            toshi_code_search::engine::ast::clear_thread_parsers();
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
            crate::notify_worker_thread_idle();
            if is_trace && elapsed > Duration::from_millis(20) {
                crate::disk::code_search_prewarm::release_allocator_memory();
            }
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

/// Run one CLI request on this thread without a transport, queue or worker pool.
pub(crate) fn run_once(request: Request) -> Response {
    let Request { id, method, params } = request;
    let run = || -> Result<Response, Response> {
        match method.as_str() {
            "search" => {
                let server = Server::new(ServeMode::Stdio, 1, None);
                Ok(search(
                    &server.cache,
                    &server.freshness,
                    id,
                    decode(id, params)?,
                    &AtomicBool::new(false),
                ))
            }
            "git_snapshot" => Ok(handle_git_snapshot(id, decode(id, params)?)),
            "prewarm" => {
                let params: PrewarmParams = decode(id, params)?;
                let policy = params.sandbox.ok_or_else(|| {
                    Response::error(id, "invalid_argument", "missing read policy")
                })?;
                disk::code_search_prewarm::prewarm_once(&params.cwd, policy)
                    .map_err(|error| Response::error(id, "unavailable", error))?;
                Ok(Response::success(id, json!({"ok": true})))
            }
            _ => Err(Response::error(
                id,
                "unavailable",
                "ping requires a running daemon",
            )),
        }
    };
    run().unwrap_or_else(std::convert::identity)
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
    disk::code_search_prewarm::ensure_idle_reaper(disk::new_code_search);
    let mut cache = CodeSearchCache::default()
        .with_git_history(disk::shared_git_history())
        .with_prewarm_coordinator(disk::shared_prewarm_coordinator());
    if let Some(store) = disk::shared_shard_store() {
        cache = cache.with_shard_store(store);
    }
    if let Some(store) = disk::shared_parse_cache() {
        cache = cache.with_parse_cache(store);
    }
    cache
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
mod socket_clients;
#[cfg(unix)]
use socket_clients::serve_socket_until;

mod search;

fn is_trace_search_request(params: &SearchParams) -> bool {
    match params.args.get("mode").and_then(serde_json::Value::as_str) {
        Some("trace") => true,
        Some("auto") | None => params
            .args
            .get("to")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|to| !to.trim().is_empty()),
        Some(_) => false,
    }
}
#[cfg(test)]
use search::{SandboxCheckedFs, needs_cold_full_index};
use search::{invalidate, search};

#[cfg(test)]
pub(crate) mod correctness_tests;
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
