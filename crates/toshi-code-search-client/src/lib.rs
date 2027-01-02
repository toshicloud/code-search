//! Lazy, multiplexed stdio JSON-RPC client for the `toshi-code-search` server.
//!
//! Shared request validation, history contracts, wire types, framed stdio I/O,
//! and process supervision. This crate has no dependency on the search engine,
//! workspace indexer, or tree-sitter grammars.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;

pub mod env;
pub mod git_history;
pub mod protocol;
pub mod spec;

pub use env::*;

mod connection;

use connection::Connection;
use protocol::frame;

pub use protocol::{
    GitAheadBehind, GitCommitSummary, GitSnapshotReply, GitSnapshotRequest, HitSeed,
    MAX_FRAME_BYTES, OutlineReply, OutlineRequest, PROTOCOL_VERSION, PROVENANCE_VERSION,
    PrewarmRequest, ProvenanceBlock, Request, RpcError, RpcResponse, SandboxReadPolicy,
    SearchProvenance, SearchReply, SearchRequest,
};

const RESTART_WINDOW: Duration = Duration::from_secs(10);
const QUEUE_SIZE: usize = 32;
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Errors returned by [`CodeSearchClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// The request was cancelled by the caller or the server.
    Cancelled,
    /// The request arguments or serialized frame were invalid.
    InvalidArgument(String),
    /// The server denied access to a requested path or operation.
    PermissionDenied(String),
    /// The server could not be started, reached, timed out, or was busy.
    Unavailable(String),
    /// An unexpected server error or incompatible response payload occurred.
    Internal(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("request cancelled"),
            Self::InvalidArgument(msg)
            | Self::PermissionDenied(msg)
            | Self::Unavailable(msg)
            | Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ClientError {}

/// Default idle timeout in seconds forwarded via `serve --idle-secs <N>`.
pub const DEFAULT_IDLE_SECS: u64 = 180;

/// Configuration controlling how [`CodeSearchClient`] spawns and talks to the server.
///
/// ```
/// use std::time::Duration;
/// use toshi_code_search_client::ClientConfig;
///
/// let config = ClientConfig {
///     binary_label: "toshi-code-search".into(),
///     missing_binary_hint: "toshi-code-search binary not found".into(),
///     idle_secs: 180,
///     search_timeout: Duration::from_secs(60),
///     outline_timeout: Duration::from_secs(5),
///     ping_timeout: Duration::from_secs(3),
/// };
/// assert_eq!(config, ClientConfig::default());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Label used in diagnostic messages for the server binary.
    pub binary_label: String,
    /// Message returned when the binary resolver yields `None`.
    pub missing_binary_hint: String,
    /// Idle timeout in seconds passed via `serve --idle-secs <N>`.
    pub idle_secs: u64,
    /// Maximum duration to wait for a `search` response.
    pub search_timeout: Duration,
    /// Maximum duration to wait for an `outline` response.
    pub outline_timeout: Duration,
    /// Maximum duration to wait for the startup `ping` handshake.
    pub ping_timeout: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            binary_label: "toshi-code-search".into(),
            missing_binary_hint: "toshi-code-search binary not found".into(),
            idle_secs: DEFAULT_IDLE_SECS,
            search_timeout: Duration::from_secs(60),
            outline_timeout: Duration::from_secs(5),
            ping_timeout: Duration::from_secs(3),
        }
    }
}

/// Maximum cross-platform Unix domain socket path length accepted by
/// [`default_user_socket_path`].
const MAX_SOCKET_PATH_BYTES: usize = 100;

/// Compute the default per-user Unix domain socket path `<xdg_runtime_dir>/<subdir>/v1.sock`.
///
/// Returns `None` (never falling back to `/tmp`) unless `xdg_runtime_dir` is `Some`, absolute,
/// non-empty, free of NUL bytes and parent traversal, `subdir` is a single normal path component,
/// and the resulting path fits within 100 bytes.
pub fn default_user_socket_path(xdg_runtime_dir: Option<&Path>, subdir: &str) -> Option<PathBuf> {
    let dir = xdg_runtime_dir?;
    let dir_bytes = dir.as_os_str().as_encoded_bytes();
    if dir_bytes.is_empty()
        || dir_bytes.contains(&0)
        || !dir.is_absolute()
        || dir.components().any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    if subdir.is_empty() || subdir.contains('\0') || subdir.contains('/') || subdir.contains('\\') {
        return None;
    }
    let mut sub_components = Path::new(subdir).components();
    match (sub_components.next(), sub_components.next()) {
        (Some(Component::Normal(part)), None) if part == OsStr::new(subdir) => {}
        _ => return None,
    }
    let path = dir.join(subdir).join("v1.sock");
    if path.as_os_str().as_encoded_bytes().len() > MAX_SOCKET_PATH_BYTES {
        return None;
    }
    Some(path)
}

/// Optional memory caps forwarded when [`CodeSearchClient`] spawns `toshi-code-search serve`.
///
/// When a field is `None`, its CLI flag is omitted so the server applies its environment variable
/// or built-in default. When `Some(0)` is set, `--<flag> 0` is forwarded so the server overrides
/// any environment variable and selects its built-in default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpawnLimits {
    /// Optional workspace index pool capacity forwarded via `serve --pool-capacity <N>`.
    pub pool_capacity: Option<usize>,
    /// Optional pre-warm index byte ceiling forwarded via `serve --prewarm-max-bytes <BYTES>`.
    pub prewarm_max_bytes: Option<usize>,
}

impl SpawnLimits {
    /// Forward `--pool-capacity <N>` when spawning the server.
    #[must_use]
    pub fn with_pool_capacity(mut self, capacity: usize) -> Self {
        self.pool_capacity = Some(capacity);
        self
    }

    /// Forward `--prewarm-max-bytes <BYTES>` when spawning the server.
    #[must_use]
    pub fn with_prewarm_max_bytes(mut self, max_bytes: usize) -> Self {
        self.prewarm_max_bytes = Some(max_bytes);
        self
    }
}

pub(crate) fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) type Reply = mpsc::Sender<Result<RpcResponse, String>>;
pub(crate) type Pending = Arc<Mutex<HashMap<u64, Reply>>>;
type Resolver = Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>;
pub(crate) type Dispatch = Arc<mpsc::SyncSender<Action>>;

pub(crate) enum Action {
    Search(u64, Vec<u8>, Reply),
    Cancel(u64),
    Prewarm(Vec<u8>),
    Invalidate(Vec<u8>),
    Closed(Pending),
    Shutdown,
}

#[derive(Default)]
struct Starts(VecDeque<Instant>);

impl Starts {
    fn launch(
        &mut self,
        resolve: &Resolver,
        dispatch: &Dispatch,
        config: &Arc<ClientConfig>,
        limits: SpawnLimits,
        socket_path: Option<&Path>,
    ) -> Result<Connection, String> {
        let bin = resolve().ok_or_else(|| config.missing_binary_hint.clone())?;
        self.record(Instant::now(), &config.binary_label)?;
        Connection::connect_or_spawn(bin, dispatch, config, limits, socket_path)
            .map_err(|err| format!("cannot start {}: {err}", config.binary_label))
    }

    fn record(&mut self, now: Instant, label: &str) -> Result<(), String> {
        self.0
            .retain(|start| now.duration_since(*start) < RESTART_WINDOW);
        // Initial launch plus at most three restarts in a rolling window.
        if self.0.len() >= 4 {
            return Err(format!(
                "{label} server restarting too frequently; try again shortly"
            ));
        }
        self.0.push_back(now);
        Ok(())
    }
}

// One long-lived thread owns spawning and reaping so parent-death signals stay tied
// to the supervisor rather than a transient caller or prewarm thread.
fn supervise(
    actions: mpsc::Receiver<Action>,
    dispatch: Dispatch,
    resolve: Resolver,
    config: Arc<ClientConfig>,
    limits: SpawnLimits,
    socket_path: Option<PathBuf>,
) {
    let mut current: Option<Connection> = None;
    supervise_with_socket(
        actions,
        dispatch,
        resolve,
        &config,
        limits,
        socket_path.as_deref(),
        &mut current,
    );
}

#[cfg(test)]
fn supervise_on(
    actions: mpsc::Receiver<Action>,
    dispatch: Dispatch,
    resolve: Resolver,
    config: &Arc<ClientConfig>,
    limits: SpawnLimits,
    current: &mut Option<Connection>,
) {
    supervise_with_socket(actions, dispatch, resolve, config, limits, None, current);
}

fn supervise_with_socket(
    actions: mpsc::Receiver<Action>,
    dispatch: Dispatch,
    resolve: Resolver,
    config: &Arc<ClientConfig>,
    limits: SpawnLimits,
    socket_path: Option<&Path>,
    current: &mut Option<Connection>,
) {
    let mut starts = Starts::default();
    for action in actions {
        if current.is_none() && matches!(action, Action::Search(..) | Action::Prewarm(_)) {
            match starts.launch(&resolve, &dispatch, config, limits, socket_path) {
                Ok(child) => *current = Some(child),
                Err(message) => {
                    if let Action::Search(id, _, reply) = action {
                        RpcResponse::reject(id, reply, message);
                    }
                    continue;
                }
            }
        }
        if matches!(action, Action::Shutdown) {
            if let Some(child) = current.take() {
                child.shutdown();
            }
            break;
        }
        let Some(child) = current.as_ref() else {
            continue;
        };
        match action {
            Action::Search(id, bytes, reply) => {
                lock(&child.pending).insert(id, reply);
                match child.writer.try_send(bytes) {
                    Ok(()) => continue,
                    Err(mpsc::TrySendError::Full(_)) => {
                        if let Some(reply) = lock(&child.pending).remove(&id) {
                            RpcResponse::reject(
                                id,
                                reply,
                                format!("{} server busy", config.binary_label),
                            );
                        }
                        continue;
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => {}
                }
            }
            Action::Cancel(id) => {
                if lock(&child.pending).remove(&id).is_none() {
                    continue;
                }
                let bytes = frame(next_id(), "cancel", json!({"request_id": id}))
                    .expect("fixed cancel frame");
                if child.writer.try_send(bytes).is_ok() {
                    continue;
                }
            }
            Action::Prewarm(bytes) => {
                let _ = child.writer.try_send(bytes);
                continue;
            }
            Action::Invalidate(bytes) => {
                if child.writer.send(bytes).is_ok() {
                    continue;
                }
            }
            Action::Closed(pending) => {
                // Both I/O threads may report the same exit after a replacement was launched.
                if !Arc::ptr_eq(&pending, &child.pending) {
                    continue;
                }
            }
            Action::Shutdown => unreachable!(),
        }
        current.take();
    }
}

struct Supervisor {
    dispatch: Dispatch,
    join: thread::JoinHandle<()>,
}

/// Lazy, multiplexed client managing a warm `toshi-code-search` server over stdio or a shared Unix domain socket.
pub struct CodeSearchClient {
    supervisor: Mutex<Option<Supervisor>>,
    resolve: Resolver,
    config: Arc<ClientConfig>,
    limits: SpawnLimits,
    socket_path: Option<PathBuf>,
}

impl CodeSearchClient {
    /// Create a client with default [`ClientConfig`] and a binary resolver closure.
    pub fn new(resolve: impl Fn() -> Option<PathBuf> + Send + Sync + 'static) -> Self {
        Self::with_config(ClientConfig::default(), resolve)
    }

    /// Create a client with custom [`ClientConfig`] and a binary resolver closure.
    pub fn with_config(
        config: ClientConfig,
        resolve: impl Fn() -> Option<PathBuf> + Send + Sync + 'static,
    ) -> Self {
        Self::with_config_and_limits(config, SpawnLimits::default(), resolve)
    }

    /// Create a client with custom [`ClientConfig`], optional [`SpawnLimits`], and a binary resolver closure.
    pub fn with_config_and_limits(
        config: ClientConfig,
        limits: SpawnLimits,
        resolve: impl Fn() -> Option<PathBuf> + Send + Sync + 'static,
    ) -> Self {
        Self::new_with_socket(resolve, config, limits, None)
    }

    /// Create a client that prefers a shared Unix domain socket daemon at `socket_path`,
    /// auto-spawning it when absent and transparently falling back to a stdio child if
    /// socket transport is unavailable.
    pub fn new_with_socket(
        resolve: impl Fn() -> Option<PathBuf> + Send + Sync + 'static,
        config: ClientConfig,
        limits: SpawnLimits,
        socket_path: Option<PathBuf>,
    ) -> Self {
        Self {
            supervisor: Mutex::new(None),
            resolve: Arc::new(resolve),
            config: Arc::new(config),
            limits,
            socket_path,
        }
    }

    fn start(&self, supervisor: &mut Option<Supervisor>) -> Result<Dispatch, ClientError> {
        if let Some(supervisor) = supervisor
            && !supervisor.join.is_finished()
        {
            return Ok(supervisor.dispatch.clone());
        }
        let (dispatch, actions) = mpsc::sync_channel(QUEUE_SIZE);
        let dispatch = Arc::new(dispatch);
        let resolve = self.resolve.clone();
        let config = self.config.clone();
        let limits = self.limits;
        let socket_path = self.socket_path.clone();
        let tx = dispatch.clone();
        let join = thread::Builder::new()
            .name("search-supervisor".into())
            .spawn(move || supervise(actions, tx, resolve, config, limits, socket_path))
            .map_err(|err| ClientError::Unavailable(err.to_string()))?;
        *supervisor = Some(Supervisor {
            dispatch: dispatch.clone(),
            join,
        });
        Ok(dispatch)
    }

    fn forget(&self, dispatch: &Dispatch) {
        let mut supervisor = lock(&self.supervisor);
        if supervisor
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(&s.dispatch, dispatch))
        {
            supervisor.take();
        }
    }

    fn request(
        &self,
        method: &str,
        params: &impl Serialize,
        timeout: Duration,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<RpcResponse, ClientError> {
        let deadline = Instant::now() + timeout;
        let label = &self.config.binary_label;
        let mut retried = false;
        loop {
            if is_cancelled() {
                return Err(ClientError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(ClientError::Unavailable(format!(
                    "{label} {method} timed out"
                )));
            }
            let id = next_id();
            let bytes = frame(id, method, params)?;
            let (reply, rx) = mpsc::channel();
            let dispatch = self.start(&mut lock(&self.supervisor))?;
            match dispatch.try_send(Action::Search(id, bytes, reply)) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => {
                    return Err(ClientError::Unavailable(format!("{label} server busy")));
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    self.forget(&dispatch);
                    if retried {
                        return Err(ClientError::Unavailable(format!(
                            "{label} supervisor stopped"
                        )));
                    }
                    retried = true;
                    continue;
                }
            }
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(left.min(POLL_INTERVAL)) {
                    Ok(Ok(response)) => return Ok(response),
                    Ok(Err(message)) => {
                        if retried {
                            return Err(ClientError::Unavailable(message));
                        }
                        break;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        self.forget(&dispatch);
                        if retried {
                            return Err(ClientError::Unavailable(format!(
                                "{label} supervisor stopped"
                            )));
                        }
                        break;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        let cancelled = is_cancelled();
                        if cancelled || Instant::now() >= deadline {
                            let _ = dispatch.try_send(Action::Cancel(id));
                            return Err(if cancelled {
                                ClientError::Cancelled
                            } else {
                                ClientError::Unavailable(format!("{label} {method} timed out"))
                            });
                        }
                    }
                }
            }
            retried = true;
        }
    }

    /// Execute a `search` request, retrying once if the server disconnects mid-flight.
    ///
    /// A reply that doesn't prove which files its text names, as one from an older server, is refused with
    /// [`ClientError::Internal`] ([`SearchReply::verify_provenance`]).
    pub fn search(
        &self,
        request: &SearchRequest,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<SearchReply, ClientError> {
        self.request("search", request, self.config.search_timeout, is_cancelled)?
            .into_search_reply()
    }

    /// Request a bounded, read-only git status and history snapshot for `request.cwd`.
    pub fn git_snapshot(
        &self,
        request: &GitSnapshotRequest,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<GitSnapshotReply, ClientError> {
        self.request(
            "git_snapshot",
            request,
            Duration::from_secs(10),
            is_cancelled,
        )?
        .into_git_snapshot_reply()
    }

    /// Request a compact syntax outline, returning `None` if unavailable or on error.
    pub fn outline(&self, request: &OutlineRequest) -> Option<String> {
        let response = self
            .request("outline", request, self.config.outline_timeout, &|| false)
            .ok()?;
        if response.error.is_some() {
            return None;
        }
        serde_json::from_value::<OutlineReply>(response.result?)
            .ok()?
            .outline
    }

    /// Send a best-effort non-blocking `prewarm` hint for `cwd` with no read policy.
    ///
    /// The server starts for it but walks nothing, since it isn't told what may be read. Use
    /// [`CodeSearchClient::prewarm_scoped`] to warm an index.
    pub fn prewarm(&self, cwd: &str) {
        self.prewarm_scoped(&PrewarmRequest {
            cwd: cwd.to_owned(),
            sandbox: None,
        });
    }

    /// Send a best-effort non-blocking `prewarm` hint: index `request.cwd` in the background, reading only what
    /// `request.sandbox` lets be read, for searches that carry the same policy.
    pub fn prewarm_scoped(&self, request: &PrewarmRequest) {
        if let Ok(mut supervisor) = self.supervisor.try_lock()
            && let Ok(dispatch) = self.start(&mut supervisor)
            && let Ok(bytes) = frame(next_id(), "prewarm", request)
        {
            let _ = dispatch.try_send(Action::Prewarm(bytes));
        }
    }

    /// Enqueue a path invalidation in strict FIFO order ahead of subsequent searches.
    ///
    /// Does nothing if no server supervisor is currently running.
    pub fn invalidate(&self, root: &str, paths: &[String]) {
        let dispatch = {
            let supervisor = lock(&self.supervisor);
            supervisor.as_ref().map(|s| s.dispatch.clone())
        };
        let Some(dispatch) = dispatch else { return };
        if let Ok(bytes) = frame(
            next_id(),
            "invalidate",
            json!({"root": root, "paths": paths}),
        ) && dispatch.send(Action::Invalidate(bytes)).is_err()
        {
            self.forget(&dispatch);
        }
    }

    /// Gracefully stop the running server and join the supervisor thread.
    pub fn shutdown(&self) {
        let supervisor = lock(&self.supervisor).take();
        if let Some(supervisor) = supervisor {
            let _ = supervisor.dispatch.send(Action::Shutdown);
            let _ = supervisor.join.join();
        }
    }
}

impl Drop for CodeSearchClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod invalidation_tests;
#[cfg(test)]
mod tests;
