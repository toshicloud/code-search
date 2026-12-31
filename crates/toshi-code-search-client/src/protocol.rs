//! Standalone serde wire types and bounded newline-delimited JSON-RPC framing.

use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{ClientError, Pending, lock};

/// Maximum JSON frame size in bytes, excluding the trailing newline delimiter.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Protocol version negotiated during the `ping` handshake.
///
/// Protocol 2 requires policy-scoped `prewarm`, `search`, and `git_snapshot` enforcement plus
/// provenance-complete `search` replies, rejecting legacy `<=0.1.5` servers before any work starts.
pub const PROTOCOL_VERSION: u32 = 2;

/// JSON-RPC error object returned inside [`RpcResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    /// Machine-readable error code (for example `cancelled` or `invalid_argument`).
    pub code: String,
    /// Human-readable error message.
    pub message: String,
}

/// JSON-RPC response frame received from the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcResponse {
    /// Request identifier echoed by the server.
    pub id: u64,
    /// Successful result payload, or `None` / `null` on error.
    pub result: Option<Value>,
    /// Structured error when the request failed.
    pub error: Option<RpcError>,
}

impl RpcResponse {
    // Reject locally without triggering the retry reserved for interrupted requests.
    pub(crate) fn reject(id: u64, reply: crate::Reply, message: impl Into<String>) {
        let _ = reply.send(Ok(Self {
            id,
            result: None,
            error: Some(RpcError {
                code: "unavailable".into(),
                message: message.into(),
            }),
        }));
    }

    fn map_error(error: RpcError) -> ClientError {
        match error.code.as_str() {
            "cancelled" => ClientError::Cancelled,
            "invalid_argument" => ClientError::InvalidArgument(error.message),
            "permission_denied" => ClientError::PermissionDenied(error.message),
            "unavailable" => ClientError::Unavailable(error.message),
            _ => ClientError::Internal(error.message),
        }
    }

    pub(crate) fn into_search_reply(self) -> Result<SearchReply, ClientError> {
        if let Some(error) = self.error {
            return Err(Self::map_error(error));
        }
        let value = self.result.unwrap_or_default();
        if !value.get("referenced_paths").is_some_and(Value::is_array) {
            return Err(ClientError::Internal(
                "incompatible code search server: missing referenced_paths".into(),
            ));
        }
        let reply: SearchReply = serde_json::from_value(value)
            .map_err(|err| ClientError::Internal(format!("invalid code search reply: {err}")))?;
        // Fail closed: text whose files can't all be told can't be authorized.
        reply.verify_provenance().map_err(|why| {
            ClientError::Internal(format!("incompatible code search server: {why}"))
        })?;
        Ok(reply)
    }

    pub(crate) fn into_git_snapshot_reply(self) -> Result<GitSnapshotReply, ClientError> {
        if let Some(error) = self.error {
            return Err(Self::map_error(error));
        }
        let value = self.result.unwrap_or_default();
        serde_json::from_value(value)
            .map_err(|err| ClientError::Internal(format!("invalid git snapshot reply: {err}")))
    }
}

/// Outgoing JSON-RPC request frame.
#[derive(Debug, Serialize)]
pub struct Request<'a, T> {
    /// Unique request identifier chosen by the client.
    pub id: u64,
    /// RPC method name (`ping`, `search`, `outline`, `git_snapshot`, `prewarm`, `invalidate`, `cancel`, or `shutdown`).
    pub method: &'a str,
    /// Method parameters serialized as a JSON object.
    pub params: T,
}

/// Sandbox read policy forwarded to the server with a `search` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxReadPolicy {
    /// Paths or globs denied for reading.
    #[serde(default)]
    pub read_denies: Vec<String>,
    /// Paths or globs exempted from `read_denies`.
    #[serde(default)]
    pub read_exceptions: Vec<String>,
}

/// Parameters for a `search` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRequest {
    /// Query arguments forwarded as a JSON object to the search server.
    pub args: Value,
    /// Optional workspace working directory.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Session identifier used to scope warm state on the server.
    #[serde(default)]
    pub session_id: String,
    /// The session's effective read exclusions, applied before any file is read or indexed. Entries may be absolute,
    /// `~/`-rooted, workspace-relative or `**/` globs. Sessions share a warm index only under the same policy; `None`
    /// names no policy, which is not leave to read everything, and is answered from an index of this session's own.
    #[serde(default)]
    pub sandbox: Option<SandboxReadPolicy>,
}

/// Parameters for a `prewarm` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrewarmRequest {
    /// Workspace directory to index in the background.
    pub cwd: String,
    /// The policy the walk runs under: the one later searches will carry. The server walks nothing without one.
    #[serde(default)]
    pub sandbox: Option<SandboxReadPolicy>,
}

/// A single source location referenced by a [`SearchReply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitSeed {
    /// Workspace-relative file path.
    pub path: String,
    /// Optional symbol name at this location.
    #[serde(default)]
    pub symbol: Option<String>,
    /// Zero-based source line.
    pub line: usize,
    /// Zero-based UTF-16 character offset, not a byte offset.
    pub column: usize,
}

/// Result returned by a `search` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchReply {
    /// Formatted search answer text.
    pub text: String,
    /// Whether the server truncated the output.
    #[serde(default)]
    pub truncated: bool,
    /// Whether the search result represents a tool-level error.
    #[serde(default)]
    pub is_error: bool,
    /// Optional machine-readable code accompanying `is_error`.
    #[serde(default)]
    pub error_code: Option<String>,
    /// Workspace-relative files contributing to the answer, including non-symbol results.
    #[serde(default)]
    pub referenced_paths: Vec<String>,
    /// Structured hit seeds for follow-up navigation.
    #[serde(default)]
    pub hits: Vec<HitSeed>,
    /// Which files each part of `text` names, recorded by the server as it rendered that part.
    #[serde(default)]
    pub provenance: SearchProvenance,
}

/// Version of [`SearchProvenance`] this client understands.
pub const PROVENANCE_VERSION: u32 = 1;

/// Structured provenance of a [`SearchReply`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchProvenance {
    /// Format version, [`PROVENANCE_VERSION`].
    #[serde(default)]
    pub version: u32,
    /// Whether the server vouches that every file named in the text is listed.
    #[serde(default)]
    pub complete: bool,
    /// The blocks in order; their byte ranges cover the text without a gap.
    #[serde(default)]
    pub blocks: Vec<ProvenanceBlock>,
}

/// One block of a [`SearchReply`]'s text and the workspace-relative files it names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceBlock {
    /// Byte offset in the text where the block starts.
    pub start: usize,
    /// Byte offset just past its end.
    pub end: usize,
    /// Files the block shows.
    #[serde(default)]
    pub primary: Vec<String>,
    /// Callers, callees, tests and intermediate hops.
    #[serde(default)]
    pub via: Vec<String>,
    /// Files cited beside what it shows.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// Manifests, reports and compiler indexes read to rank or explain it.
    #[serde(default)]
    pub metadata: Vec<String>,
    /// The definition it shows, for follow-up navigation.
    #[serde(default)]
    pub hit: Option<HitSeed>,
}

impl ProvenanceBlock {
    /// Every file the block names, under each role it has.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.primary
            .iter()
            .chain(&self.via)
            .chain(&self.evidence)
            .chain(&self.metadata)
            .map(String::as_str)
            .chain(self.hit.iter().map(|hit| hit.path.as_str()))
    }
}

impl SearchReply {
    /// `Ok` where the reply proves which files its text names: provenance of a known version that the server marks
    /// complete, whose blocks cover the whole text and whose files are exactly `referenced_paths`.
    /// [`crate::CodeSearchClient::search`] has already checked this for every reply it returns.
    pub fn verify_provenance(&self) -> Result<(), String> {
        let provenance = &self.provenance;
        if provenance.version == 0 || !provenance.complete {
            return Err("missing structured provenance".into());
        }
        if provenance.version != PROVENANCE_VERSION {
            return Err(format!(
                "provenance version {}; expected {PROVENANCE_VERSION}",
                provenance.version
            ));
        }
        let mut covered = 0;
        for block in &provenance.blocks {
            if block.start != covered || self.text.get(block.start..block.end).is_none() {
                return Err("provenance blocks do not cover the text".into());
            }
            covered = block.end;
        }
        if covered != self.text.len() {
            return Err("provenance blocks do not cover the text".into());
        }
        let named: BTreeSet<&str> = provenance
            .blocks
            .iter()
            .flat_map(ProvenanceBlock::paths)
            .collect();
        let listed: BTreeSet<&str> = self.referenced_paths.iter().map(String::as_str).collect();
        if named != listed
            || self
                .hits
                .iter()
                .any(|hit| !listed.contains(hit.path.as_str()))
        {
            return Err("referenced_paths differ from the provenance".into());
        }
        Ok(())
    }
}

/// Parameters for an `outline` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlineRequest {
    /// File path used to choose the parser grammar.
    pub path: String,
    /// Source text to outline.
    pub content: String,
    /// Maximum size of the formatted outline in bytes.
    pub max_bytes: usize,
}

/// Result returned by an `outline` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlineReply {
    /// Formatted outline text, or `None` if unavailable.
    pub outline: Option<String>,
}

/// Parameters for a read-only `git_snapshot` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSnapshotRequest {
    /// Workspace directory to inspect.
    pub cwd: String,
    /// Optional sandbox read policy applied by the server when listing changed paths.
    #[serde(default)]
    pub sandbox: Option<SandboxReadPolicy>,
}

/// Tracking branch commit divergence reported by `git_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitAheadBehind {
    /// Commits reachable from `HEAD` but not from the upstream branch.
    pub ahead: u32,
    /// Commits reachable from the upstream branch but not from `HEAD`.
    pub behind: u32,
}

/// Compact summary of one recent commit returned by `git_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommitSummary {
    /// Full hexadecimal commit object ID.
    pub hash: String,
    /// Committer Unix timestamp in seconds.
    pub timestamp: i64,
    /// Sanitized single-line commit subject, bounded to at most 120 characters.
    pub subject: String,
}

/// Bounded, sanitized snapshot returned by a `git_snapshot` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSnapshotReply {
    /// Current branch name, or `None` when `HEAD` is detached.
    #[serde(default)]
    pub branch: Option<String>,
    /// Current `HEAD` commit object ID, or `None` for an unborn repository.
    #[serde(default)]
    pub head: Option<String>,
    /// Divergence relative to the configured upstream branch, if any.
    #[serde(default)]
    pub ahead_behind: Option<GitAheadBehind>,
    /// Workspace-relative paths with staged changes.
    #[serde(default)]
    pub staged: Vec<String>,
    /// Workspace-relative paths with unstaged changes.
    #[serde(default)]
    pub unstaged: Vec<String>,
    /// Workspace-relative untracked paths.
    #[serde(default)]
    pub untracked: Vec<String>,
    /// Sanitized short diff summary line.
    #[serde(default)]
    pub diff_stat: String,
    /// Up to 10 most recent commits.
    #[serde(default)]
    pub recent_commits: Vec<GitCommitSummary>,
    /// Whether any path list, command output, or payload bound was truncated.
    #[serde(default)]
    pub truncated: bool,
}

// Bound serialization itself, rather than measuring an already allocated JSON string.
#[derive(Default)]
pub(crate) struct Frame(Vec<u8>);

impl Write for Frame {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_FRAME_BYTES - self.0.len() {
            return Err(io::Error::other("code search frame too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn frame(id: u64, method: &str, params: impl Serialize) -> Result<Vec<u8>, ClientError> {
    let mut output = Frame::default();
    serde_json::to_writer(&mut output, &Request { id, method, params })
        .map_err(|err| ClientError::InvalidArgument(err.to_string()))?;
    output.0.push(b'\n');
    Ok(output.0)
}

pub(crate) fn read_one_response(
    input: &mut impl BufRead,
    line: &mut Vec<u8>,
) -> io::Result<RpcResponse> {
    line.clear();
    input
        .by_ref()
        .take(MAX_FRAME_BYTES as u64 + 1)
        .read_until(b'\n', line)?;
    if line.pop() != Some(b'\n') {
        return Err(io::Error::other(
            "incomplete or oversized code search frame",
        ));
    }
    serde_json::from_slice(line).map_err(Into::into)
}

/// Read one bounded JSON-RPC response frame from `reader` before an absolute `deadline`,
/// updating `SO_RCVTIMEO` before each read so a slow-drip peer cannot extend the deadline.
#[cfg(unix)]
pub(crate) fn read_one_unix_response_before(
    reader: &mut BufReader<UnixStream>,
    line: &mut Vec<u8>,
    deadline: Instant,
) -> io::Result<RpcResponse> {
    line.clear();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ping response timed out",
            ));
        }
        reader.get_ref().set_read_timeout(Some(remaining))?;
        let chunk = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if chunk.is_empty() {
            return Err(io::Error::other(
                "incomplete or oversized code search frame",
            ));
        }
        let end = chunk.iter().position(|&b| b == b'\n');
        let count = end.unwrap_or(chunk.len());
        if count > MAX_FRAME_BYTES - line.len() {
            return Err(io::Error::other(
                "incomplete or oversized code search frame",
            ));
        }
        line.extend_from_slice(&chunk[..count]);
        reader.consume(count + usize::from(end.is_some()));
        if end.is_some() {
            return serde_json::from_slice(line).map_err(Into::into);
        }
    }
}

pub(crate) fn read_responses_buffered(
    mut input: impl BufRead,
    pending: &Pending,
) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        let response = read_one_response(&mut input, &mut line)?;
        if let Some(reply) = lock(pending).remove(&response.id) {
            let _ = reply.send(Ok(response));
        }
    }
}

pub(crate) fn read_responses(stdout: impl Read, pending: &Pending) -> io::Result<()> {
    read_responses_buffered(BufReader::new(stdout), pending)
}
