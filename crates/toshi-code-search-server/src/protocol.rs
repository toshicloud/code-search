//! Newline-delimited request and reply frames. The cap excludes the delimiter.

use std::io::{self, BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Version of the request/reply protocol advertised by the `ping` handshake.
pub const PROTOCOL_VERSION: u32 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum FrameRead {
    Line(Vec<u8>),
    Eof,
    TooLarge,
}

pub fn read_line_capped<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<FrameRead> {
    let mut line = Vec::new();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if line.is_empty() {
                FrameRead::Eof
            } else {
                FrameRead::Line(line)
            });
        }
        let end = chunk.iter().position(|&b| b == b'\n');
        let count = end.unwrap_or(chunk.len());
        if count > max_bytes - line.len() {
            // Discard the rest directly from the input buffer, even for an unterminated frame.
            reader.skip_until(b'\n')?;
            return Ok(FrameRead::TooLarge);
        }
        if line.capacity() < line.len() + count {
            let target = (line.capacity() * 2).max(line.len() + count).min(max_bytes);
            line.reserve_exact(target - line.len());
        }
        line.extend_from_slice(&chunk[..count]);
        reader.consume(count + usize::from(end.is_some()));
        if end.is_some() {
            return Ok(FrameRead::Line(line));
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    pub result: Value,
    pub error: Option<RpcError>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcError {
    pub code: String,
    pub message: String,
}

impl Response {
    pub fn success(id: u64, result: Value) -> Self {
        Self {
            id,
            result,
            error: None,
        }
    }

    pub fn error(id: u64, code: &str, message: impl Into<String>) -> Self {
        Self {
            id,
            result: Value::Null,
            error: Some(RpcError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxReadPolicyWire {
    #[serde(default)]
    pub read_denies: Vec<String>,
    #[serde(default)]
    pub read_exceptions: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OutlineParams {
    pub path: String,
    pub content: String,
    pub max_bytes: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OutlineResult {
    pub outline: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SearchParams {
    pub args: Value,
    pub cwd: Option<String>,
    #[serde(default)]
    pub session_id: String,
    /// The effective read exclusions of the asking session. Absent, the caller named none: that is not leave to read
    /// everything through a shared index, so the search is answered from one only this session uses.
    pub sandbox: Option<SandboxReadPolicyWire>,
}

/// Version of [`SearchProvenance`].
pub const PROVENANCE_VERSION: u32 = 1;

/// Which files each part of an answer names, recorded as the answer was rendered.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchProvenance {
    pub version: u32,
    /// Every file named anywhere in the text is listed in the block that names it.
    pub complete: bool,
    /// The blocks in order; their byte ranges cover the text without a gap.
    pub blocks: Vec<ProvenanceBlock>,
}

/// One block of the text and its workspace-relative files, by why it names them.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceBlock {
    pub start: usize,
    pub end: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primary: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metadata: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit: Option<HitSeed>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SearchResult {
    pub text: String,
    pub truncated: bool,
    pub is_error: bool,
    pub error_code: Option<String>,
    #[serde(default)]
    pub referenced_paths: Vec<String>,
    pub hits: Vec<HitSeed>,
    /// `referenced_paths` is the union of its blocks' files.
    #[serde(default)]
    pub provenance: SearchProvenance,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitSeed {
    pub path: String,
    pub symbol: Option<String>,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PrewarmParams {
    pub cwd: String,
    /// The policy the walk runs under. Without one nothing is walked.
    #[serde(default)]
    pub sandbox: Option<SandboxReadPolicyWire>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InvalidateParams {
    pub root: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CancelParams {
    pub request_id: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct GitSnapshotParams {
    pub cwd: String,
    #[serde(default)]
    pub sandbox: Option<SandboxReadPolicyWire>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitAheadBehind {
    pub ahead: u32,
    pub behind: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommitSummary {
    pub hash: String,
    pub timestamp: i64,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSnapshotResult {
    pub branch: Option<String>,
    pub head: Option<String>,
    pub ahead_behind: Option<GitAheadBehind>,
    pub staged: Vec<String>,
    pub unstaged: Vec<String>,
    pub untracked: Vec<String>,
    pub diff_stat: String,
    pub recent_commits: Vec<GitCommitSummary>,
    pub truncated: bool,
}

pub fn write_response<W: Write>(writer: &mut W, resp: &Response) -> io::Result<()> {
    let bytes = serde_json::to_vec(resp)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "response exceeds frame limit",
        ));
    }
    writer.write_all(&bytes)?;
    writer.write_all(b"\n")?;
    writer.flush()
}
