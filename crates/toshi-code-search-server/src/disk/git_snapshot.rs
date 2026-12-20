//! Bounded, read-only git repository snapshot built on the hardened git runner.
//!
//! Reuses `git_history`'s CVE-2026-45033 hardened command environment (`core.fsmonitor=false`,
//! `core.hooksPath=/dev/null`, `safe.bareRepository=explicit`, `diff.external=`, disabled
//! repository filters, sanitized `GIT_CONFIG_*` env, and `O_NOFOLLOW` `.git/HEAD` reads),
//! enforces `--no-optional-locks`, `--no-ext-diff`, `--no-textconv`, and strict `--`, and
//! bounds every invocation, count, and rendered field.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::disk::git_history::{
    HARDENED_GIT_OVERRIDES, disabled_filter_overrides, git_command, oid, read_head,
    run_git_bounded_raw, set_config_pairs,
};
use crate::disk::git_index::resolve_git_dirs;
use crate::protocol::{GitAheadBehind, GitCommitSummary, GitSnapshotResult};
use crate::workspace::ReadPolicy;
use crate::workspace::is_invisible_format_char;
use crate::workspace::pack::sandbox_fs;

/// Maximum total changed-path entries across `staged`, `unstaged`, and `untracked`.
pub const MAX_CHANGED_PATHS: usize = 128;
/// Maximum number of recent commits returned in a snapshot.
pub const MAX_RECENT_COMMITS: usize = 10;
/// Maximum length of a commit subject in Unicode scalar values.
pub const MAX_SUBJECT_CHARS: usize = 120;
/// Maximum serialized JSON payload size in bytes.
pub const MAX_SNAPSHOT_BYTES: usize = 24 * 1024;
/// Per-command wall-clock timeout for git invocations.
pub const GIT_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(3);

const MAX_BRANCH_CHARS: usize = 256;
const MAX_PATH_CHARS: usize = 512;
const MAX_DIFF_STAT_CHARS: usize = 2048;
const MAX_STATUS_RAW_BYTES: usize = 256 * 1024;
const MAX_DIFF_STAT_RAW_BYTES: usize = 64 * 1024;
const MAX_LOG_RAW_BYTES: usize = 64 * 1024;

/// Failure returned when a git snapshot cannot be produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    /// The requested directory is missing, malformed, or not a git repository.
    InvalidArgument(String),
    /// The sandbox read policy denied access to the requested directory.
    PermissionDenied(String),
    /// Git was unavailable or the status command failed or timed out.
    Unavailable(String),
}

fn hardened_command(root: &str, filter_overrides: &[(String, &'static str)]) -> Option<Command> {
    let mut git = git_command(root)?;
    if !filter_overrides.is_empty() {
        set_config_pairs(
            &mut git,
            HARDENED_GIT_OVERRIDES.len(),
            filter_overrides.iter().map(|(k, v)| (k.as_str(), *v)),
        )?;
    }
    git.arg("--no-optional-locks");
    Some(git)
}

/// Strip ANSI escape sequences, ASCII control characters, and invisible Unicode format/BiDi/tag
/// characters, then truncate to at most `max_chars` Unicode scalar values.
pub(crate) fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut count = 0;
    while i < bytes.len() && count < max_chars {
        let b = bytes[i];
        if b == 0x1B {
            i = skip_ansi_escape(bytes, i + 1);
            continue;
        }
        // C1 CSI (U+009B encoded as UTF-8 0xC2 0x9B).
        if b == 0xC2 && bytes.get(i + 1) == Some(&0x9B) {
            i = skip_csi_body(bytes, i + 2);
            continue;
        }
        let rest = &input[i..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        i += ch.len_utf8();
        if ch.is_control() || is_invisible_format_char(ch) {
            continue;
        }
        out.push(ch);
        count += 1;
    }
    out
}

fn skip_ansi_escape(bytes: &[u8], mut i: usize) -> usize {
    let Some(&next) = bytes.get(i) else {
        return i;
    };
    match next {
        // CSI: ESC [ params intermediates final
        b'[' => skip_csi_body(bytes, i + 1),
        // OSC / DCS / PM / APC: terminated by BEL (0x07) or ST (ESC \)
        b']' | b'P' | b'^' | b'_' => {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == 0x07 {
                    return i + 1;
                }
                if bytes[i] == 0x1B && bytes.get(i + 1) == Some(&b'\\') {
                    return i + 2;
                }
                i += 1;
            }
            i
        }
        // Single-byte escape sequence (e.g. ESC c, ESC 7, ESC =)
        0x30..=0x7E => i + 1,
        _ => i + 1,
    }
}

fn skip_csi_body(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if (0x40..=0x7E).contains(&b) {
            break;
        }
    }
    i
}

fn is_safe_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\0')
        && !path.split('/').any(|seg| seg == "..")
}

fn allowed_path(real_root: &Path, policy: Option<&ReadPolicy>, rel: &str) -> bool {
    if !is_safe_relative_path(rel) {
        return false;
    }
    let Some(policy) = policy else {
        return true;
    };
    let joined = real_root.join(rel);
    let Some(joined_str) = joined.to_str() else {
        return false;
    };
    sandbox_fs::check_read(Some(policy), joined_str).is_ok()
}

/// Produce a bounded, sanitized, read-only git snapshot for `cwd`.
pub fn git_snapshot(cwd: &str, policy: Option<&ReadPolicy>) -> Result<GitSnapshotResult, SnapshotError> {
    if cwd.is_empty() || cwd.contains('\0') {
        return Err(SnapshotError::InvalidArgument("expected a workspace path".into()));
    }
    let raw_path = Path::new(cwd);
    if !raw_path.is_dir() {
        return Err(SnapshotError::InvalidArgument("workspace path is not a directory".into()));
    }
    let real_root = raw_path
        .canonicalize()
        .map_err(|err| SnapshotError::Unavailable(err.to_string()))?;
    let real_root_str = real_root
        .to_str()
        .ok_or_else(|| SnapshotError::PermissionDenied("non-UTF-8 workspace root".into()))?;
    if let Err(err) = sandbox_fs::check_read(policy, real_root_str) {
        return Err(SnapshotError::PermissionDenied(err.message));
    }
    if resolve_git_dirs(&real_root).is_none() {
        return Err(SnapshotError::InvalidArgument("not a git repository".into()));
    }

    let filter_overrides = disabled_filter_overrides(real_root_str)
        .ok_or_else(|| SnapshotError::Unavailable("failed to inspect repository config".into()))?;

    let mut head = read_head(&real_root);
    let mut branch: Option<String> = None;
    let mut ahead_behind: Option<GitAheadBehind> = None;
    let mut staged = Vec::new();
    let mut unstaged = Vec::new();
    let mut untracked = Vec::new();
    let mut truncated = false;

    let status_cmd = hardened_command(real_root_str, &filter_overrides)
        .ok_or_else(|| SnapshotError::Unavailable("git executable not found".into()))?;
    let status_args = [
        "status",
        "--porcelain=v2",
        "--branch",
        "-z",
        "--no-renames",
        "--untracked-files=normal",
        "--",
        ".",
    ];
    let (status_exit, status_bytes) =
        run_git_bounded_raw(status_cmd, &status_args, GIT_SNAPSHOT_TIMEOUT, MAX_STATUS_RAW_BYTES)
            .ok_or_else(|| SnapshotError::Unavailable("git status failed or timed out".into()))?;
    if status_bytes.len() == MAX_STATUS_RAW_BYTES {
        truncated = true;
    } else if !status_exit.is_some_and(|st| st.success()) {
        return Err(SnapshotError::Unavailable("git status exited with error".into()));
    }

    parse_status_v2(
        &status_bytes,
        status_bytes.len() == MAX_STATUS_RAW_BYTES,
        &real_root,
        policy,
        &mut head,
        &mut branch,
        &mut ahead_behind,
        &mut staged,
        &mut unstaged,
        &mut untracked,
        &mut truncated,
    );

    let diff_stat = read_diff_stat(real_root_str, &filter_overrides, head.is_some(), &mut truncated);
    let recent_commits = if head.is_some() {
        read_recent_commits(real_root_str, &filter_overrides, &mut truncated)
    } else {
        Vec::new()
    };

    let mut result = GitSnapshotResult {
        branch,
        head,
        ahead_behind,
        staged,
        unstaged,
        untracked,
        diff_stat,
        recent_commits,
        truncated,
    };
    enforce_payload_bound(&mut result);
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn parse_status_v2(
    bytes: &[u8],
    capped: bool,
    real_root: &Path,
    policy: Option<&ReadPolicy>,
    head: &mut Option<String>,
    branch: &mut Option<String>,
    ahead_behind: &mut Option<GitAheadBehind>,
    staged: &mut Vec<String>,
    unstaged: &mut Vec<String>,
    untracked: &mut Vec<String>,
    truncated: &mut bool,
) {
    let mut records = bytes.split(|&b| b == 0).peekable();
    let mut total = 0usize;
    let mut push_path = |target: &mut Vec<String>, rel: &str| {
        if !allowed_path(real_root, policy, rel) {
            return;
        }
        if total >= MAX_CHANGED_PATHS {
            *truncated = true;
            return;
        }
        let cleaned = sanitize_text(rel, MAX_PATH_CHARS);
        if cleaned.is_empty() {
            return;
        }
        target.push(cleaned);
        total += 1;
    };

    while let Some(raw) = records.next() {
        if raw.is_empty() {
            continue;
        }
        if capped && records.peek().is_none() {
            // Trailing partial record from a capped buffer cannot be trusted.
            *truncated = true;
            break;
        }
        let Ok(line) = std::str::from_utf8(raw) else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("# ") {
            if let Some(raw_oid) = rest.strip_prefix("branch.oid ") {
                if head.is_none() && raw_oid != "(initial)" {
                    *head = oid(raw_oid.as_bytes());
                }
            } else if let Some(raw_head) = rest.strip_prefix("branch.head ") {
                if raw_head == "(detached)" {
                    *branch = None;
                } else {
                    let cleaned = sanitize_text(raw_head, MAX_BRANCH_CHARS);
                    if !cleaned.is_empty() {
                        *branch = Some(cleaned);
                    }
                }
            } else if let Some(raw_ab) = rest.strip_prefix("branch.ab ") {
                *ahead_behind = parse_ahead_behind(raw_ab);
            }
        } else if let Some(rest) = line.strip_prefix("1 ") {
            if let Some((xy, path)) = parse_ordinary_entry(rest) {
                let mut chars = xy.chars();
                let x = chars.next().unwrap_or('.');
                let y = chars.next().unwrap_or('.');
                if x != '.' {
                    push_path(staged, path);
                }
                if y != '.' {
                    push_path(unstaged, path);
                }
            }
        } else if let Some(rest) = line.strip_prefix("2 ") {
            // Even with `--no-renames`, consume the trailing original path record defensively.
            let _orig = records.next();
            if let Some((xy, path)) = parse_rename_entry(rest) {
                let mut chars = xy.chars();
                let x = chars.next().unwrap_or('.');
                let y = chars.next().unwrap_or('.');
                if x != '.' {
                    push_path(staged, path);
                }
                if y != '.' {
                    push_path(unstaged, path);
                }
            }
        } else if let Some(rest) = line.strip_prefix("u ") {
            if let Some(path) = nth_field_tail(rest, 9) {
                push_path(unstaged, path);
            }
        } else if let Some(path) = line.strip_prefix("? ") {
            push_path(untracked, path);
        }
    }
}

fn parse_ahead_behind(raw: &str) -> Option<GitAheadBehind> {
    let mut parts = raw.split_whitespace();
    let ahead = parts.next()?.strip_prefix('+')?.parse::<u32>().ok()?;
    let behind = parts.next()?.strip_prefix('-')?.parse::<u32>().ok()?;
    Some(GitAheadBehind { ahead, behind })
}

fn parse_ordinary_entry(rest: &str) -> Option<(&str, &str)> {
    // Format after "1 ": <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>
    let xy = rest.split(' ').next()?;
    let path = nth_field_tail(rest, 7)?;
    Some((xy, path))
}

fn parse_rename_entry(rest: &str) -> Option<(&str, &str)> {
    // Format after "2 ": <XY> <sub> <mH> <mI> <mW> <hH> <hI> <X><score> <path>
    let xy = rest.split(' ').next()?;
    let path = nth_field_tail(rest, 8)?;
    Some((xy, path))
}

fn nth_field_tail(mut s: &str, spaces: usize) -> Option<&str> {
    for _ in 0..spaces {
        let idx = s.find(' ')?;
        s = &s[idx + 1..];
    }
    (!s.is_empty()).then_some(s)
}

fn read_diff_stat(
    root: &str,
    filter_overrides: &[(String, &'static str)],
    has_head: bool,
    truncated: &mut bool,
) -> String {
    let Some(cmd) = hardened_command(root, filter_overrides) else {
        return String::new();
    };
    let mut args = vec!["diff", "--no-ext-diff", "--no-textconv", "--shortstat"];
    if has_head {
        args.push("HEAD");
    }
    args.extend(["--", "."]);
    let Some((status, bytes)) =
        run_git_bounded_raw(cmd, &args, GIT_SNAPSHOT_TIMEOUT, MAX_DIFF_STAT_RAW_BYTES)
    else {
        *truncated = true;
        return String::new();
    };
    if bytes.len() == MAX_DIFF_STAT_RAW_BYTES {
        *truncated = true;
    } else if !status.is_some_and(|st| st.success()) {
        return String::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    sanitize_text(text.trim(), MAX_DIFF_STAT_CHARS)
}

fn read_recent_commits(
    root: &str,
    filter_overrides: &[(String, &'static str)],
    truncated: &mut bool,
) -> Vec<GitCommitSummary> {
    let Some(cmd) = hardened_command(root, filter_overrides) else {
        return Vec::new();
    };
    let limit = MAX_RECENT_COMMITS.to_string();
    let args = [
        "log",
        "--no-ext-diff",
        "--no-textconv",
        "--no-show-signature",
        "-n",
        &limit,
        "--format=%x1e%H%x1f%ct%x1f%s",
        "--",
        ".",
    ];
    let Some((status, bytes)) =
        run_git_bounded_raw(cmd, &args, GIT_SNAPSHOT_TIMEOUT, MAX_LOG_RAW_BYTES)
    else {
        *truncated = true;
        return Vec::new();
    };
    if bytes.len() == MAX_LOG_RAW_BYTES {
        *truncated = true;
    } else if !status.is_some_and(|st| st.success()) {
        return Vec::new();
    }
    let mut commits = Vec::new();
    for raw in bytes.split(|&b| b == 0x1E).skip(1) {
        if commits.len() >= MAX_RECENT_COMMITS {
            break;
        }
        let mut fields = raw.splitn(3, |&b| b == 0x1F);
        let (Some(raw_hash), Some(raw_ts), Some(raw_subj)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Some(hash) = oid(raw_hash.trim_ascii()) else {
            continue;
        };
        let timestamp = std::str::from_utf8(raw_ts.trim_ascii())
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let subject_lossy = String::from_utf8_lossy(raw_subj);
        let subject = sanitize_text(subject_lossy.trim(), MAX_SUBJECT_CHARS);
        commits.push(GitCommitSummary {
            hash,
            timestamp,
            subject,
        });
    }
    commits
}

fn serialized_len(result: &GitSnapshotResult) -> usize {
    serde_json::to_vec(result).map_or(usize::MAX, |bytes| bytes.len())
}

fn enforce_payload_bound(result: &mut GitSnapshotResult) {
    while serialized_len(result) > MAX_SNAPSHOT_BYTES {
        result.truncated = true;
        if result.untracked.pop().is_some()
            || result.unstaged.pop().is_some()
            || result.staged.pop().is_some()
            || result.recent_commits.pop().is_some()
        {
            continue;
        }
        if !result.diff_stat.is_empty() {
            let keep = result.diff_stat.chars().count() / 2;
            result.diff_stat = result.diff_stat.chars().take(keep).collect();
            continue;
        }
        if let Some(branch) = result.branch.as_mut()
            && !branch.is_empty()
        {
            let keep = branch.chars().count() / 2;
            *branch = branch.chars().take(keep).collect();
            continue;
        }
        break;
    }
}

#[cfg(test)]
#[path = "git_snapshot_tests.rs"]
mod tests;
