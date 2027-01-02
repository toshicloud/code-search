//! Recent workspace history supplied by the host, or by an in-memory repository for tests.

#![forbid(unsafe_code)]

/// Maximum number of recent commits examined per workspace.
pub const MAX_COMMITS: usize = 2_000;
/// Larger changes contribute neither co-change pairs nor commit intent.
pub const MAX_FILES_PER_COMMIT: usize = 40;
/// Maximum body prefix indexed for each commit, in UTF-8 bytes.
pub const MAX_COMMIT_BODY_BYTES: usize = 4_096;
/// Maximum length of a diff selector, including both endpoints of a range.
pub const MAX_DIFF_SPEC_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DiffSpec {
    Working,
    Staged,
    Ref(String),
    Range(String),
}

impl DiffSpec {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "working" | "unstaged" => return Ok(Self::Working),
            "staged" => return Ok(Self::Staged),
            _ => {}
        }
        if raw.is_empty() || raw.len() > MAX_DIFF_SPEC_BYTES {
            return Err(format!(
                "expected a diff selector of 1–{MAX_DIFF_SPEC_BYTES} bytes"
            ));
        }
        if raw.starts_with('-')
            || !raw.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'~' | b'^')
            })
        {
            return Err("use ASCII letters, digits or _-./~^ and no leading dash".into());
        }
        // Prefer three dots. Single-ref validation rejects extra dots at either
        // boundary, missing endpoints and additional ranges.
        if let Some((left, right)) = raw.split_once("...").or_else(|| raw.split_once("..")) {
            validate_single_ref(left)?;
            validate_single_ref(right)?;
            Ok(Self::Range(raw.to_owned()))
        } else {
            validate_single_ref(raw)?;
            Ok(Self::Ref(raw.to_owned()))
        }
    }

    pub fn label(&self) -> &str {
        self.as_str()
    }

    pub fn is_working(&self) -> bool {
        matches!(self, Self::Working)
    }

    pub fn is_staged(&self) -> bool {
        matches!(self, Self::Staged)
    }

    /// Selector arguments for `git diff`, excluding the command, options and path separator.
    pub fn git_args(&self) -> Vec<&str> {
        match self {
            Self::Working => vec![],
            Self::Staged => vec!["--cached"],
            Self::Ref(raw) | Self::Range(raw) => vec![raw],
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Working => "working",
            Self::Staged => "staged",
            Self::Ref(raw) | Self::Range(raw) => raw,
        }
    }
}

fn validate_single_ref(token: &str) -> Result<(), String> {
    let (base, suffix) = token.split_at(token.find(['~', '^']).unwrap_or(token.len()));
    if base.starts_with('-')
        || base.contains("..")
        || base.split('/').any(|part| {
            part.is_empty()
                || part.starts_with('.')
                || part.ends_with('.')
                || part.ends_with(".lock")
        })
    {
        return Err("expected a branch, tag or commit at each endpoint (e.g. main..HEAD)".into());
    }
    if !suffix
        .bytes()
        .all(|b| matches!(b, b'~' | b'^' | b'0'..=b'9'))
    {
        return Err("use only ~, ^ and digits in a revision suffix (e.g. HEAD~2)".into());
    }
    Ok(())
}

/// A non-merge commit with workspace-relative paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRecord {
    pub oid: String,
    pub subject: String,
    pub body: String,
    pub files: Vec<String>,
}

pub type CommitSummary = CommitRecord;

/// Read-only history of a workspace. Unavailable history never prevents code search.
pub trait GitHistoryProvider: Send + Sync {
    /// Fast HEAD fingerprint (e.g. commit oid), or `None` if unavailable or not a git repo.
    fn head_fingerprint(&self, workspace_root: &str) -> Option<String>;

    /// Up to `max_commits` newest non-merge commits, or `None` if unavailable or not a git repo.
    fn recent_commits(&self, workspace_root: &str, max_commits: usize)
    -> Option<Vec<CommitRecord>>;

    /// Bounded unified diff of the working tree or, when staged, the index.
    fn unified_diff(&self, _workspace_root: &str, _staged: bool) -> Option<String> {
        None
    }

    fn unified_diff_spec(&self, workspace_root: &str, spec: &DiffSpec) -> Option<String> {
        match spec {
            DiffSpec::Working => self.unified_diff(workspace_root, false),
            DiffSpec::Staged => self.unified_diff(workspace_root, true),
            DiffSpec::Ref(_) | DiffSpec::Range(_) => None,
        }
    }

    /// [`GitHistoryProvider::recent_commits`] as if no path `allow` refuses had ever been committed: such a path adds
    /// nothing to a commit's file count, and a commit of nothing else is left out.
    fn recent_commits_readable(
        &self,
        workspace_root: &str,
        max_commits: usize,
        allow: &dyn Fn(&str) -> bool,
    ) -> Option<Vec<CommitRecord>> {
        let mut commits = self.recent_commits(workspace_root, max_commits)?;
        retain_readable(&mut commits, allow);
        Some(commits)
    }

    /// [`GitHistoryProvider::unified_diff_spec`] without the record of any path `allow` refuses. A provider that
    /// bounds the diff's size overrides this to leave those paths out first, so they never displace a readable one.
    /// `allow` takes names relative to the workspace, and may be asked of one above it (`../.gitattributes`).
    fn unified_diff_readable(
        &self,
        workspace_root: &str,
        spec: &DiffSpec,
        allow: &dyn Fn(&str) -> bool,
    ) -> Option<String> {
        self.unified_diff_spec(workspace_root, spec)
            .map(|diff| readable_diff(&diff, allow))
    }

    /// Maximum time a foreground co-change lookup waits for a cold history build before
    /// returning empty while the build completes in the background. `None` waits synchronously.
    fn cochange_wait_budget(&self) -> Option<std::time::Duration> {
        None
    }

    /// Maximum commit window requested when building the co-change index.
    fn cochange_max_commits(&self) -> usize {
        MAX_COMMITS
    }
}

/// Drop every path `allow` refuses from `commits`, and every commit left with none that had some.
pub fn retain_readable(commits: &mut Vec<CommitRecord>, allow: &dyn Fn(&str) -> bool) {
    commits.retain_mut(|commit| {
        let had_files = !commit.files.is_empty();
        commit.files.retain(|path| allow(path));
        !had_files || !commit.files.is_empty()
    });
}

/// `diff` without each `diff --git` record that names a path `allow` refuses, or one it quotes and so can't be told.
pub fn readable_diff(diff: &str, allow: &dyn Fn(&str) -> bool) -> String {
    let mut out = String::with_capacity(diff.len());
    let mut rest = diff;
    while !rest.is_empty() {
        let end = rest
            .match_indices("\ndiff --git ")
            .next()
            .map_or(rest.len(), |(at, _)| at + 1);
        let (record, tail) = rest.split_at(end);
        if !record.starts_with("diff --git ") || record_paths_allowed(record, allow) {
            out.push_str(record);
        }
        rest = tail;
    }
    out
}

fn record_paths_allowed(record: &str, allow: &dyn Fn(&str) -> bool) -> bool {
    let head = record.lines().next().unwrap_or_default();
    let named = head.trim_start_matches("diff --git ");
    if named.contains('"') {
        return false;
    }
    // Without renames both sides are one path, so the header halves evenly even where the path holds ` b/`.
    let half = named.len() / 2;
    if named.as_bytes().get(half) == Some(&b' ')
        && let (Some(old), Some(new)) = (
            named[..half].strip_prefix("a/"),
            named[half + 1..].strip_prefix("b/"),
        )
        && old == new
    {
        return allow(old);
    }
    let mut told = false;
    for line in record.lines().take_while(|line| !line.starts_with("@@ ")) {
        for (prefix, marker) in [
            ("--- ", "a/"),
            ("+++ ", "b/"),
            ("rename from ", ""),
            ("rename to ", ""),
            ("copy from ", ""),
            ("copy to ", ""),
        ] {
            if let Some(path) = line.strip_prefix(prefix).filter(|p| *p != "/dev/null") {
                told = true;
                if !allow(path.strip_prefix(marker).unwrap_or(path)) {
                    return false;
                }
            }
        }
    }
    told
}
pub use memory::InMemoryGitHistory;

mod memory {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, PoisonError};
    #[derive(Default)]
    struct Repo {
        head: String,
        commits: Vec<CommitRecord>,
        working_diff: Option<String>,
        staged_diff: Option<String>,
        spec_diffs: HashMap<String, String>,
    }

    /// Process-local history, counting requests across all workspaces, including misses.
    #[derive(Default)]
    pub struct InMemoryGitHistory {
        repos: Mutex<HashMap<String, Repo>>,
        head_calls: AtomicUsize,
        commits_calls: AtomicUsize,
        diff_calls: AtomicUsize,
    }

    impl InMemoryGitHistory {
        pub fn new() -> Self {
            Self::default()
        }

        /// Replace the workspace's HEAD and newest-first commit list together.
        pub fn set_repo(
            &self,
            workspace_root: impl Into<String>,
            head: impl Into<String>,
            commits: Vec<CommitRecord>,
        ) {
            let mut repos = self.repos.lock().unwrap_or_else(PoisonError::into_inner);
            let repo = repos.entry(workspace_root.into()).or_default();
            repo.head = head.into();
            repo.commits = commits;
        }

        pub fn set_working_diff(&self, workspace_root: impl Into<String>, diff: impl Into<String>) {
            let mut repos = self.repos.lock().unwrap_or_else(PoisonError::into_inner);
            repos.entry(workspace_root.into()).or_default().working_diff = Some(diff.into());
        }

        pub fn set_staged_diff(&self, workspace_root: impl Into<String>, diff: impl Into<String>) {
            let mut repos = self.repos.lock().unwrap_or_else(PoisonError::into_inner);
            repos.entry(workspace_root.into()).or_default().staged_diff = Some(diff.into());
        }

        pub fn set_ref_diff(
            &self,
            workspace_root: impl Into<String>,
            spec: impl Into<String>,
            diff: impl Into<String>,
        ) {
            let mut repos = self.repos.lock().unwrap_or_else(PoisonError::into_inner);
            let repo = repos.entry(workspace_root.into()).or_default();
            repo.spec_diffs.insert(spec.into(), diff.into());
        }

        pub fn set_diffs(
            &self,
            workspace_root: impl Into<String>,
            working: Option<String>,
            staged: Option<String>,
        ) {
            let mut repos = self.repos.lock().unwrap_or_else(PoisonError::into_inner);
            let repo = repos.entry(workspace_root.into()).or_default();
            repo.working_diff = working;
            repo.staged_diff = staged;
        }

        pub fn clear_repo(&self, workspace_root: &str) {
            self.repos
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(workspace_root);
        }

        pub fn head_calls(&self) -> usize {
            self.head_calls.load(Ordering::Relaxed)
        }

        pub fn commits_calls(&self) -> usize {
            self.commits_calls.load(Ordering::Relaxed)
        }

        pub fn diff_calls(&self) -> usize {
            self.diff_calls.load(Ordering::Relaxed)
        }
    }

    impl GitHistoryProvider for InMemoryGitHistory {
        fn head_fingerprint(&self, workspace_root: &str) -> Option<String> {
            self.head_calls.fetch_add(1, Ordering::Relaxed);
            self.repos
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(workspace_root)
                .map(|repo| repo.head.clone())
        }

        fn recent_commits(
            &self,
            workspace_root: &str,
            max_commits: usize,
        ) -> Option<Vec<CommitRecord>> {
            self.commits_calls.fetch_add(1, Ordering::Relaxed);
            self.repos
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(workspace_root)
                .map(|repo| repo.commits.iter().take(max_commits).cloned().collect())
        }

        fn unified_diff(&self, workspace_root: &str, staged: bool) -> Option<String> {
            self.diff_calls.fetch_add(1, Ordering::Relaxed);
            let repos = self.repos.lock().unwrap_or_else(PoisonError::into_inner);
            let repo = repos.get(workspace_root)?;
            if staged {
                repo.staged_diff.clone()
            } else {
                repo.working_diff.clone()
            }
        }

        fn unified_diff_spec(&self, workspace_root: &str, spec: &DiffSpec) -> Option<String> {
            match spec {
                DiffSpec::Working => self.unified_diff(workspace_root, false),
                DiffSpec::Staged => self.unified_diff(workspace_root, true),
                DiffSpec::Ref(r) | DiffSpec::Range(r) => {
                    self.diff_calls.fetch_add(1, Ordering::Relaxed);
                    let repos = self.repos.lock().unwrap_or_else(PoisonError::into_inner);
                    repos.get(workspace_root)?.spec_diffs.get(r).cloned()
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_use_canonical_labels_and_git_arguments() {
        for (raw, label, args) in [
            ("unstaged", "working", vec![]),
            ("staged", "staged", vec!["--cached"]),
            ("HEAD~1", "HEAD~1", vec!["HEAD~1"]),
            ("main...HEAD", "main...HEAD", vec!["main...HEAD"]),
        ] {
            let spec = DiffSpec::parse(raw).unwrap();
            assert_eq!(spec.as_str(), label);
            assert_eq!(spec.label(), label);
            assert_eq!(spec.git_args(), args);
            assert_eq!(spec.is_working(), label == "working");
            assert_eq!(spec.is_staged(), label == "staged");
        }
    }
}
