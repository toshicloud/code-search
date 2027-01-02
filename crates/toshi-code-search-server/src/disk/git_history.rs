//! Bounded, read-only Git history for workspace code search.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use toshi_safe_git::{BoundedOutput, HardeningOptions, RunLimits, is_valid_oid, read_head};

use crate::workspace::git_history::{
    CommitRecord, DiffSpec, GitHistoryProvider, MAX_COMMIT_BODY_BYTES, MAX_COMMITS,
    MAX_FILES_PER_COMMIT, readable_diff,
};

const HEAD_BYTES: usize = 256;
const TOP_BYTES: usize = 8 * 1024;
const LOG_BYTES: usize = 16 * 1024 * 1024;
const DIFF_BYTES: usize = 1024 * 1024;
const MAX_STDERR_BYTES: usize = 4 * 1024;

pub struct ProcessGitHistory;

pub(crate) fn shared_git_history() -> Arc<dyn GitHistoryProvider> {
    Arc::new(ProcessGitHistory)
}

struct HistoryOptions {
    disabled: bool,
    cutoff: Option<i64>,
}

impl HistoryOptions {
    fn from_env() -> Self {
        Self::parse(
            std::env::var("TOSHI_CODE_SEARCH_DISABLE_GIT_HISTORY")
                .ok()
                .as_deref(),
            std::env::var("TOSHI_GIT_HISTORY_CUTOFF_EPOCH")
                .ok()
                .as_deref(),
        )
    }

    fn parse(disabled: Option<&str>, cutoff: Option<&str>) -> Self {
        Self {
            disabled: disabled.is_some_and(|s| {
                ["1", "true", "yes"]
                    .iter()
                    .any(|v| s.trim().eq_ignore_ascii_case(v))
            }),
            cutoff: cutoff.and_then(|s| s.trim().parse().ok()),
        }
    }

    fn date_args(&self) -> Option<[String; 2]> {
        let cutoff = self.cutoff?;
        // Git's approximate date parser can interpret short @epochs as today.
        // Pin the same limit numerically after --before to avoid exposing newer history.
        Some([
            format!("--before=@{cutoff}"),
            format!("--min-age={}", cutoff.max(0)),
        ])
    }

    fn head_fingerprint(&self, workspace_root: &str) -> Option<String> {
        if self.disabled {
            return None;
        }
        // Git's raw commit dates are unsigned.
        if self.cutoff.is_some_and(|epoch| epoch < 0) {
            return None;
        }
        let dates = self.date_args();
        let args: &[&str] = if let Some([before, age]) = &dates {
            &["rev-list", "-n", "1", before, age, "HEAD"]
        } else {
            if let Some(head) = read_head(Path::new(workspace_root)) {
                return Some(head);
            }
            &["rev-parse", "--verify", "HEAD"]
        };
        let bytes = run_git_bounded(
            git_command(workspace_root)?,
            args,
            Duration::from_secs(2),
            HEAD_BYTES,
        )?;
        if bytes.len() == HEAD_BYTES {
            return None;
        }
        is_valid_oid(bytes.trim_ascii())
    }

    #[cfg(test)]
    fn recent_commits(&self, root: &str, max_commits: usize) -> Option<Vec<CommitRecord>> {
        self.recent_commits_readable(root, max_commits, &|_| true)
    }

    fn recent_commits_readable(
        &self,
        workspace_root: &str,
        max_commits: usize,
        allow: &dyn Fn(&str) -> bool,
    ) -> Option<Vec<CommitRecord>> {
        if self.disabled {
            return None;
        }
        if max_commits == 0 {
            return Some(Vec::new());
        }
        let cap = max_commits.min(MAX_COMMITS);
        let count = cap.to_string();
        let mut args = vec![
            "log",
            "--no-ext-diff",
            "--no-textconv",
            "--no-show-signature",
            "--ignore-submodules=dirty",
            "--relative",
            "--no-merges",
            "-M",
            "--name-status",
            "-z",
            "-n",
            &count,
            "--format=%x1e%H%x1f%ct%x1f%s%x1f%b%x1f",
        ];
        let dates = self.date_args();
        if let Some([before, age]) = &dates {
            args.extend([before.as_str(), age.as_str()]);
        }
        args.extend(["--", "."]);
        let out = run_git_bounded_raw(
            git_command(workspace_root)?,
            &args,
            Duration::from_secs(5),
            LOG_BYTES,
        )?;
        if out.status.is_some_and(|st| !st.success()) {
            return None;
        }
        let bytes = out.stdout;
        let mut records = bytes.split(|&b| b == 0x1e);
        if out.truncated || bytes.len() == LOG_BYTES {
            records.next_back(); // Only a following record separator proves completeness.
        }
        let mut rename_map = HashMap::new();
        Some(
            records
                .skip(1)
                .take(cap)
                .filter_map(|record| parse_record(record, self.cutoff, &mut rename_map, allow))
                .collect(),
        )
    }
}

impl GitHistoryProvider for ProcessGitHistory {
    fn head_fingerprint(&self, workspace_root: &str) -> Option<String> {
        HistoryOptions::from_env().head_fingerprint(workspace_root)
    }

    fn recent_commits(
        &self,
        workspace_root: &str,
        max_commits: usize,
    ) -> Option<Vec<CommitRecord>> {
        self.recent_commits_readable(workspace_root, max_commits, &|_| true)
    }

    fn recent_commits_readable(
        &self,
        workspace_root: &str,
        max_commits: usize,
        allow: &dyn Fn(&str) -> bool,
    ) -> Option<Vec<CommitRecord>> {
        HistoryOptions::from_env().recent_commits_readable(workspace_root, max_commits, allow)
    }

    fn cochange_wait_budget(&self) -> Option<Duration> {
        Some(Duration::from_millis(80))
    }

    fn cochange_max_commits(&self) -> usize {
        250
    }
    fn unified_diff(&self, workspace_root: &str, staged: bool) -> Option<String> {
        self.unified_diff_spec(
            workspace_root,
            if staged {
                &DiffSpec::Staged
            } else {
                &DiffSpec::Working
            },
        )
    }

    fn unified_diff_spec(&self, workspace_root: &str, spec: &DiffSpec) -> Option<String> {
        bounded_diff(workspace_root, spec, None, &[".".to_owned()])
    }

    /// The changed names are listed first and the diff is then asked for the readable ones alone, by name. A denied
    /// file is so never read for the diff, even one first changed after the listing: it spends none of the byte budget
    /// and can't push a readable file past the end of it. `None` where the names are too many for one git call.
    fn unified_diff_readable(
        &self,
        workspace_root: &str,
        spec: &DiffSpec,
        allow: &dyn Fn(&str) -> bool,
    ) -> Option<String> {
        let changed = changed_names(workspace_root, spec)?;
        let (readable, refused): (Vec<&str>, Vec<&str>) = changed
            .iter()
            .map(String::as_str)
            .partition(|path| allow(path));
        if readable.is_empty() {
            return Some(String::new());
        }
        // A name also matches all below it, so where a readable file became a folder what is refused in there is
        // named too.
        let named: HashSet<&str> = readable.iter().copied().collect();
        let below = refused.iter().filter(|path| {
            path.match_indices('/')
                .any(|(at, _)| named.contains(&path[..at]))
        });
        let pathspecs = within_arg_limit(
            readable
                .iter()
                .map(|path| format!(":(literal){path}"))
                .chain(below.map(|path| format!(":(exclude,literal){path}"))),
        )?;
        // A `.gitattributes` the policy refuses must not shape the diff (`-diff`, `binary`, `eol`) either.
        let no_attributes = refuses_attributes(workspace_root, &readable, allow)
            .then(|| empty_tree(workspace_root));
        let diff = bounded_diff(workspace_root, spec, no_attributes, &pathspecs)?;
        // Again on what came back: a file may have changed between the two.
        Some(readable_diff(&diff, allow))
    }
}

/// The most bytes of pathspecs one git call is given.
const MAX_PATHSPEC_BYTES: usize = 96 * 1024;

fn within_arg_limit(pathspecs: impl Iterator<Item = String>) -> Option<Vec<String>> {
    let mut left = MAX_PATHSPEC_BYTES;
    pathspecs
        .map(|spec| {
            left = left.checked_sub(spec.len() + 1)?;
            Some(spec)
        })
        .collect()
}

/// Whether `allow` refuses a `.gitattributes` git would apply to one of `shown`: in the workspace, or in a folder
/// above it up to the top of the worktree. Where that top can't be told, any folder above counts.
fn refuses_attributes(workspace_root: &str, shown: &[&str], allow: &dyn Fn(&str) -> bool) -> bool {
    if !allow(".gitattributes")
        || shown.iter().any(|path| {
            path.match_indices('/')
                .any(|(at, _)| !allow(&format!("{}/.gitattributes", &path[..at])))
        })
    {
        return true;
    }
    let Ok(real) = Path::new(workspace_root).canonicalize() else {
        return true;
    };
    // `allow` takes names relative to the workspace: these go up to `/` and down again.
    let up = "../".repeat(Path::new(workspace_root).components().count() - 1);
    let refused: Vec<&Path> = real
        .ancestors()
        .skip(1)
        .filter(|dir| {
            let file = dir.join(".gitattributes");
            !allow(&format!(
                "{up}{}",
                file.to_string_lossy().trim_start_matches('/')
            ))
        })
        .collect();
    !refused.is_empty()
        && worktree_top(workspace_root)
            .filter(|top| real.starts_with(top))
            .is_none_or(|top| refused.iter().any(|dir| dir.starts_with(&top)))
}

/// The top folder of the worktree `workspace_root` is in, as git tells it.
fn worktree_top(workspace_root: &str) -> Option<PathBuf> {
    let args = ["rev-parse", "--show-toplevel"];
    let git = git_command(workspace_root)?;
    let out = run_git_bounded(git, &args, Duration::from_secs(2), TOP_BYTES)?;
    let top = Path::new(OsStr::from_bytes(out.strip_suffix(b"\n")?));
    top.is_absolute().then(|| top.to_owned())
}

/// The empty tree of the repository's object format: naming it as git's attribute source reads no `.gitattributes`.
fn empty_tree(workspace_root: &str) -> &'static str {
    let sha256 = HistoryOptions::from_env()
        .head_fingerprint(workspace_root)
        .is_some_and(|head| head.len() == 64);
    if sha256 {
        "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
    } else {
        "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    }
}

fn diff_command(workspace_root: &str, spec: &DiffSpec) -> Option<Command> {
    // Callers can construct the public variants without parsing them.
    match spec {
        DiffSpec::Ref(r) if !matches!(DiffSpec::parse(r), Ok(DiffSpec::Ref(_))) => return None,
        DiffSpec::Range(r) if !matches!(DiffSpec::parse(r), Ok(DiffSpec::Range(_))) => {
            return None;
        }
        _ => {}
    }
    if matches!(spec, DiffSpec::Working | DiffSpec::Ref(_)) {
        let overrides = disabled_filter_overrides(workspace_root)?;
        git_command_with_overrides(workspace_root, &overrides)
    } else {
        git_command(workspace_root)
    }
}

fn diff_args<'a>(spec: &'a DiffSpec, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["diff"];
    if matches!(spec, DiffSpec::Staged) {
        args.push("--cached");
    }
    args.extend([
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--no-renames",
        "--ignore-submodules=dirty",
        "--relative",
    ]);
    args.extend(extra);
    if let DiffSpec::Ref(r) | DiffSpec::Range(r) = spec {
        args.push(r);
    }
    args.push("--");
    args
}

/// The workspace-relative paths `spec` changes, told from the index and stats alone where git can.
fn changed_names(workspace_root: &str, spec: &DiffSpec) -> Option<Vec<String>> {
    let mut args = vec!["-c", "diff.autoRefreshIndex=false"];
    args.extend(diff_args(spec, &["--name-only", "-z"]));
    args.push(".");
    let git = diff_command(workspace_root, spec)?;
    let out = run_git_bounded_raw(git, &args, Duration::from_secs(2), LOG_BYTES)?;
    // A cut list would leave out names whose files the diff then showed or counted.
    if out.truncated || out.status.is_some_and(|status| !status.success()) {
        return None;
    }
    out.stdout
        .split(|&b| b == 0)
        .filter(|name| !name.is_empty())
        .map(|name| str::from_utf8(name).ok().map(str::to_owned))
        .collect()
}

fn bounded_diff(
    workspace_root: &str,
    spec: &DiffSpec,
    attr_source: Option<&str>,
    pathspecs: &[String],
) -> Option<String> {
    let source = attr_source.map(|tree| format!("--attr-source={tree}"));
    let mut args: Vec<&str> = source.iter().map(String::as_str).collect();
    args.extend(diff_args(spec, &["--unified=3"]));
    args.extend(pathspecs.iter().map(String::as_str));
    let git = diff_command(workspace_root, spec)?;
    let bytes = run_git_bounded(git, &args, Duration::from_secs(2), DIFF_BYTES)?;
    Some(decode_bounded_diff(&bytes, DIFF_BYTES))
}
fn decode_bounded_diff(bytes: &[u8], limit: usize) -> String {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    if bytes.len() >= limit {
        if let Some(pos) = text.rfind("\ndiff --git ") {
            text.truncate(pos + 1);
        } else if let Some(pos) = text.rfind('\n') {
            text.truncate(pos + 1);
        } else {
            text.clear();
        }
    }
    text
}

pub(super) fn git_command(root: &str) -> Option<Command> {
    git_command_with_overrides(root, &[])
}

pub(super) fn git_command_with_overrides(
    root: &str,
    extra_overrides: &[(String, String)],
) -> Option<Command> {
    if root.is_empty() || root.contains('\0') {
        return None;
    }
    let cwd = Path::new(root);
    if !cwd.is_dir() {
        return None;
    }
    let git_bin = toshi_safe_git::resolve_git_in_path(std::env::var_os("PATH").as_deref())?;
    let discovered = toshi_safe_git::inspect_dir(cwd);
    if !discovered.rejected_includes.is_empty() {
        return None;
    }

    // Partition dynamic and caller overrides because `-c key=value` and
    // `toshi_safe_git` key validation reject `=` inside config subsection names,
    // while `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` preserves them verbatim.
    let mut safe_overrides = Vec::new();
    let mut eq_overrides = Vec::new();
    for (key, value) in discovered
        .dynamic_overrides()
        .into_iter()
        .chain(extra_overrides.iter().cloned())
    {
        if key.is_empty() || key.contains(['\0', '\n', '\r']) || value.contains('\0') {
            return None;
        }
        let target = if key.contains('=') {
            &mut eq_overrides
        } else {
            &mut safe_overrides
        };
        if !target.iter().any(|(k, v)| k == &key && v == &value) {
            target.push((key, value));
        }
    }

    let opts = HardeningOptions {
        inspect_repo_config: false,
        extra_overrides: safe_overrides,
        ..HardeningOptions::default()
    };
    let mut cmd = toshi_safe_git::hardened_command(&git_bin, cwd, [] as [&str; 0], &opts).ok()?;
    if !eq_overrides.is_empty() {
        let mut index = cmd
            .get_envs()
            .find_map(|(k, v)| (k == OsStr::new("GIT_CONFIG_COUNT")).then_some(v))
            .flatten()
            .and_then(|v| v.to_str())
            .and_then(|s| s.parse::<usize>().ok())?;
        for (key, value) in eq_overrides {
            cmd.env(format!("GIT_CONFIG_KEY_{index}"), key);
            cmd.env(format!("GIT_CONFIG_VALUE_{index}"), value);
            index = index.checked_add(1)?;
        }
        cmd.env("GIT_CONFIG_COUNT", index.to_string());
    }
    Some(cmd)
}

pub(super) fn disabled_filter_overrides(workspace_root: &str) -> Option<Vec<(String, String)>> {
    let git_bin = toshi_safe_git::resolve_git_in_path(std::env::var_os("PATH").as_deref())?;
    toshi_safe_git::disabled_filter_overrides(
        &git_bin,
        Path::new(workspace_root),
        Duration::from_secs(1),
    )
    .ok()
}

fn run_git_bounded(
    git: Command,
    args: &[&str],
    timeout: Duration,
    limit: usize,
) -> Option<Vec<u8>> {
    let out = run_git_bounded_raw(git, args, timeout, limit)?;
    match out.status {
        Some(status) if !status.success() => None,
        _ => Some(out.stdout),
    }
}

pub(super) fn run_git_bounded_raw(
    mut git: Command,
    args: &[&str],
    timeout: Duration,
    limit: usize,
) -> Option<BoundedOutput> {
    git.args(args);
    let limits = RunLimits {
        timeout,
        max_stdout_bytes: limit,
        max_stderr_bytes: MAX_STDERR_BYTES,
    };
    toshi_safe_git::run_git_bounded_raw(git, &limits, &|| false).ok()
}

fn parse_record(
    record: &[u8],
    cutoff: Option<i64>,
    rename_map: &mut HashMap<String, String>,
    allow: &dyn Fn(&str) -> bool,
) -> Option<CommitRecord> {
    let mut fields = record.splitn(5, |&b| b == 0x1f);
    let oid = is_valid_oid(fields.next()?)?;
    let timestamp = str::from_utf8(fields.next()?).ok()?.parse::<i64>().ok()?;
    if cutoff.is_some_and(|epoch| timestamp > epoch) {
        return None;
    }
    let subject = String::from_utf8_lossy(fields.next()?).into_owned();
    let body = String::from_utf8_lossy(fields.next()?);
    let trailer = format!("\x1fct:{timestamp}");
    let end = body.floor_char_boundary(MAX_COMMIT_BODY_BYTES - trailer.len());
    let body = format!("{}{trailer}", &body[..end]);
    let mut tokens = fields.next()?.split(|&b| b == 0);
    let mut touched = 0usize;
    let mut hidden = false;
    let mut files = Vec::new();
    while let Some(status) = tokens.next() {
        let status = status.strip_prefix(b"\n").unwrap_or(status);
        if status.is_empty() {
            continue;
        }
        let code = status.first().copied();
        let source = if matches!(code, Some(b'R' | b'C')) {
            Some(tokens.next()?)
        } else {
            None
        };
        let path = tokens.next()?;
        // A path the caller may not read counts for nothing here, not even toward the size of the commit.
        let refused = |raw: &[u8]| clean_path(raw).is_some_and(|path| !allow(&path));
        if refused(path) {
            hidden = true;
            continue;
        }
        // Moved here from somewhere refused, it is a new file.
        let source = source.filter(|old| !refused(old));
        touched += 1;
        if code == Some(b'D') || (touched > MAX_FILES_PER_COMMIT && code != Some(b'R')) {
            continue;
        }
        let Some(path) = clean_path(path) else {
            continue;
        };
        let path = rename_map.get(&path).cloned().unwrap_or(path);
        // Even a bulk rename connects older non-bulk records to today's paths.
        if code == Some(b'R')
            && let Some(old) = source.and_then(clean_path)
        {
            rename_map.insert(old, path.clone());
        }

        if touched <= MAX_FILES_PER_COMMIT && !files.contains(&path) {
            files.push(path);
        }
    }
    if hidden && files.is_empty() {
        return None;
    }
    (touched <= MAX_FILES_PER_COMMIT).then_some(CommitRecord {
        oid,
        subject,
        body,
        files,
    })
}

fn clean_path(bytes: &[u8]) -> Option<String> {
    let path = str::from_utf8(bytes).ok()?.replace('\\', "/");
    let path = path.trim_start_matches("./");
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\0')
        || path.split('/').any(|p| p == "..")
    {
        return None;
    }
    Some(path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{ReadPolicy, check_read};
    use std::cell::Cell;
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use toshi_safe_git::{
        HARDENED_STATIC, REDIRECT_ENV, reset_git_config, resolve_git_in_path, set_config_pairs,
    };

    struct Repo(PathBuf);

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Repo {
        fn empty() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let name = format!(
                "git-history-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let dir = std::env::temp_dir().join(name);
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn root(&self) -> &str {
            self.0.to_str().unwrap()
        }

        fn git(&self, args: &[&str]) {
            let status = git_command(self.root())
                .unwrap()
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(["-c", "user.name=Test", "-c", "user.email=toshi-test-local"])
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}: {status}");
        }

        fn commit(&self, name: &str) {
            fs::write(self.0.join(name), name).unwrap();
            self.git(&["add", "."]);
            self.git(&["commit", "-m", name]);
        }
    }

    #[test]
    fn reads_loose_detached_symbolic_and_packed_heads_without_git() {
        let repo = Repo::empty();
        let gitdir = repo.0.join(".git");
        let heads = gitdir.join("refs/heads");
        fs::create_dir_all(&heads).unwrap();
        let branch = heads.join("main");
        let head = gitdir.join("HEAD");
        let id = "a".repeat(40);
        fs::write(&head, "ref: refs/heads/main\n").unwrap();
        fs::write(&branch, format!("{id}\n")).unwrap();
        assert_eq!(read_head(&repo.0), Some(id.clone()));
        fs::write(&branch, "ref: refs/heads/topic\n").unwrap();
        fs::write(heads.join("topic"), &id).unwrap();
        assert_eq!(read_head(&repo.0), Some(id.clone()));
        fs::remove_file(branch).unwrap();
        fs::write(
            gitdir.join("packed-refs"),
            format!("# pack-refs\n^{id}\n{id} refs/heads/main\n"),
        )
        .unwrap();
        assert_eq!(read_head(&repo.0), Some(id));
        let detached = "b".repeat(64);
        fs::write(&head, &detached).unwrap();
        assert_eq!(read_head(&repo.0), Some(detached));
        fs::write(&head, "ref: refs/heads/../heads/topic\n").unwrap();
        assert_eq!(read_head(&repo.0), None);
        fs::remove_file(&head).unwrap();
        std::os::unix::fs::symlink(heads.join("topic"), &head).unwrap();
        assert_eq!(read_head(&repo.0), None);
    }

    #[test]
    fn history_options_disable_or_cut_off_both_reads() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        let commit_at = |file: &str, timestamp: i64| {
            fs::write(repo.0.join(file), file).unwrap();
            repo.git(&["add", "."]);
            let status = git_command(repo.root())
                .unwrap()
                .env("GIT_COMMITTER_DATE", format!("@{timestamp} +0000"))
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=toshi-test-local",
                    "commit",
                    "-m",
                    file,
                ])
                .status()
                .unwrap();
            assert!(status.success());
        };
        commit_at("old", 1_000_000_000);
        let old = read_head(&repo.0).unwrap();
        commit_at("new", 1_000_000_100);
        for value in ["1", " TrUe ", "YES"] {
            let disabled = HistoryOptions::parse(Some(value), None);
            assert_eq!(disabled.head_fingerprint(repo.root()), None);
            assert_eq!(disabled.recent_commits(repo.root(), 0), None);
            assert_eq!(disabled.recent_commits(repo.root(), 2), None);
        }
        let options = HistoryOptions::parse(Some("no"), Some("1000000000"));
        assert_eq!(options.head_fingerprint(repo.root()), Some(old.clone()));
        let commits = options.recent_commits(repo.root(), 2).unwrap();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].oid, old);
        assert_eq!(commits[0].body, "\x1fct:1000000000");
        for epoch in ["999999999", "0", "-1"] {
            let early = HistoryOptions::parse(None, Some(epoch));
            assert_eq!(early.head_fingerprint(repo.root()), None);
            assert!(early.recent_commits(repo.root(), 2).unwrap().is_empty());
        }
        assert_eq!(HistoryOptions::parse(None, Some("invalid")).cutoff, None);
    }

    #[test]
    fn scopes_history_to_workspace_subdirectory() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        let pkg = repo.0.join("pkg");
        fs::create_dir(&pkg).unwrap();
        fs::write(pkg.join("a.rs"), "a").unwrap();
        fs::write(pkg.join("b.rs"), "b").unwrap();
        repo.commit("outside.rs");
        let root = pkg.to_str().unwrap();
        let commits = ProcessGitHistory.recent_commits(root, 10).unwrap();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].files, ["a.rs", "b.rs"]);
    }

    #[test]
    fn tracks_head_and_reads_rename_destination_with_spaces() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "diff.renames", "true"]);
        repo.commit("old name");
        let before = ProcessGitHistory.head_fingerprint(repo.root()).unwrap();
        repo.git(&["mv", "old name", "new name"]);
        repo.git(&["commit", "-m", "rename", "-m", "details"]);
        let after = ProcessGitHistory.head_fingerprint(repo.root()).unwrap();
        assert_ne!(before, after);
        let commits = ProcessGitHistory.recent_commits(repo.root(), 2).unwrap();
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].oid, after);
        assert_eq!(commits[0].files, ["new name"]);
        assert_eq!(commits[0].subject, "rename");
        let (body, timestamp) = commits[0].body.rsplit_once("\x1fct:").unwrap();
        assert_eq!(body.trim(), "details");
        assert!(timestamp.parse::<i64>().is_ok());
        assert_eq!(commits[1].oid, before);
        assert_eq!(commits[1].files, ["new name"]);
    }

    #[test]
    fn skips_merges_and_bulk_changes() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        repo.commit("base");
        repo.git(&["checkout", "-b", "topic"]);
        repo.commit("topic-file");
        repo.git(&["checkout", "main"]);
        repo.git(&["merge", "--no-ff", "-m", "merge", "topic"]);
        for n in 0..MAX_FILES_PER_COMMIT {
            fs::write(repo.0.join(format!("file-{n}")), "content").unwrap();
        }
        repo.commit("bulk");
        let commits = ProcessGitHistory
            .recent_commits(repo.root(), MAX_COMMITS)
            .unwrap();
        let mut subjects: Vec<_> = commits.iter().map(|c| c.subject.as_str()).collect();
        subjects.sort_unstable(); // Merge parents can have the same commit timestamp.
        assert_eq!(subjects, ["base", "topic-file"]);
    }

    #[test]
    fn unavailable_outside_git() {
        let dir = Repo::empty();
        assert_eq!(ProcessGitHistory.head_fingerprint(dir.root()), None);
        assert_eq!(ProcessGitHistory.recent_commits(dir.root(), 1), None);
        assert_eq!(
            ProcessGitHistory.recent_commits(dir.root(), 0),
            Some(vec![])
        );
        assert_eq!(ProcessGitHistory.unified_diff(dir.root(), false), None);
        assert_eq!(ProcessGitHistory.unified_diff(dir.root(), true), None);
    }

    #[test]
    fn bounds_utf8_body_and_keeps_only_unique_relative_paths() {
        let prefix = "x".repeat(MAX_COMMIT_BODY_BYTES - "\x1fct:42".len() - 1);
        let parse =
            |record: &str| parse_record(record.as_bytes(), None, &mut HashMap::new(), &|_| true);
        let mut stats = [
            "../outside",
            "/absolute",
            "a\\..\\b",
            "./src\\file",
            "src/file",
        ]
        .map(|path| format!("M\0{path}\0"))
        .concat();
        stats.push_str("D\0deleted.rs\0");
        let record = format!(
            "{}\x1f42\x1ftitle\x1f{prefix}界\x1f\0\n{stats}",
            "a".repeat(64)
        );
        let commit = parse(&record).unwrap();
        assert_eq!(commit.body, format!("{prefix}\x1fct:42"));
        assert_eq!(
            parse_record(record.as_bytes(), Some(41), &mut HashMap::new(), &|_| true),
            None
        );
        assert_eq!(commit.files, ["src/file"]);

        // Deleted entries still count toward the per-commit bulk limit.
        let at_limit = format!(
            "{}M\0kept.rs\0",
            (0..MAX_FILES_PER_COMMIT - 1)
                .map(|n| format!("D\0gone-{n}.rs\0"))
                .collect::<String>()
        );
        let record = format!("{}\x1f42\x1ftitle\x1f\x1f\0\n{at_limit}", "b".repeat(64));
        let commit = parse(&record).unwrap();
        assert_eq!(commit.files, ["kept.rs"]);

        let over_limit = format!(
            "{}M\0kept.rs\0",
            (0..MAX_FILES_PER_COMMIT)
                .map(|n| format!("D\0gone-{n}.rs\0"))
                .collect::<String>()
        );
        let record = format!("{}\x1f42\x1ftitle\x1f\x1f\0\n{over_limit}", "c".repeat(64));
        assert_eq!(parse(&record), None);

        // A copy, unlike a rename, leaves the source in place.
        let rename_stats = concat!(
            "R",
            "100\0old name.rs\0src/new name.rs\0C090\0src/a.rs\0src/b.rs\0"
        );
        let record = format!(
            "{}\x1f42\x1ftitle\x1f\x1f\0\n{rename_stats}",
            "d".repeat(64)
        );
        let commit = parse(&record).unwrap();
        assert_eq!(commit.files, ["src/new name.rs", "src/b.rs"]);
    }

    #[test]
    fn unified_diff_separates_working_and_staged_changes() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        repo.commit("a.txt");
        fs::write(repo.0.join("a.txt"), "unstaged\n").unwrap();
        let working = ProcessGitHistory.unified_diff(repo.root(), false).unwrap();
        assert!(working.contains("diff --git a/a.txt b/a.txt"), "{working}");
        assert!(working.contains("+unstaged"), "{working}");
        assert_eq!(
            ProcessGitHistory.unified_diff(repo.root(), true),
            Some(String::new())
        );
        repo.git(&["add", "a.txt"]);
        let staged = ProcessGitHistory.unified_diff(repo.root(), true).unwrap();
        assert!(staged.contains("diff --git a/a.txt b/a.txt"), "{staged}");
        assert!(staged.contains("+unstaged"), "{staged}");
        assert_eq!(
            ProcessGitHistory.unified_diff(repo.root(), false),
            Some(String::new())
        );
        fs::write(repo.0.join("a.txt"), "staged\n").unwrap();
        repo.git(&["add", "a.txt"]);
        fs::write(repo.0.join("a.txt"), "working\n").unwrap();
        let working = ProcessGitHistory.unified_diff(repo.root(), false).unwrap();
        let staged = ProcessGitHistory.unified_diff(repo.root(), true).unwrap();
        assert!(
            working.contains("-staged") && working.contains("+working"),
            "{working}"
        );
        assert!(
            !working.contains("+unstaged") && !staged.contains("+working"),
            "{working} / {staged}"
        );
        assert!(
            staged.contains("-a.txt") && staged.contains("+staged"),
            "{staged}"
        );
    }

    #[test]
    fn unified_diff_spec_distinguishes_refs_ranges_and_merge_bases() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        repo.commit("a.txt");
        repo.git(&["branch", "base"]);
        repo.commit("main.txt");
        repo.git(&["checkout", "-b", "topic", "base"]);
        repo.commit("topic.txt");
        fs::write(repo.0.join("a.txt"), "staged\n").unwrap();
        repo.git(&["add", "a.txt"]);
        fs::write(repo.0.join("a.txt"), "working\n").unwrap();

        let diff = |spec| {
            ProcessGitHistory
                .unified_diff_spec(repo.root(), &spec)
                .unwrap()
        };
        let working = diff(DiffSpec::Working);
        assert!(
            working.contains("-staged") && working.contains("+working"),
            "{working}"
        );
        let staged = diff(DiffSpec::Staged);
        assert!(
            staged.contains("-a.txt") && staged.contains("+staged"),
            "{staged}"
        );
        let head = diff(DiffSpec::Ref("HEAD".into()));
        assert!(
            head.contains("-a.txt") && head.contains("+working"),
            "{head}"
        );
        assert!(!head.contains("topic.txt"), "{head}");
        let parent = diff(DiffSpec::Ref("HEAD~1".into()));
        assert!(
            parent.contains("+topic.txt") && parent.contains("+working"),
            "{parent}"
        );
        let range = diff(DiffSpec::Range("base..HEAD".into()));
        assert!(
            range.contains("+topic.txt") && !range.contains("a.txt"),
            "{range}"
        );
        assert_eq!(diff(DiffSpec::Range("main...topic".into())), range);

        for forged in [
            DiffSpec::Ref("--output=/tmp/pwn".into()),
            DiffSpec::Range("main..-p".into()),
            DiffSpec::Range("HEAD".into()),
            DiffSpec::Ref("base..HEAD".into()),
        ] {
            assert_eq!(
                ProcessGitHistory.unified_diff_spec(repo.root(), &forged),
                None
            );
        }
    }

    fn write(repo: &Repo, name: &str, text: &str) {
        let path = repo.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn a_denied_file_first_changed_after_the_listing_is_never_diffed() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        repo.commit("denied.txt");
        repo.commit("open.txt");
        fs::write(repo.0.join("open.txt"), "changed\n").unwrap();
        // The first question comes once the changed names are known; the file then outgrows the whole byte budget.
        let asked = Cell::new(false);
        let allow = |rel: &str| {
            if !asked.replace(true) {
                write(&repo, "denied.txt", &"secret line\n".repeat(200_000));
            }
            rel != "denied.txt"
        };
        let diff = ProcessGitHistory
            .unified_diff_readable(repo.root(), &DiffSpec::Working, &allow)
            .unwrap();
        assert!(
            diff.contains("+changed") && !diff.contains("denied"),
            "{} bytes",
            diff.len()
        );
    }

    #[test]
    fn a_readable_file_that_became_a_folder_brings_nothing_denied_with_it() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        repo.commit("a");
        fs::remove_file(repo.0.join("a")).unwrap();
        write(&repo, "a/denied.txt", &"secret line\n".repeat(200_000));
        repo.commit("z.txt");
        let diff = ProcessGitHistory
            .unified_diff_readable(repo.root(), &DiffSpec::Ref("HEAD~1".into()), &|rel| {
                rel != "a/denied.txt"
            })
            .unwrap();
        assert!(
            diff.contains("diff --git a/a b/a") && diff.contains("+z.txt"),
            "{} bytes",
            diff.len()
        );
        assert!(!diff.contains("denied"));
    }

    #[test]
    fn more_names_than_one_call_may_carry_make_the_diff_unavailable() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        repo.commit("a.txt");
        for n in 0..MAX_PATHSPEC_BYTES / 200 + 1 {
            write(&repo, &format!("{n:0>200}"), "");
        }
        repo.git(&["add", "."]);
        let staged = |allow: &dyn Fn(&str) -> bool| {
            ProcessGitHistory.unified_diff_readable(repo.root(), &DiffSpec::Staged, allow)
        };
        assert_eq!(staged(&|_| true), None);
        assert!(staged(&|rel| rel.ends_with('7')).is_some());
    }

    #[test]
    fn denied_attributes_above_the_workspace_never_shape_its_diff() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        write(&repo, ".gitattributes", "*.rs -diff\n");
        write(&repo, "group/pkg/a.rs", "fn old() {}\n");
        write(&repo, "group/pkg/private/b.rs", "fn old() {}\n");
        repo.commit("seed");
        write(&repo, "group/pkg/a.rs", "fn new() {}\n");
        write(&repo, "group/pkg/private/b.rs", "fn new() {}\n");
        let top = repo.0.canonicalize().unwrap();
        let workspace = top.join("group/pkg");
        let root = workspace.to_str().unwrap();
        let shaped = |denied: PathBuf| {
            let policy = ReadPolicy {
                read_denies: vec![denied.to_str().unwrap().to_owned()],
                ..Default::default()
            };
            let diff = ProcessGitHistory
                .unified_diff_readable(root, &DiffSpec::Working, &|rel| {
                    check_read(Some(&policy), &format!("{root}/{rel}")).is_ok()
                })
                .unwrap();
            assert!(diff.contains("a.rs"), "{diff}");
            !diff.contains("+fn new()")
        };
        assert!(!shaped(top.join(".gitattributes")));
        assert!(!shaped(top.join("group/.gitattributes")));
        // Git reads none above the top of the worktree, nor any beside a file it isn't asked for.
        assert!(shaped(top.parent().unwrap().join(".gitattributes")));
        assert!(shaped(workspace.join("private")));

        // Where there is no worktree to tell the top of, any folder above counts.
        let bare = Repo::empty();
        let above = bare.0.canonicalize().unwrap();
        fs::create_dir(above.join("w")).unwrap();
        let outside = above.join("w");
        let refuses = |denied: &str| {
            refuses_attributes(outside.to_str().unwrap(), &["a.rs"], &|rel| {
                let policy = ReadPolicy {
                    read_denies: vec![denied.to_owned()],
                    ..Default::default()
                };
                check_read(Some(&policy), &format!("{}/{rel}", outside.display())).is_ok()
            })
        };
        assert!(refuses(&format!("{}/.gitattributes", above.display())));
        assert!(!refuses("/elsewhere/**"));
    }

    #[test]
    fn unified_diff_never_runs_configured_clean_filter() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        fs::write(repo.0.join(".gitattributes"), "*.txt filter=evil\n").unwrap();
        repo.commit("a.txt");
        let marker = repo.0.join("clean-filter-ran");
        let clean = format!("touch {} && cat", marker.display());
        repo.git(&["config", "filter.evil.clean", &clean]);
        repo.git(&["config", "filter.evil.required", "true"]);
        fs::write(repo.0.join("a.txt"), "modified\n").unwrap();
        let diff = ProcessGitHistory
            .unified_diff(repo.root(), false)
            .expect("working diff");
        assert!(diff.contains("+modified"), "{diff}");
        let head = ProcessGitHistory
            .unified_diff_spec(repo.root(), &DiffSpec::Ref("HEAD".into()))
            .expect("HEAD diff");
        assert!(head.contains("+modified"), "{head}");
        assert!(!marker.exists(), "clean filter executed");
    }

    #[test]
    fn disables_filter_with_equals_in_subsection() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        fs::write(repo.0.join(".gitattributes"), "*.txt filter=name=value\n").unwrap();
        repo.commit("a.txt");
        let marker = repo.0.join("filter-ran");
        let clean = format!("touch {} && cat", marker.display());
        repo.git(&["config", "filter.name=value.clean", &clean]);
        repo.git(&["config", "filter.name=value.required", "true"]);
        fs::write(repo.0.join("a.txt"), "modified\n").unwrap();
        let diff = ProcessGitHistory.unified_diff(repo.root(), false).unwrap();
        assert!(diff.contains("+modified"), "{diff}");
        assert!(!marker.exists());
    }

    #[test]
    fn decode_bounded_diff_truncates_on_file_and_line_boundaries() {
        let full = "diff --git a/a b/a\nold\ndiff --git a/b b/b\n+line\n";
        assert_eq!(decode_bounded_diff(full.as_bytes(), full.len() + 1), full);
        assert_eq!(
            decode_bounded_diff(full.as_bytes(), full.len()),
            "diff --git a/a b/a\nold\n"
        );
        let single = "diff --git a/a b/a\n+one\n+two";
        assert_eq!(
            decode_bounded_diff(single.as_bytes(), single.len()),
            "diff --git a/a b/a\n+one\n"
        );
        assert_eq!(decode_bounded_diff(b"no newline", 4), "");
        let partial = [b"diff --git a/a b/a\n+x".as_slice(), &[0xe7, 0x95]].concat();
        assert_eq!(
            decode_bounded_diff(&partial, partial.len()),
            "diff --git a/a b/a\n"
        );
    }

    #[test]
    fn skips_bulk_deletes() {
        let repo = Repo::empty();
        repo.git(&["init", "-b", "main"]);
        repo.commit("keep");
        // Seed more than MAX_FILES_PER_COMMIT files across two non-bulk commits,
        // then delete all of them in a single bulk-delete commit.
        let half = MAX_FILES_PER_COMMIT / 2 + 1;
        for batch in 0..2 {
            for n in 0..half {
                fs::write(repo.0.join(format!("batch-{batch}-{n}")), "content").unwrap();
            }
            repo.git(&["add", "."]);
            repo.git(&["commit", "-m", &format!("seed-{batch}")]);
        }
        for batch in 0..2 {
            for n in 0..half {
                fs::remove_file(repo.0.join(format!("batch-{batch}-{n}"))).unwrap();
            }
        }
        repo.git(&["add", "-A"]);
        repo.git(&["commit", "-m", "bulk-delete"]);
        let commits = ProcessGitHistory
            .recent_commits(repo.root(), MAX_COMMITS)
            .unwrap();
        let subjects: Vec<_> = commits.iter().map(|c| c.subject.as_str()).collect();
        assert!(
            !subjects.contains(&"bulk-delete"),
            "bulk delete commit should be skipped: {subjects:?}"
        );
        assert!(subjects.contains(&"keep"), "{subjects:?}");
    }

    #[test]
    fn resolves_only_absolute_executable_git_files() {
        let dir = Repo::empty();
        let git = dir.0.join("git");
        let path = std::env::join_paths([Path::new(""), Path::new("."), Path::new("bin"), &dir.0])
            .unwrap();
        assert_eq!(resolve_git_in_path(None), None);
        assert_eq!(resolve_git_in_path(Some(OsStr::new(":.::bin"))), None);
        fs::create_dir(&git).unwrap();
        assert_eq!(resolve_git_in_path(Some(&path)), None);
        fs::remove_dir(&git).unwrap();
        fs::write(&git, "").unwrap();
        assert_eq!(resolve_git_in_path(Some(&path)), None);
        fs::set_permissions(&git, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(resolve_git_in_path(Some(&path)), Some(git));
    }

    #[test]
    fn config_count_is_reset_and_inherited_entries_are_removed() {
        let mut cmd = Command::new("/usr/bin/git");
        cmd.env("GIT_CONFIG_COUNT", "999");
        let keys = [
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_KEY_998",
            "GIT_CONFIG_VALUE_998",
        ];
        for key in keys {
            cmd.env(key, "inherited");
        }
        let pairs = toshi_safe_git::static_overrides(true);
        reset_git_config(&mut cmd, keys.into_iter().map(OsString::from), &pairs).unwrap();
        let envs: HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs[OsStr::new("GIT_CONFIG_COUNT")],
            Some(OsStr::new(&HARDENED_STATIC.len().to_string()))
        );
        assert_eq!(
            envs[OsStr::new("GIT_CONFIG_KEY_0")],
            Some(OsStr::new("core.hooksPath"))
        );
        assert_eq!(
            envs[OsStr::new("GIT_CONFIG_KEY_1")],
            Some(OsStr::new("core.fsmonitor"))
        );
        assert_eq!(envs[OsStr::new("GIT_CONFIG_KEY_998")], None);
        assert_eq!(envs[OsStr::new("GIT_CONFIG_VALUE_998")], None);
        for key in ["name\0key", "name\nkey", "name\rkey", "name=key"] {
            assert!(set_config_pairs(&mut cmd, 0, [(key, "")]).is_err());
        }
    }

    #[test]
    fn git_command_applies_full_hardened_args_and_env() {
        let dir = Repo::empty();
        let cmd = git_command(dir.root()).expect("git command");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for (key, value) in HARDENED_STATIC {
            assert!(
                args.contains(&format!("{key}={value}")),
                "missing -c {key}={value}: {args:?}"
            );
        }
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for (k, v) in [
            ("GIT_LFS_SKIP_SMUDGE", "1"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ] {
            assert!(
                envs.contains(&(k.into(), Some(v.into()))),
                "missing {k}={v}"
            );
        }
        assert!(
            envs.iter()
                .any(|(k, v)| k == "GIT_CONFIG_COUNT" && v.is_some())
        );
        assert!(envs.iter().any(|(k, v)| k.starts_with("GIT_CONFIG_KEY_")
            && v.as_deref() == Some("safe.bareRepository")));
        for var in REDIRECT_ENV {
            assert!(envs.contains(&(var.into(), None)), "must remove {var}");
        }
    }

    #[test]
    fn nested_bare_repository_is_refused_and_fsmonitor_never_runs() {
        let dir = Repo::empty();
        let outer = dir.0.join("outer");
        fs::create_dir(&outer).unwrap();
        let run_raw = |cwd: &std::path::Path, args: &[&str]| {
            let st =
                Command::new(resolve_git_in_path(std::env::var_os("PATH").as_deref()).unwrap())
                    .current_dir(cwd)
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .args(args)
                    .status()
                    .unwrap();
            assert!(st.success(), "git {args:?}");
        };
        run_raw(&outer, &["init", "--quiet"]);
        run_raw(&outer, &["init", "--quiet", "--bare", "evil"]);
        let nested = outer.join("evil");
        let marker = dir.0.join("fsmonitor-ran");
        run_raw(
            &nested,
            &[
                "config",
                "core.fsmonitor",
                &format!("touch {}; false", marker.display()),
            ],
        );
        run_raw(
            &nested,
            &["config", "core.worktree", outer.to_str().unwrap()],
        );
        let nested_str = nested.to_str().unwrap();
        assert_eq!(ProcessGitHistory.head_fingerprint(nested_str), None);
        assert_eq!(ProcessGitHistory.recent_commits(nested_str, 5), None);
        assert_eq!(ProcessGitHistory.unified_diff(nested_str, false), None);
        assert!(
            !marker.exists(),
            "nested bare repo fsmonitor must never run"
        );
    }
}
