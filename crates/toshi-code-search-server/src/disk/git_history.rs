//! Bounded, read-only Git history for workspace code search.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::workspace::git_history::{
    CommitRecord, DiffSpec, GitHistoryProvider, MAX_COMMIT_BODY_BYTES, MAX_COMMITS,
    MAX_FILES_PER_COMMIT,
};

const HEAD_BYTES: usize = 256;
const PACKED_REFS_BYTES: usize = 16 * 1024 * 1024;
const LOG_BYTES: usize = 16 * 1024 * 1024;
const DIFF_BYTES: usize = 1024 * 1024;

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
        oid(bytes.trim_ascii())
    }

    fn recent_commits(
        &self,
        workspace_root: &str,
        max_commits: usize,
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
        let bytes = run_git_bounded(
            git_command(workspace_root)?,
            &args,
            Duration::from_secs(5),
            LOG_BYTES,
        )?;
        let mut records = bytes.split(|&b| b == 0x1e);
        if bytes.len() == LOG_BYTES {
            records.next_back(); // Only a following record separator proves completeness.
        }
        let mut rename_map = HashMap::new();
        Some(
            records
                .skip(1)
                .take(cap)
                .filter_map(|record| parse_record(record, self.cutoff, &mut rename_map))
                .collect(),
        )
    }
}

fn read_ref_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let parent = crate::disk::code_search_prewarm::open_dir_nofollow(
        path.parent().ok_or(io::ErrorKind::InvalidInput)?,
    )?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let file = File::from(crate::disk::open_at(
        parent.as_raw_fd(),
        name,
        crate::disk::OPEN_FILE,
    )?);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub(super) fn read_head(root: &Path) -> Option<String> {
    let dirs = crate::disk::git_index::resolve_git_dirs(root)?;
    let mut bytes = read_ref_file(&dirs.gitdir.join("HEAD"), HEAD_BYTES).ok()?;
    for _ in 0..8 {
        if let Some(id) = oid(bytes.trim_ascii()) {
            return Some(id);
        }
        let target = str::from_utf8(bytes.trim_ascii())
            .ok()?
            .strip_prefix("ref: ")?;
        if !target.starts_with("refs/")
            || target.contains("..")
            || target.contains(['\0', '\\', '\n', '\r'])
            || target.split('/').any(|part| part.is_empty() || part == ".")
        {
            return None;
        }
        let mut loose = read_ref_file(&dirs.gitdir.join(target), HEAD_BYTES);
        if dirs.gitdir != dirs.commondir
            && matches!(&loose, Err(e) if e.kind() == io::ErrorKind::NotFound)
        {
            loose = read_ref_file(&dirs.commondir.join(target), HEAD_BYTES);
        }
        match loose {
            Ok(data) => bytes = data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let packed =
                    read_ref_file(&dirs.commondir.join("packed-refs"), PACKED_REFS_BYTES).ok()?;
                for line in packed.split(|&b| b == b'\n') {
                    if matches!(line.first(), Some(b'#' | b'^')) {
                        continue;
                    }
                    let mut fields = line.splitn(2, |&b| b == b' ');
                    let id = fields.next()?;
                    if fields.next() == Some(target.as_bytes()) {
                        return oid(id);
                    }
                }
                return None;
            }
            Err(_) => return None,
        }
    }
    oid(bytes.trim_ascii())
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
        HistoryOptions::from_env().recent_commits(workspace_root, max_commits)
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
        // Callers can construct the public variants without parsing them.
        match spec {
            DiffSpec::Ref(r) if !matches!(DiffSpec::parse(r), Ok(DiffSpec::Ref(_))) => return None,
            DiffSpec::Range(r) if !matches!(DiffSpec::parse(r), Ok(DiffSpec::Range(_))) => {
                return None;
            }
            _ => {}
        }
        let mut git = git_command(workspace_root)?;
        if matches!(spec, DiffSpec::Working | DiffSpec::Ref(_)) {
            let overrides = disabled_filter_overrides(workspace_root)?;
            set_config_pairs(&mut git, HARDENED_GIT_OVERRIDES.len(), overrides)?;
        }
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
            "--unified=3",
        ]);
        if let DiffSpec::Ref(r) | DiffSpec::Range(r) = spec {
            args.push(r);
        }
        args.extend(["--", "."]);
        let bytes = run_git_bounded(git, &args, Duration::from_secs(2), DIFF_BYTES)?;
        Some(decode_bounded_diff(&bytes, DIFF_BYTES))
    }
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

pub(super) const HARDENED_GIT_OVERRIDES: [(&str, &str); 20] = [
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("safe.bareRepository", "explicit"),
    ("core.pager", "cat"),
    ("protocol.allow", "never"),
    ("protocol.file.allow", "never"),
    ("protocol.ext.allow", "never"),
    ("core.quotePath", "false"),
    ("log.showSignature", "false"),
    ("gpg.program", "false"),
    ("diff.external", ""),
    ("core.sshCommand", "false"),
    ("core.attributesFile", "/dev/null"),
    ("attr.tree", ""),
    ("credential.helper", ""),
    ("submodule.recurse", "false"),
    ("diff.submodule", "short"),
    ("status.submoduleSummary", "false"),
    ("transfer.bundleURI", "false"),
    ("core.alternateRefsCommand", ""),
];

const GIT_REDIRECT_ENV: [&str; 20] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXEC_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_TEXTCONV",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_SUPER_PREFIX",
];

fn resolve_git_in_path(path: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("git"))
        .find(|path| {
            path.metadata()
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

pub(super) fn set_config_pairs<K: AsRef<str>>(
    git: &mut Command,
    mut index: usize,
    pairs: impl IntoIterator<Item = (K, &'static str)>,
) -> Option<()> {
    for (key, value) in pairs {
        let key = key.as_ref();
        if key.contains(['\0', '\n', '\r']) {
            return None;
        }
        git.env(format!("GIT_CONFIG_KEY_{index}"), key);
        git.env(format!("GIT_CONFIG_VALUE_{index}"), value);
        index += 1;
    }
    git.env("GIT_CONFIG_COUNT", index.to_string());
    Some(())
}

fn reset_git_config(git: &mut Command, inherited: impl Iterator<Item = OsString>) -> Option<()> {
    for key in inherited {
        let bytes = key.as_encoded_bytes();
        if bytes.starts_with(b"GIT_CONFIG_KEY_") || bytes.starts_with(b"GIT_CONFIG_VALUE_") {
            git.env_remove(key);
        }
    }
    set_config_pairs(git, 0, HARDENED_GIT_OVERRIDES)
}

pub(super) fn git_command(root: &str) -> Option<Command> {
    if root.is_empty() || root.contains('\0') || !Path::new(root).is_dir() {
        return None;
    }
    let mut git = Command::new(resolve_git_in_path(std::env::var_os("PATH").as_deref())?);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut git, 0);
    for (key, value) in HARDENED_GIT_OVERRIDES {
        git.arg("-c").arg(format!("{key}={value}"));
    }
    reset_git_config(&mut git, std::env::vars_os().map(|(key, _)| key))?;
    for var in GIT_REDIRECT_ENV {
        git.env_remove(var);
    }
    git.args(["--no-replace-objects", "-C", root])
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_TEMPLATE_DIR", "")
        .env("GIT_ASKPASS", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Some(git)
}

const FILTER_CONFIG_BYTES: usize = 64 * 1024;

pub(super) fn disabled_filter_overrides(workspace_root: &str) -> Option<Vec<(String, &'static str)>> {
    let args = [
        "config",
        "--includes",
        "--null",
        "--name-only",
        "--get-regexp",
        "^filter\\..*\\.(clean|smudge|process)$",
    ];
    let (status, bytes) = run_git_bounded_status(
        workspace_root,
        &args,
        Duration::from_secs(1),
        FILTER_CONFIG_BYTES,
    )?;
    if bytes.len() >= FILTER_CONFIG_BYTES {
        return None;
    }
    match status.code() {
        Some(0) => {}
        Some(1) => return Some(Vec::new()),
        _ => return None,
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut overrides = Vec::new();
    let mut bases: Vec<&str> = Vec::new();
    for key in text.split('\0') {
        if key.is_empty() {
            continue;
        }
        let (base, _) = key.rsplit_once('.')?;
        overrides.push((key.to_owned(), ""));
        if !bases.contains(&base) {
            bases.push(base);
            overrides.push((format!("{base}.required"), "false"));
        }
    }
    Some(overrides)
}

fn run_git_bounded(
    git: Command,
    args: &[&str],
    timeout: Duration,
    limit: usize,
) -> Option<Vec<u8>> {
    let (status, bytes) = run_git_bounded_raw(git, args, timeout, limit)?;
    match status {
        Some(status) if !status.success() => None,
        _ => Some(bytes),
    }
}

fn run_git_bounded_status(
    root: &str,
    args: &[&str],
    timeout: Duration,
    limit: usize,
) -> Option<(std::process::ExitStatus, Vec<u8>)> {
    let (status, bytes) = run_git_bounded_raw(git_command(root)?, args, timeout, limit)?;
    Some((status?, bytes))
}

pub(super) fn run_git_bounded_raw(
    mut git: Command,
    args: &[&str],
    timeout: Duration,
    limit: usize,
) -> Option<(Option<std::process::ExitStatus>, Vec<u8>)> {
    let deadline = Instant::now() + timeout;
    let mut child = git.args(args).spawn().ok()?;
    let stdout = child.stdout.take().expect("git stdout is piped");
    let (tx, rx) = mpsc::channel();
    let Ok(reader) = thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        if stdout.take(limit as u64).read_to_end(&mut bytes).is_ok() {
            let _ = tx.send(bytes);
        }
    }) else {
        terminate(&mut child);
        return None;
    };
    let Some(output) = deadline
        .checked_duration_since(Instant::now())
        .and_then(|left| rx.recv_timeout(left).ok())
    else {
        terminate(&mut child);
        let _ = reader.join();
        return None;
    };
    let capped = output.len() == limit;
    if !capped {
        // EOF alone doesn't mean the process exited successfully.
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let _ = reader.join();
                    return Some((Some(status), output));
                }
                Ok(None) => thread::sleep(left.min(Duration::from_millis(5))),
                Err(_) => break,
            }
        }
    }
    terminate(&mut child);
    let _ = reader.join();
    if capped { Some((None, output)) } else { None }
}

fn terminate(child: &mut Child) {
    #[cfg(unix)]
    if let Ok(pgid) = libc::pid_t::try_from(child.id())
        && pgid > 0
    {
        // SAFETY: process_group(0) made this unreaped child the leader of its own group.
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub(super) fn oid(bytes: &[u8]) -> Option<String> {
    if !matches!(bytes.len(), 40 | 64) || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    Some(str::from_utf8(bytes).ok()?.to_owned())
}

fn parse_record(
    record: &[u8],
    cutoff: Option<i64>,
    rename_map: &mut HashMap<String, String>,
) -> Option<CommitRecord> {
    let mut fields = record.splitn(5, |&b| b == 0x1f);
    let oid = oid(fields.next()?)?;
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
            && let Some(old) = clean_path(source?)
        {
            rename_map.insert(old, path.clone());
        }
        if touched <= MAX_FILES_PER_COMMIT && !files.contains(&path) {
            files.push(path);
        }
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
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        let parse = |record: &str| parse_record(record.as_bytes(), None, &mut HashMap::new());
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
            parse_record(record.as_bytes(), Some(41), &mut HashMap::new()),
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
        reset_git_config(&mut cmd, keys.into_iter().map(OsString::from)).unwrap();
        let envs: HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs[OsStr::new("GIT_CONFIG_COUNT")],
            Some(OsStr::new(&HARDENED_GIT_OVERRIDES.len().to_string()))
        );
        assert_eq!(
            envs[OsStr::new("GIT_CONFIG_KEY_0")],
            Some(OsStr::new("core.fsmonitor"))
        );
        assert_eq!(envs[OsStr::new("GIT_CONFIG_KEY_998")], None);
        assert_eq!(envs[OsStr::new("GIT_CONFIG_VALUE_998")], None);
        for key in ["name\0key", "name\nkey", "name\rkey"] {
            assert_eq!(set_config_pairs(&mut cmd, 0, [(key, "")]), None);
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
        for (key, value) in HARDENED_GIT_OVERRIDES {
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
        for var in GIT_REDIRECT_ENV {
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
