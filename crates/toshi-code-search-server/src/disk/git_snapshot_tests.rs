use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    MAX_CHANGED_PATHS, MAX_RECENT_COMMITS, MAX_SNAPSHOT_BYTES, MAX_SUBJECT_CHARS, SnapshotError,
    git_snapshot, sanitize_text,
};
use crate::workspace::ReadPolicy;
use crate::workspace::is_invisible_format_char;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "toshi-git-snapshot-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn path_str(&self) -> &str {
        self.0.to_str().expect("utf8 path")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(["-C", dir.to_str().unwrap()])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.invalid")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.invalid")
        .args(args)
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {args:?} failed: {status}");
}

fn init_repo(label: &str) -> TempDir {
    let dir = TempDir::new(label);
    run_git(dir.path(), &["init", "-b", "main"]);
    dir
}

#[test]
fn snapshot_reports_branch_head_status_diff_stat_and_commits() {
    let repo = init_repo("full");
    fs::write(repo.path().join("alpha.txt"), "one\ntwo\n").unwrap();
    fs::write(repo.path().join("beta.txt"), "keep\n").unwrap();
    fs::write(repo.path().join("secret.env"), "TOKEN=hidden\n").unwrap();
    run_git(repo.path(), &["add", "alpha.txt", "beta.txt", "secret.env"]);
    run_git(repo.path(), &["commit", "-m", "initial commit"]);

    fs::write(repo.path().join("staged.txt"), "staged\n").unwrap();
    run_git(repo.path(), &["add", "staged.txt"]);
    fs::write(repo.path().join("alpha.txt"), "one\ntwo\nthree\n").unwrap();
    fs::write(repo.path().join("secret.env"), "TOKEN=changed\n").unwrap();
    fs::write(repo.path().join("untracked.txt"), "new\n").unwrap();

    let snap = git_snapshot(repo.path_str(), None).expect("snapshot");
    assert_eq!(snap.branch.as_deref(), Some("main"));
    assert!(
        snap.head.as_deref().is_some_and(|h| h.len() == 40 || h.len() == 64),
        "{snap:?}"
    );
    assert_eq!(snap.staged, ["staged.txt"]);
    assert!(snap.unstaged.contains(&"alpha.txt".to_owned()), "{snap:?}");
    assert!(snap.unstaged.contains(&"secret.env".to_owned()), "{snap:?}");
    assert_eq!(snap.untracked, ["untracked.txt"]);
    assert!(snap.diff_stat.contains("changed"), "{snap:?}");
    assert_eq!(snap.recent_commits.len(), 1);
    assert_eq!(snap.recent_commits[0].subject, "initial commit");
    assert_eq!(snap.recent_commits[0].hash, snap.head.clone().unwrap());
    assert!(!snap.truncated);

    // Sandbox read policy must filter denied paths from the snapshot.
    let policy = ReadPolicy {
        read_denies: vec!["**/*.env".into()],
        read_exceptions: Vec::new(),
    };
    let filtered = git_snapshot(repo.path_str(), Some(&policy)).expect("filtered snapshot");
    assert!(!filtered.unstaged.contains(&"secret.env".to_owned()), "{filtered:?}");
    assert!(filtered.unstaged.contains(&"alpha.txt".to_owned()), "{filtered:?}");
}

#[test]
fn snapshot_bounds_paths_commits_subjects_and_payload_size() {
    let repo = init_repo("bounds");
    for i in 0..12 {
        let subj = if i == 11 {
            format!("{}🚀", "界".repeat(150))
        } else {
            format!("commit {i}")
        };
        let path = repo.path().join(format!("c{i}.txt"));
        fs::write(&path, format!("{i}\n")).unwrap();
        run_git(repo.path(), &["add", &format!("c{i}.txt")]);
        run_git(repo.path(), &["commit", "-m", &subj]);
    }
    for i in 0..(MAX_CHANGED_PATHS + 20) {
        fs::write(repo.path().join(format!("u_{i:03}.txt")), "x").unwrap();
    }

    let snap = git_snapshot(repo.path_str(), None).expect("bounded snapshot");
    assert!(snap.truncated, "expected truncated=true when >128 paths");
    let total_paths = snap.staged.len() + snap.unstaged.len() + snap.untracked.len();
    assert_eq!(total_paths, MAX_CHANGED_PATHS);
    assert_eq!(snap.recent_commits.len(), MAX_RECENT_COMMITS);
    assert!(snap.recent_commits[0].subject.chars().count() <= MAX_SUBJECT_CHARS);
    assert!(serde_json::to_vec(&snap).unwrap().len() <= MAX_SNAPSHOT_BYTES);
}

#[test]
fn snapshot_strips_ansi_control_bidi_and_unicode_tags() {
    let hostile = "fix\x1b[31m red\x1b[0m\x1b]0;evil\x07\x1b]2;st\x1b\\\u{009B}32m\r\n\t\u{202E}rev\u{2066}iso\u{2069}\u{200B}\u{E0001}\u{E0061} ok";
    let cleaned = sanitize_text(hostile, 120);
    assert!(!cleaned.contains('\x1b'), "{cleaned:?}");
    assert!(!cleaned.contains('\r') && !cleaned.contains('\n'), "{cleaned:?}");
    assert!(!cleaned.chars().any(char::is_control), "{cleaned:?}");
    assert!(
        !cleaned.chars().any(is_invisible_format_char),
        "{cleaned:?}"
    );
    assert!(cleaned.contains("fix red") && cleaned.contains("ok"), "{cleaned:?}");

    let repo = init_repo("sanitize");
    fs::write(repo.path().join("a.txt"), "hi\n").unwrap();
    run_git(repo.path(), &["add", "a.txt"]);
    run_git(
        repo.path(),
        &[
            "commit",
            "-m",
            "feat: \x1b[31mboom\x1b[0m \u{202E}spoof\u{2066}x\u{2069}\u{E0001}\u{E0069} clean",
        ],
    );
    let snap = git_snapshot(repo.path_str(), None).expect("sanitized snapshot");
    let subj = &snap.recent_commits[0].subject;
    assert!(!subj.contains('\x1b'), "{subj:?}");
    assert!(!subj.chars().any(char::is_control), "{subj:?}");
    assert!(!subj.chars().any(is_invisible_format_char), "{subj:?}");
    assert!(subj.contains("boom") && subj.contains("clean"), "{subj:?}");
}

#[test]
fn snapshot_handles_non_git_and_unborn_directories_cleanly() {
    let plain = TempDir::new("non-git");
    assert!(matches!(
        git_snapshot(plain.path_str(), None),
        Err(SnapshotError::InvalidArgument(_))
    ));

    let unborn = init_repo("unborn");
    fs::write(unborn.path().join("draft.txt"), "hello\n").unwrap();
    let snap = git_snapshot(unborn.path_str(), None).expect("unborn snapshot");
    assert_eq!(snap.branch.as_deref(), Some("main"));
    assert_eq!(snap.head, None);
    assert!(snap.recent_commits.is_empty());
    assert_eq!(snap.untracked, ["draft.txt"]);
}

#[test]
fn malicious_git_config_fsmonitor_diff_external_and_filter_are_inert() {
    let repo = init_repo("malicious");
    let sentinel = TempDir::new("sentinel");
    let fsmonitor_marker = sentinel.path().join("fsmonitor-ran");
    let diff_marker = sentinel.path().join("diff-ran");
    let filter_marker = sentinel.path().join("filter-ran");

    fs::write(repo.path().join("file.txt"), "base\n").unwrap();
    fs::write(repo.path().join(".gitattributes"), "*.txt filter=evil\n").unwrap();
    run_git(repo.path(), &["add", "file.txt", ".gitattributes"]);
    run_git(repo.path(), &["commit", "-m", "seed"]);

    let config_path = repo.path().join(".git").join("config");
    let mut config = fs::read_to_string(&config_path).unwrap();
    config.push_str(&format!(
        "\n[core]\n\tfsmonitor = /bin/sh -c 'touch \"{}\"'\n[diff]\n\texternal = /bin/sh -c 'touch \"{}\"'\n[filter \"evil\"]\n\tclean = /bin/sh -c 'touch \"{}\"; cat'\n\tsmudge = /bin/sh -c 'touch \"{}\"; cat'\n\trequired = true\n",
        fsmonitor_marker.display(),
        diff_marker.display(),
        filter_marker.display(),
        filter_marker.display(),
    ));
    fs::write(&config_path, config).unwrap();

    fs::write(repo.path().join("file.txt"), "modified\n").unwrap();
    let snap = git_snapshot(repo.path_str(), None).expect("hardened snapshot");
    assert!(snap.unstaged.contains(&"file.txt".to_owned()), "{snap:?}");
    assert!(!fsmonitor_marker.exists(), "core.fsmonitor executed!");
    assert!(!diff_marker.exists(), "diff.external executed!");
    assert!(!filter_marker.exists(), "filter.evil executed!");
}