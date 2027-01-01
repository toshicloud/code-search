//! Exercise the real CLI so stdout, exit codes, daemon startup and the process
//! environment are tested without changing the test runner's global state.
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

struct Project(PathBuf);

impl Project {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "cs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let project = Self(path);
        fs::create_dir(project.0.join("repo")).unwrap();
        fs::create_dir(project.0.join("repo/src")).unwrap();
        fs::write(project.0.join("repo/src/main.rs"),
            "fn compute_total(x: i32) -> i32 {\n    let total = x + 1;\n    total\n}\nfn main() { compute_total(7); }\n").unwrap();
        let output = Command::new("git")
            .args(["init", "-q"])
            .current_dir(project.0.join("repo"))
            .env("HOME", &project.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        fs::write(project.0.join("repo/note.txt"), "untracked\n").unwrap();
        project
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_toshi-code-search"));
        cmd.current_dir(&self.0)
            .env("HOME", &self.0)
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_RUNTIME_DIR", &self.0)
            .env_remove("TOSHI_CODE_SEARCH_SHARED_DAEMON")
            .env_remove("TOSHI_CODE_SEARCH_SOCKET")
            .args(args);
        cmd
    }

    fn local(&self, args: &[&str]) -> String {
        success(
            self.command(args)
                .args(["--standalone", "-C", "repo/."])
                .output()
                .unwrap(),
        )
    }

    #[cfg(unix)]
    fn socket(&self) -> PathBuf {
        self.0.join("toshi-index/v1.sock")
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        // Removing the binding also stops an auto-started daemon on its next tick.
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn success(output: Output) -> String {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(out.ends_with('\n'), "{out}");
    out
}

fn result(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[test]
fn standalone_search_navigation_and_git_snapshot() {
    let project = Project::new();
    for (args, expected) in [
        (&["search", "compute_total"][..], "src/main.rs"),
        (&["auto", "compute_total"], "src/main.rs"),
        (&["trace", "compute_total"], "main"),
        (&["skeleton", "src/main.rs"], "compute_total"),
        (&["atlas"], "Directory Map:"),
        (&["slice", "compute_total", "--to=total"], "total = x + 1"),
        (&["status"], "untracked: note.txt"),
    ] {
        let text = project.local(args);
        assert!(text.contains(expected), "{args:?}: {text}");
    }
    let search = result(&project.local(&["search", "compute_total", "--json"]));
    assert_eq!(search["is_error"], false);
    assert_eq!(search["hits"][0]["path"], "src/main.rs");
    assert_eq!(
        search["text"].as_str().unwrap().trim_end(),
        project.local(&["search", "compute_total"]).trim_end()
    );
    let status = result(&project.local(&["status", "--json"]));
    assert_eq!(status["untracked"], json!(["note.txt", "src/"]));
    assert_eq!(
        result(&project.local(&["prewarm", "--json"])),
        json!({"ok":true})
    );
    assert!(!project.0.join("toshi-index").exists());
}

#[test]
fn help_usage_and_runtime_errors_have_distinct_streams_and_codes() {
    let project = Project::new();
    for args in [
        &["help", "trace"][..],
        &["-h"],
        &["--help"],
        &["search", "--help"],
    ] {
        let output = success(project.command(args).output().unwrap());
        assert!(output.contains("usage:") && output.contains("--standalone"));
    }
    for (args, code) in [
        (&["search", "--limit", "oops", "x"][..], 2),
        (&["trace", "--depth=0", "x"], 2),
        (&["ping", "--standalone"], 1),
        (&["ping", "--no-spawn"], 1),
        (&["status", "--standalone"], 2),
        (&["search", "-C", "missing", "x"], 1),
    ] {
        let output = project.command(args).output().unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
        assert!(
            output.stdout.is_empty() && !output.stderr.is_empty(),
            "{output:?}"
        );
    }
    assert!(!project.0.join("toshi-index").exists());
}

#[cfg(unix)]
#[test]
fn authenticated_daemon_reuses_one_binding_across_commands() {
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};

    struct Daemon(Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let project = Project::new();
    let socket = project.socket();
    let token_path = socket.with_file_name("v1.sock.token");
    let mut daemon = Daemon(
        project
            .command(&["serve", "--socket"])
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !token_path.exists() || !socket.exists() {
        assert!(daemon.0.try_wait().unwrap().is_none() && Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let token = fs::read_to_string(&token_path).unwrap();
    let remote = |args: &[&str]| {
        let output = project
            .command(args)
            .args(["--root=repo", "--json", "--socket"])
            .arg(&socket)
            .env("TOSHI_CODE_SEARCH_SHARED_DAEMON", "off")
            .output()
            .unwrap();
        result(&success(output))
    };
    let ping = remote(&["ping", "--no-spawn"]);
    assert_eq!(ping["token"], token.trim());
    assert_eq!(ping["mode"], "socket");
    assert_eq!(remote(&["prewarm"]), json!({"ok":true}));
    for args in [
        &["search", "compute_total"][..],
        &["trace", "compute_total"],
        &["status"],
    ] {
        let mut local = args.to_vec();
        local.push("--json");
        assert_eq!(remote(args), result(&project.local(&local)), "{args:?}");
    }
    assert_eq!(remote(&["ping", "--no-spawn"]), ping);
    assert!(daemon.0.try_wait().unwrap().is_none());
    fs::write(&token_path, "0".repeat(64)).unwrap();
    let output = project
        .command(&["ping", "--no-spawn", "--socket"])
        .arg(&socket)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("token mismatch"));
}

#[cfg(unix)]
#[test]
fn auto_spawn_discovery_opt_out_and_fallback() {
    let project = Project::new();
    for disabled in ["0", "false", "no", "off"] {
        let out = project
            .command(&["status", "-C", "repo"])
            .env("TOSHI_CODE_SEARCH_SHARED_DAEMON", disabled)
            .output()
            .unwrap();
        assert!(success(out).contains("note.txt"));
        assert!(!project.socket().exists());
    }
    let output = project
        .command(&["status", "-C", "repo"])
        .env("TOSHI_CODE_SEARCH_SOCKET", project.0.join("repo/note.txt"))
        .output()
        .unwrap();
    assert!(success(output).contains("note.txt"));
    let output = project
        .command(&["status", "-C", "repo", "--socket", "repo/note.txt"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let ping = result(&success(
        project.command(&["ping", "--json"]).output().unwrap(),
    ));
    assert_eq!(ping["mode"], "socket");
    assert!(project.socket().exists());
    let output = project
        .command(&["ping", "--json", "--no-spawn"])
        .env_remove("XDG_RUNTIME_DIR")
        .env("TOSHI_CODE_SEARCH_SOCKET", project.socket())
        .output()
        .unwrap();
    assert_eq!(result(&success(output)), ping);
}
