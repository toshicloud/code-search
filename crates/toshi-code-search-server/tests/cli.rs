//! Binary smoke tests for the `toshi-code-search` entry point.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::mpsc;
use std::time::{Duration, Instant};

use toshi_code_search_server::protocol::PROTOCOL_VERSION;

const EXE: &str = env!("CARGO_BIN_EXE_toshi-code-search");
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn run(args: &[&str]) -> Output {
    Command::new(EXE)
        .args(args)
        .output()
        .expect("run toshi-code-search")
}

#[test]
fn version_flags_print_version_and_exit_zero() {
    for flag in ["--version", "-V"] {
        let output = run(&[flag]);
        assert_eq!(output.status.code(), Some(0), "{flag}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("toshi-code-search {VERSION}\n"),
            "{flag}"
        );
        assert!(output.stderr.is_empty(), "{flag}");
    }
}

#[test]
fn invalid_arguments_exit_two() {
    for args in [
        &[][..],
        &["--unknown"][..],
        &["serve", "--bad"][..],
        &["serve", "--idle-secs", "nope"][..],
        &["serve", "--pool-capacity"][..],
        &["serve", "--pool-capacity", "nope"][..],
        &["serve", "--prewarm-max-bytes"][..],
        &["serve", "--prewarm-max-bytes", "nope"][..],
        &["serve", "--parent-pid"][..],
        &["serve", "--parent-pid", "0"][..],
        &["--version", "extra"][..],
        &["-V", "serve"][..],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("usage:"),
            "{args:?}"
        );
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn ping_reports_ok_version_and_protocol() {
    let mut child = Command::new(EXE)
        .args([
            "serve",
            "--idle-secs",
            "30",
            "--pool-capacity",
            "4",
            "--prewarm-max-bytes",
            "33554432",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn toshi-code-search serve");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    writeln!(stdin, r#"{{"id":1,"method":"ping","params":{{}}}}"#).expect("write ping");
    stdin.flush().expect("flush ping");
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read ping reply");
    let reply: serde_json::Value = serde_json::from_str(&line).expect("json reply");
    assert_eq!(reply["id"], 1);
    assert!(reply["error"].is_null());
    assert_eq!(reply["result"]["ok"], true);
    assert_eq!(reply["result"]["version"], VERSION);
    assert_eq!(reply["result"]["protocol"], u64::from(PROTOCOL_VERSION));
    assert_eq!(PROTOCOL_VERSION, 2);

    writeln!(stdin, r#"{{"id":2,"method":"shutdown","params":{{}}}}"#).expect("write shutdown");
    stdin.flush().expect("flush shutdown");
    let mut done = String::new();
    stdout.read_line(&mut done).expect("read shutdown reply");
    let status = child.wait().expect("wait for server");
    assert!(status.success(), "shutdown exits cleanly");
}

#[test]
fn serve_accepts_zero_and_env_overrides_for_memory_caps() {
    let mut child = Command::new(EXE)
        .args([
            "serve",
            "--idle-secs",
            "0",
            "--pool-capacity",
            "0",
            "--prewarm-max-bytes",
            "0",
        ])
        .env("TOSHI_CODE_SEARCH_POOL_CAPACITY", "8")
        .env("TOSHI_CODE_SEARCH_PREWARM_MAX_BYTES", "134217728")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn toshi-code-search serve with zero cap fallbacks");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    writeln!(stdin, r#"{{"id":1,"method":"ping","params":{{}}}}"#).expect("write ping");
    stdin.flush().expect("flush ping");
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read ping reply");
    let reply: serde_json::Value = serde_json::from_str(&line).expect("json reply");
    assert_eq!(reply["result"]["ok"], true);

    writeln!(stdin, r#"{{"id":2,"method":"shutdown","params":{{}}}}"#).expect("write shutdown");
    stdin.flush().expect("flush shutdown");
    let mut done = String::new();
    stdout.read_line(&mut done).expect("read shutdown reply");
    let status = child.wait().expect("wait for server");
    assert!(status.success(), "shutdown exits cleanly");
}

/// The exit of `child`, which has 10 seconds for it; killed and `None` past that.
fn exit_of(child: &mut Child) -> Option<ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("poll server") {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

#[test]
fn a_closed_stdin_ends_a_server_stuck_on_a_reply_no_one_reads() {
    let mut child = Command::new(EXE)
        .args(["serve", "--idle-secs", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn toshi-code-search serve");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = child.stdout.take().expect("stdout");
    // The refusal quotes the bad value, so it is far larger than a pipe holds.
    let huge = "a".repeat(4 * 1024 * 1024);
    writeln!(
        stdin,
        r#"{{"id":1,"method":"cancel","params":{{"request_id":"{huge}"}}}}"#
    )
    .expect("write cancel");
    let mut first = [0; 1];
    stdout.read_exact(&mut first).expect("the reply has begun");
    drop(stdin);
    let status = exit_of(&mut child).expect("a stuck server must not outlive its client");
    assert_eq!(status.code(), Some(1), "its shutdown was cut off");
    drop(stdout);
}

#[test]
fn a_closed_stdin_ends_a_server_that_is_still_walking() {
    let folder = std::env::temp_dir().join(format!("toshi-cs-cli-walk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let project = folder.join("project");
    std::fs::create_dir_all(&project).expect("project folder");
    std::fs::write(project.join("Cargo.toml"), "").expect("project marker");
    for i in 0..2000 {
        let body = format!("pub fn walked_{i}() -> usize {{ {i} }}\n").repeat(20);
        std::fs::write(project.join(format!("m{i}.rs")), body).expect("source file");
    }
    let mut child = Command::new(EXE)
        .args(["serve", "--idle-secs", "0"])
        .env("HOME", &folder)
        .env("XDG_CACHE_HOME", folder.join("cache"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn toshi-code-search serve");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let sandbox = serde_json::json!({"read_denies": [], "read_exceptions": []});
    let prewarm = serde_json::json!({
        "id": 1, "method": "prewarm", "params": {"cwd": project, "sandbox": sandbox},
    });
    let search = serde_json::json!({
        "id": 2, "method": "search", "params": {
            "args": {"query": "walked_7"}, "cwd": project, "session_id": "s", "sandbox": sandbox,
        },
    });
    writeln!(stdin, "{prewarm}\n{search}").expect("write requests");
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read prewarm reply");
    drop(stdin);
    let status = exit_of(&mut child);
    let _ = std::fs::remove_dir_all(&folder);
    assert!(status.is_some(), "a walk must not keep the server alive");
}

/// By the parent-death signal on Linux, and by the watch on `--parent-pid` on macOS.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_killed_parent_ends_the_server_while_its_stdin_stays_open() {
    // The shell keeps its own pid while the server runs as its child, on the pipes this test holds.
    let script = r#"exec 3<&0; "$0" serve --idle-secs 0 --parent-pid $$ <&3 3<&- & wait"#;
    let mut parent = Command::new("sh")
        .args(["-c", script, EXE])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sh");
    let mut stdin = parent.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(parent.stdout.take().expect("stdout"));
    writeln!(stdin, r#"{{"id":1,"method":"ping","params":{{}}}}"#).expect("write ping");
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read ping reply");
    assert!(line.contains(r#""ok":true"#), "{line}");

    parent.kill().expect("kill the parent");
    parent.wait().expect("reap the parent");
    // Only the server still holds the other end of stdout.
    let (closed, exited) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = closed.send(stdout.read_to_end(&mut Vec::new()).is_ok());
    });
    let exited = exited.recv_timeout(Duration::from_secs(10));
    drop(stdin); // Ends the server where the watch did not.
    assert_eq!(exited, Ok(true), "the server outlived its parent");
}
