//! Binary smoke tests for the `toshi-code-search` entry point.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Output, Stdio};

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
    assert_eq!(PROTOCOL_VERSION, 1);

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
