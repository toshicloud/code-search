//! Binary smoke tests for the `toshi-code-search` entry point.

use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::{Path, PathBuf};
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
    assert_eq!(reply["result"]["mode"], "stdio");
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

#[test]
fn socket_mode_rejects_parent_pid_and_empty_path() {
    for args in [
        &["serve", "--socket"][..],
        &["serve", "--socket="][..],
        &["serve", "--socket", ""][..],
        &["serve", "--socket", "/tmp/a.sock", "--parent-pid", "123"][..],
        &["serve", "--parent-pid=123", "--socket=/tmp/a.sock"][..],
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

#[cfg(unix)]
mod unix_socket {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SocketTempDir(PathBuf);

    impl SocketTempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "tcs-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
            Self(dir)
        }
    }

    impl Drop for SocketTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct DaemonGuard(Option<Child>);

    impl DaemonGuard {
        fn new(child: Child) -> Self {
            Self(Some(child))
        }

        fn child_mut(&mut self) -> &mut Child {
            self.0.as_mut().expect("daemon child present")
        }

        fn wait_exit(mut self) -> Option<ExitStatus> {
            let mut child = self.0.take()?;
            exit_of(&mut child)
        }
    }

    impl Drop for DaemonGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn connect_ready(socket_path: &Path, daemon: &mut DaemonGuard) -> UnixStream {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(stream) = UnixStream::connect(socket_path) {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("set read timeout");
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .expect("set write timeout");
                return stream;
            }
            if let Some(status) = daemon.child_mut().try_wait().expect("poll daemon") {
                panic!("daemon exited prematurely with {status}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for socket {}", socket_path.display());
    }

    fn rpc_call(stream: &mut UnixStream, req: &serde_json::Value) -> serde_json::Value {
        let payload = format!("{req}\n");
        stream.write_all(payload.as_bytes()).expect("write request");
        stream.flush().expect("flush request");
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read reply");
        assert!(n > 0, "unexpected EOF waiting for reply to {req}");
        serde_json::from_str(&line).expect("decode json reply")
    }

    #[test]
    fn socket_mode_refuses_symlink_or_world_writable_parent_dir() {
        let dir = SocketTempDir::new("sec");
        let real_private = dir.0.join("real");
        fs::create_dir(&real_private).unwrap();
        fs::set_permissions(&real_private, fs::Permissions::from_mode(0o700)).unwrap();

        // 1. Symlink parent directory must be refused.
        let sym_parent = dir.0.join("sym");
        symlink(&real_private, &sym_parent).unwrap();
        let sym_sock = sym_parent.join("v1.sock");
        let out = run(&["serve", "--socket", sym_sock.to_str().unwrap()]);
        assert!(!out.status.success(), "symlink parent must fail");
        assert!(!sym_sock.exists(), "socket must not be created via symlink");

        // 2. Symlink grandparent when creating leaf subdir must be refused.
        let sym_leaf_sock = sym_parent.join("leaf/v1.sock");
        let out = run(&["serve", "--socket", sym_leaf_sock.to_str().unwrap()]);
        assert!(!out.status.success(), "symlink grandparent must fail");
        assert!(!real_private.join("leaf").exists());

        // 3. World-writable (0o777) and group-accessible (0o750) parent dirs must be refused.
        for (name, mode) in [("world", 0o777), ("group", 0o750)] {
            let bad_dir = dir.0.join(name);
            fs::create_dir(&bad_dir).unwrap();
            fs::set_permissions(&bad_dir, fs::Permissions::from_mode(mode)).unwrap();
            let bad_sock = bad_dir.join("v1.sock");
            let out = run(&["serve", "--socket", bad_sock.to_str().unwrap()]);
            assert!(!out.status.success(), "mode {mode:o} parent must fail");
            assert!(!bad_sock.exists(), "socket must not be bound in {name}");
        }

        // 4. Existing regular file at the socket path must not be unlinked.
        let regular_sock = real_private.join("v1.sock");
        fs::write(&regular_sock, b"do-not-delete").unwrap();
        let out = run(&["serve", "--socket", regular_sock.to_str().unwrap()]);
        assert!(!out.status.success(), "regular file at socket must fail");
        assert_eq!(fs::read(&regular_sock).unwrap(), b"do-not-delete");
    }

    #[test]
    fn socket_mode_serves_concurrent_clients_with_same_request_ids_and_exits_when_socket_unlinked()
    {
        let dir = SocketTempDir::new("conc");
        let project = dir.0.join("proj");
        fs::create_dir_all(&project).unwrap();
        fs::write(
            project.join("lib.rs"),
            "pub fn shared_socket_needle() -> usize { 42 }\n",
        )
        .unwrap();
        let run_dir = dir.0.join("r");
        fs::create_dir(&run_dir).unwrap();
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sock = run_dir.join("v1.sock");
        assert!(
            sock.as_os_str().len() <= 100,
            "socket path too long: {sock:?}"
        );

        // Leave a stale socket inode behind to verify stale socket cleanup on startup.
        {
            let _stale = UnixListener::bind(&sock).expect("bind stale socket");
        }
        assert!(fs::symlink_metadata(&sock).is_ok());

        let daemon = Command::new(EXE)
            .args([
                "serve",
                "--idle-secs",
                "60",
                "--socket",
                sock.to_str().unwrap(),
            ])
            .env("HOME", &dir.0)
            .env("XDG_CACHE_HOME", dir.0.join("cache"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn socket daemon");
        let mut daemon = DaemonGuard::new(daemon);

        let mut clients: Vec<UnixStream> =
            (0..4).map(|_| connect_ready(&sock, &mut daemon)).collect();

        // Ping reports socket mode, protocol, version, and private 0600 session token.
        let token_path = run_dir.join("v1.sock.token");
        let token_meta = fs::symlink_metadata(&token_path).expect("token file exists");
        assert!(token_meta.file_type().is_file());
        assert_eq!(token_meta.permissions().mode() & 0o777, 0o600);
        let disk_token = fs::read_to_string(&token_path).expect("read token");
        let disk_token = disk_token.trim();
        assert_eq!(disk_token.len(), 64);

        let ping = rpc_call(
            &mut clients[0],
            &serde_json::json!({"id": 1, "method": "ping", "params": {}}),
        );
        assert_eq!(ping["id"], 1);
        assert!(ping["error"].is_null(), "{ping}");
        assert_eq!(ping["result"]["ok"], true);
        assert_eq!(ping["result"]["version"], VERSION);
        assert_eq!(ping["result"]["protocol"], u64::from(PROTOCOL_VERSION));
        assert_eq!(ping["result"]["mode"], "socket");
        assert_eq!(ping["result"]["token"], disk_token);

        // All 4 clients concurrently issue searches using the exact same request id = 1.
        let sandbox = serde_json::json!({"read_denies": [], "read_exceptions": []});
        std::thread::scope(|scope| {
            for (idx, client) in clients.iter_mut().enumerate() {
                let project = &project;
                let sandbox = &sandbox;
                scope.spawn(move || {
                    for req_id in [1u64, 2u64] {
                        let reply = rpc_call(
                            client,
                            &serde_json::json!({
                                "id": req_id,
                                "method": "search",
                                "params": {
                                    "args": {"query": "shared_socket_needle"},
                                    "cwd": project,
                                    "session_id": format!("client-{idx}"),
                                    "sandbox": sandbox,
                                }
                            }),
                        );
                        assert_eq!(reply["id"], req_id, "client {idx}: {reply}");
                        assert!(reply["error"].is_null(), "client {idx}: {reply}");
                        let text = reply["result"]["text"].as_str().unwrap_or("");
                        assert!(
                            text.contains("shared_socket_needle"),
                            "client {idx} missed hit: {reply}"
                        );
                    }
                });
            }
        });

        // "shutdown" over UDS replies ok and closes ONLY that client; peers keep working.
        let mut dropped_client = clients.remove(0);
        let shut = rpc_call(
            &mut dropped_client,
            &serde_json::json!({"id": 77, "method": "shutdown", "params": {}}),
        );
        assert_eq!(shut["id"], 77);
        assert!(shut["error"].is_null(), "{shut}");
        assert_eq!(shut["result"]["ok"], true);
        let mut eof_buf = [0u8; 16];
        assert_eq!(
            dropped_client.read(&mut eof_buf).expect("read eof"),
            0,
            "shutdown client stream must be closed by daemon"
        );
        drop(dropped_client);

        for (idx, client) in clients.iter_mut().enumerate() {
            let reply = rpc_call(
                client,
                &serde_json::json!({"id": 1, "method": "ping", "params": {}}),
            );
            assert_eq!(
                reply["result"]["ok"], true,
                "remaining client {idx} must still be served: {reply}"
            );
        }

        // Disconnect remaining clients and delete socket directory; daemon must exit cleanly < 2s.
        drop(clients);
        fs::remove_dir_all(&run_dir).expect("remove socket dir");
        let start = Instant::now();
        let status = daemon
            .wait_exit()
            .expect("daemon must exit once socket is unlinked and no clients remain");
        assert!(status.success(), "expected clean exit, got {status}");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "daemon took too long to notice unlinked socket: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn socket_mode_second_daemon_exits_cleanly_on_lock_contention() {
        let dir = SocketTempDir::new("lock");
        let sock = dir.0.join("v1.sock");

        let first = Command::new(EXE)
            .args([
                "serve",
                "--idle-secs",
                "60",
                "--socket",
                sock.to_str().unwrap(),
            ])
            .env("HOME", &dir.0)
            .env("XDG_CACHE_HOME", dir.0.join("cache"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn first daemon");
        let mut first = DaemonGuard::new(first);
        let mut client = connect_ready(&sock, &mut first);
        let ping = rpc_call(
            &mut client,
            &serde_json::json!({"id": 1, "method": "ping", "params": {}}),
        );
        assert_eq!(ping["result"]["ok"], true);

        // Second daemon targeting the same socket must exit 0 cleanly on flock contention.
        let mut second = Command::new(EXE)
            .args([
                "serve",
                "--idle-secs",
                "60",
                "--socket",
                sock.to_str().unwrap(),
            ])
            .env("HOME", &dir.0)
            .env("XDG_CACHE_HOME", dir.0.join("cache"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn second daemon");
        let second_status = exit_of(&mut second).expect("second daemon must exit immediately");
        assert_eq!(
            second_status.code(),
            Some(0),
            "lock contention must exit cleanly with status 0"
        );

        // First daemon must still be healthy and serving the socket.
        let ping2 = rpc_call(
            &mut client,
            &serde_json::json!({"id": 2, "method": "ping", "params": {}}),
        );
        assert_eq!(ping2["result"]["ok"], true);

        drop(client);
        fs::remove_file(&sock).expect("unlink socket");
        let first_status = first.wait_exit().expect("first daemon exits after unlink");
        assert!(first_status.success());
        assert!(
            !dir.0.join("v1.sock.token").exists(),
            "clean exit must remove published token file"
        );
    }

    #[test]
    fn socket_mode_stalled_client_never_blocks_shared_workers_for_other_clients() {
        let dir = SocketTempDir::new("stall");
        let project = dir.0.join("proj");
        fs::create_dir_all(&project).unwrap();
        fs::write(
            project.join("lib.rs"),
            "pub fn stalled_peer_needle() -> usize { 7 }\n",
        )
        .unwrap();
        let sock = dir.0.join("v1.sock");

        let daemon = Command::new(EXE)
            .args([
                "serve",
                "--idle-secs",
                "60",
                "--socket",
                sock.to_str().unwrap(),
            ])
            .env("HOME", &dir.0)
            .env("XDG_CACHE_HOME", dir.0.join("cache"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn socket daemon");
        let mut daemon = DaemonGuard::new(daemon);

        // Client A connects, pipelines >4 MiB of large error-producing replies + searches,
        // and NEVER reads a single byte from its socket.
        let mut stalled = connect_ready(&sock, &mut daemon);
        stalled
            .set_write_timeout(Some(Duration::from_millis(500)))
            .expect("set stalled write timeout");
        let stalled_feeder = std::thread::spawn(move || {
            let big = "x".repeat(32 * 1024);
            let bad_frame = format!(
                "{{\"id\":1,\"method\":\"cancel\",\"params\":{{\"request_id\":\"{big}\"}}}}\n"
            );
            for _ in 0..128 {
                if stalled.write_all(bad_frame.as_bytes()).is_err() {
                    break;
                }
            }
            // Hold the unread socket open briefly while Client B runs.
            std::thread::sleep(Duration::from_millis(400));
            drop(stalled);
        });

        // Client B runs searches concurrently and must complete promptly without stalling.
        let mut healthy = connect_ready(&sock, &mut daemon);
        let sandbox = serde_json::json!({"read_denies": [], "read_exceptions": []});
        let start = Instant::now();
        for req_id in 1..=10u64 {
            let reply = rpc_call(
                &mut healthy,
                &serde_json::json!({
                    "id": req_id,
                    "method": "search",
                    "params": {
                        "args": {"query": "stalled_peer_needle"},
                        "cwd": &project,
                        "session_id": "healthy",
                        "sandbox": &sandbox,
                    }
                }),
            );
            assert_eq!(reply["id"], req_id, "{reply}");
            assert!(reply["error"].is_null(), "{reply}");
            assert!(
                reply["result"]["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("stalled_peer_needle"),
                "{reply}"
            );
        }
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "healthy client stalled behind unread peer: {:?}",
            start.elapsed()
        );

        drop(healthy);
        stalled_feeder.join().expect("join stalled feeder");
        fs::remove_file(&sock).expect("unlink socket");
        let status = daemon
            .wait_exit()
            .expect("daemon must exit cleanly after stalled client");
        assert!(status.success(), "expected clean exit, got {status}");
    }
}
