use std::io::Write;

use serde_json::Value;

use super::*;
use crate::protocol::{Frame, read_responses};

fn search_request(query: &str) -> SearchRequest {
    SearchRequest {
        args: json!({"query": query}),
        cwd: Some("project".into()),
        session_id: "session".into(),
        sandbox: None,
    }
}

#[test]
fn reply_preserves_workspace_references_and_requires_referenced_paths_array() {
    let response = RpcResponse {
        id: 1,
        result: Some(json!({
            "text": "answer",
            "referenced_paths": ["src/lib.rs", "main.rs"],
            "provenance": {"version": 1, "complete": true, "blocks": [
                {"start": 0, "end": 6, "primary": ["src/lib.rs"], "via": ["main.rs"]},
            ]},
        })),
        error: None,
    };
    assert_eq!(
        response.into_search_reply().unwrap().referenced_paths,
        ["src/lib.rs", "main.rs"]
    );

    let missing = RpcResponse {
        id: 2,
        result: Some(json!({"text": "answer"})),
        error: None,
    };
    assert!(matches!(
        missing.into_search_reply(),
        Err(ClientError::Internal(msg)) if msg.contains("referenced_paths")
    ));

    let wrong_type = RpcResponse {
        id: 3,
        result: Some(json!({"text": "answer", "referenced_paths": "src/lib.rs"})),
        error: None,
    };
    assert!(matches!(
        wrong_type.into_search_reply(),
        Err(ClientError::Internal(msg)) if msg.contains("referenced_paths")
    ));
}

#[test]
fn a_reply_that_does_not_prove_its_files_is_refused() {
    let proven = json!({
        "text": "src/lib.rs:1\nmain.rs:2\n",
        "referenced_paths": ["main.rs", "src/lib.rs"],
        "hits": [{"path": "src/lib.rs", "symbol": "run", "line": 0, "column": 7}],
        "provenance": {"version": 1, "complete": true, "blocks": [
            {"start": 0, "end": 13, "primary": ["src/lib.rs"],
             "hit": {"path": "src/lib.rs", "symbol": "run", "line": 0, "column": 7}},
            {"start": 13, "end": 23, "via": ["main.rs"]},
        ]},
    });
    let ask = |result: Value| {
        RpcResponse {
            id: 1,
            result: Some(result),
            error: None,
        }
        .into_search_reply()
    };
    let reply = ask(proven.clone()).expect("a proven reply");
    assert_eq!(reply.provenance.blocks[1].via, ["main.rs"]);

    let without = |edit: &dyn Fn(&mut Value)| {
        let mut reply = proven.clone();
        edit(&mut reply);
        reply
    };
    let cases = [
        // What every server before this protocol addition sends.
        (
            "legacy",
            without(&|r| drop(r.as_object_mut().unwrap().remove("provenance"))),
        ),
        ("null", without(&|r| r["provenance"] = json!({}))),
        (
            "unmarked",
            without(&|r| drop(r["provenance"].as_object_mut().unwrap().remove("complete"))),
        ),
        (
            "incomplete",
            without(&|r| r["provenance"]["complete"] = json!(false)),
        ),
        ("newer", without(&|r| r["provenance"]["version"] = json!(2))),
        (
            "uncovered tail",
            without(&|r| drop(r["provenance"]["blocks"].as_array_mut().unwrap().pop())),
        ),
        (
            "gap",
            without(&|r| r["provenance"]["blocks"][1]["start"] = json!(14)),
        ),
        (
            "past the end",
            without(&|r| r["provenance"]["blocks"][1]["end"] = json!(99)),
        ),
        (
            "dropped authority",
            without(&|r| r["referenced_paths"] = json!(["src/lib.rs"])),
        ),
        (
            "unnamed authority",
            without(&|r| r["referenced_paths"] = json!(["main.rs", "src/lib.rs", "x"])),
        ),
        (
            "stray hit",
            without(&|r| r["hits"][0]["path"] = json!("other.rs")),
        ),
    ];
    for (name, reply) in cases {
        assert!(
            matches!(ask(reply), Err(ClientError::Internal(msg)) if msg.contains("provenance")
                && msg.starts_with("incompatible code search server")),
            "{name}"
        );
    }
}

#[test]
fn prewarm_carries_the_policy_it_is_given() {
    let request = PrewarmRequest {
        cwd: "/w".into(),
        sandbox: Some(SandboxReadPolicy {
            read_denies: vec!["**/.env".into()],
            read_exceptions: vec![],
        }),
    };
    let bytes = frame(3, "prewarm", &request).unwrap();
    let sent: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(sent["params"]["cwd"], "/w");
    assert_eq!(sent["params"]["sandbox"]["read_denies"], json!(["**/.env"]));
}

#[test]
fn rpc_error_codes_map_to_client_error_variants() {
    let cases = [
        ("cancelled", ClientError::Cancelled),
        (
            "invalid_argument",
            ClientError::InvalidArgument("bad".into()),
        ),
        (
            "permission_denied",
            ClientError::PermissionDenied("denied".into()),
        ),
        ("unavailable", ClientError::Unavailable("down".into())),
        ("unexpected", ClientError::Internal("boom".into())),
    ];
    for (code, expected) in cases {
        let message = match &expected {
            ClientError::Cancelled => "ignored",
            ClientError::InvalidArgument(m)
            | ClientError::PermissionDenied(m)
            | ClientError::Unavailable(m)
            | ClientError::Internal(m) => m.as_str(),
        };
        let response = RpcResponse {
            id: 1,
            result: None,
            error: Some(RpcError {
                code: code.into(),
                message: message.into(),
            }),
        };
        let err = response.into_search_reply().unwrap_err();
        assert_eq!(err, expected);
        let _: &dyn std::error::Error = &err;
    }
    assert_eq!(ClientError::Cancelled.to_string(), "request cancelled");
    assert_eq!(
        ClientError::Unavailable("offline".into()).to_string(),
        "offline"
    );
}

#[test]
fn frame_serializer_enforces_streaming_cap() {
    let mut output = Frame::default();
    let chunk = vec![b'a'; 1024 * 1024];
    for _ in 0..16 {
        assert_eq!(output.write(&chunk).unwrap(), chunk.len());
    }
    assert!(output.write(b"x").is_err());

    let oversized = "x".repeat(MAX_FRAME_BYTES);
    let err = frame(1, "search", json!({"q": oversized})).unwrap_err();
    assert!(matches!(err, ClientError::InvalidArgument(_)));
}

#[test]
fn read_responses_rejects_oversized_and_incomplete_frames() {
    let pending = Pending::default();
    let (tx, rx) = mpsc::channel();
    lock(&pending).insert(7, tx);
    let ok_frame = br#"{"id":7,"result":{"ok":true},"error":null}"#;
    let mut wire = ok_frame.to_vec();
    wire.push(b'\n');
    // EOF after the first valid frame causes read_responses to return Err cleanly.
    assert!(read_responses(wire.as_slice(), &pending).is_err());
    let received = rx.recv().unwrap().unwrap();
    assert_eq!(received.id, 7);

    let oversized = vec![b'a'; MAX_FRAME_BYTES + 2];
    let err = read_responses(oversized.as_slice(), &pending).unwrap_err();
    assert!(err.to_string().contains("oversized"));

    let truncated = br#"{"id":8,"result":{}"#;
    assert!(read_responses(truncated.as_slice(), &pending).is_err());
}

#[test]
fn missing_binary_is_actionable_but_cancellation_needs_no_process() {
    let config = ClientConfig {
        binary_label: "custom-search".into(),
        missing_binary_hint: "custom-search missing".into(),
        ..ClientConfig::default()
    };
    let client = CodeSearchClient::with_config(config, || None);
    client.invalidate("project", &[]);
    let err = client
        .search(&search_request("skip"), &|| true)
        .unwrap_err();
    assert_eq!(err, ClientError::Cancelled);
    assert!(client.supervisor.lock().unwrap().is_none());
    client.prewarm("project");
    let err = client
        .search(&search_request("missing"), &|| false)
        .unwrap_err();
    assert_eq!(
        err,
        ClientError::Unavailable("custom-search missing".into())
    );
}

#[test]
fn client_config_preserves_exhaustive_six_field_literal_compatibility() {
    let exhaustive = ClientConfig {
        binary_label: "toshi-code-search".into(),
        missing_binary_hint: "toshi-code-search binary not found".into(),
        idle_secs: 180,
        search_timeout: Duration::from_secs(60),
        outline_timeout: Duration::from_secs(5),
        ping_timeout: Duration::from_secs(3),
    };
    assert_eq!(exhaustive, ClientConfig::default());
    let _client = CodeSearchClient::with_config(exhaustive, || None);
}

#[test]
fn client_config_defaults_and_spawn_limits_forwarding() {
    let defaults = ClientConfig::default();
    assert_eq!(defaults.idle_secs, 180);
    assert_eq!(defaults.idle_secs, DEFAULT_IDLE_SECS);
    let default_limits = SpawnLimits::default();
    assert_eq!(default_limits.pool_capacity, None);
    assert_eq!(default_limits.prewarm_max_bytes, None);
    assert_eq!(
        connection::spawn_args_with_limits(&defaults, default_limits),
        ["serve", "--idle-secs", "180"]
    );

    let with_pool = SpawnLimits::default().with_pool_capacity(4);
    assert_eq!(
        connection::spawn_args_with_limits(&defaults, with_pool),
        ["serve", "--idle-secs", "180", "--pool-capacity", "4"]
    );

    let with_prewarm = SpawnLimits::default().with_prewarm_max_bytes(32 * 1024 * 1024);
    assert_eq!(
        connection::spawn_args_with_limits(&defaults, with_prewarm),
        [
            "serve",
            "--idle-secs",
            "180",
            "--prewarm-max-bytes",
            "33554432",
        ]
    );

    let custom_cfg = ClientConfig {
        idle_secs: 90,
        ..ClientConfig::default()
    };
    let with_both = SpawnLimits::default()
        .with_pool_capacity(3)
        .with_prewarm_max_bytes(16 * 1024 * 1024);
    assert_eq!(
        connection::spawn_args_with_limits(&custom_cfg, with_both),
        [
            "serve",
            "--idle-secs",
            "90",
            "--pool-capacity",
            "3",
            "--prewarm-max-bytes",
            "16777216",
        ]
    );

    let explicit_zero = SpawnLimits {
        pool_capacity: Some(0),
        prewarm_max_bytes: Some(0),
    };
    assert_eq!(
        connection::spawn_args_with_limits(&defaults, explicit_zero),
        [
            "serve",
            "--idle-secs",
            "180",
            "--pool-capacity",
            "0",
            "--prewarm-max-bytes",
            "0",
        ]
    );
}

#[test]
fn rapid_restarts_are_refused_until_the_window_expires() {
    let mut starts = Starts::default();
    let now = Instant::now();
    for _ in 0..4 {
        starts.record(now, "custom-search").unwrap();
    }
    let err = starts
        .record(now + Duration::from_secs(9), "custom-search")
        .unwrap_err();
    assert!(err.contains("custom-search"), "{err}");
    starts
        .record(now + RESTART_WINDOW, "custom-search")
        .unwrap();
}

#[test]
fn default_user_socket_path_validates_xdg_runtime_dir_and_length() {
    use std::path::Path;

    assert_eq!(default_user_socket_path(None, "toshi-index"), None);
    assert_eq!(
        default_user_socket_path(Some(Path::new("")), "toshi-index"),
        None
    );
    assert_eq!(
        default_user_socket_path(Some(Path::new("relative/dir")), "toshi-index"),
        None
    );
    assert_eq!(
        default_user_socket_path(Some(Path::new("/run/user/1000/../tmp")), "toshi-index"),
        None
    );
    for bad_subdir in ["", ".", "..", "a/b", "/abs", "a\\b", "sub\0dir", "sub/"] {
        assert_eq!(
            default_user_socket_path(Some(Path::new("/run/user/1000")), bad_subdir),
            None,
            "expected rejection for subdir={bad_subdir:?}"
        );
    }

    let ok_base = Path::new("/run/user/1000");
    assert_eq!(
        default_user_socket_path(Some(ok_base), "toshi-index"),
        Some(PathBuf::from("/run/user/1000/toshi-index/v1.sock"))
    );

    // Exact 100-byte socket path is accepted; 101-byte path is rejected.
    // "/r/" (3) + subdir + "/v1.sock" (8) => subdir len 89 yields 100 bytes.
    let exact_100 = "a".repeat(89);
    let expected_100 = PathBuf::from(format!("/r/{exact_100}/v1.sock"));
    assert_eq!(expected_100.as_os_str().as_encoded_bytes().len(), 100);
    assert_eq!(
        default_user_socket_path(Some(Path::new("/r")), &exact_100),
        Some(expected_100)
    );
    let too_long_101 = "a".repeat(90);
    assert_eq!(
        default_user_socket_path(Some(Path::new("/r")), &too_long_101),
        None
    );
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::sync::atomic::AtomicUsize;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("tcs-cl-{}-{}", std::process::id(), next_id()));
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn install(path: &Path, script: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn stale_closed_action_does_not_drop_replacement_connection() {
        let (writer_tx, _writer_rx) = mpsc::sync_channel(4);
        let config = Arc::new(ClientConfig::default());
        let active = Connection::test_with_writer(writer_tx, config.clone());
        let active_pending = active.pending.clone();
        let stale_pending = Pending::default();
        let mut current = Some(active);
        let (disp, actions) = mpsc::sync_channel(4);
        disp.send(Action::Closed(stale_pending)).unwrap();
        // Drop sender so supervise_on returns right after handling Closed(stale_pending).
        drop(disp);
        let (dummy_tx, _) = mpsc::sync_channel(1);
        let dummy_tx = Arc::new(dummy_tx);
        supervise_on(
            actions,
            dummy_tx.clone(),
            Arc::new(|| None),
            &config,
            SpawnLimits::default(),
            &mut current,
        );
        assert!(current.is_some(), "stale exit must not drop active child");

        let (disp, actions) = mpsc::sync_channel(4);
        disp.send(Action::Closed(active_pending)).unwrap();
        drop(disp);
        supervise_on(
            actions,
            dummy_tx,
            Arc::new(|| None),
            &config,
            SpawnLimits::default(),
            &mut current,
        );
        assert!(current.is_none(), "matching exit must drop active child");
    }

    #[test]
    fn incompatible_ping_reports_only_the_stderr_tail_after_supervisor_recovery() {
        let folder = Folder::new();
        let bin = folder.0.join("mock");
        install(
            &bin,
            r#"#!/bin/sh
IFS=':,' read -r key id field method params
printf 'discard-me%080000dend-of-diagnostic\n' 0 >&2
printf '{"id":%s,"result":{"ok":true,"version":"0.1.5","protocol":1}}\n' "$id"
"#,
        );
        let first = std::sync::atomic::AtomicBool::new(true);
        let client = CodeSearchClient::new(move || {
            assert!(!first.swap(false, Ordering::Relaxed), "supervisor crashed");
            Some(bin.clone())
        });
        let err = client
            .search(&search_request("recover"), &|| false)
            .unwrap_err();
        let message = match err {
            ClientError::Unavailable(msg) => msg,
            other => panic!("expected Unavailable, got {other:?}"),
        };
        assert!(
            message.contains("incompatible toshi-code-search protocol"),
            "{message}"
        );
        assert!(message.ends_with("end-of-diagnostic"));
        assert!(!message.contains("discard-me"));
        assert!(message.len() < 4300);
    }

    #[test]
    fn legacy_protocol_1_or_missing_protocol_is_rejected_before_prewarm() {
        for ping_reply in [
            r#"{"ok":true,"version":"0.1.5","protocol":1}"#,
            r#"{"ok":true,"version":"0.1.5"}"#,
        ] {
            let folder = Folder::new();
            let bin = folder.0.join("mock");
            install(
                &bin,
                &format!(
                    r#"#!/bin/sh
while IFS=':,' read -r key id field method params; do
    case "$method" in
      '"ping"') printf '{{"id":%s,"result":{ping_reply}}}\n' "$id" ;;
      '"prewarm"') : > "$0.prewarmed" ;;
      '"shutdown"') exit 0 ;;
    esac
done
"#
                ),
            );
            let client = CodeSearchClient::new(move || Some(bin.clone()));
            client.prewarm_scoped(&PrewarmRequest {
                cwd: "/w".into(),
                sandbox: Some(SandboxReadPolicy {
                    read_denies: vec!["**/.env".into()],
                    read_exceptions: vec![],
                }),
            });
            // Follow with a synchronous search so the background supervisor finishes handshake.
            let err = client
                .search(&search_request("probe"), &|| false)
                .unwrap_err();
            assert!(
                matches!(err, ClientError::Unavailable(ref msg) if msg.contains("incompatible toshi-code-search protocol")),
                "{ping_reply}: {err:?}"
            );
            assert!(
                !folder.0.join("mock.prewarmed").exists(),
                "legacy server must never receive prewarm ({ping_reply})"
            );
            client.shutdown();
        }
    }

    #[test]
    fn unresponsive_server_is_cancelled_at_the_request_deadline() {
        let folder = Folder::new();
        let bin = folder.0.join("mock");
        install(
            &bin,
            r#"#!/bin/sh
while IFS=':,' read -r key id field method params; do
    case "$method" in
      '"ping"') printf '{"id":%s,"result":{"ok":true,"protocol":2}}\n' "$id" ;;
      '"cancel"') : > "$0.cancel" ;;
      '"shutdown"') exit 0 ;;
    esac
done
"#,
        );
        let config = ClientConfig {
            search_timeout: Duration::from_millis(250),
            ..ClientConfig::default()
        };
        let client = CodeSearchClient::with_config(config, move || Some(bin.clone()));
        let err = client
            .search(&search_request("wait"), &|| false)
            .unwrap_err();
        assert!(
            matches!(err, ClientError::Unavailable(ref msg) if msg.contains("timed out")),
            "{err:?}"
        );
        client.shutdown();
        assert!(folder.0.join("mock.cancel").exists());
    }

    #[test]
    fn outline_uses_the_warm_server_and_falls_back_when_unavailable() {
        let folder = Folder::new();
        let bin = folder.0.join("mock");
        install(
            &bin,
            r#"#!/bin/sh
set -eu
result='{"outline":"fn greet"}'
while IFS=':,' read -r key id field method params; do
    case "$method" in
      '"ping"') printf '{"id":%s,"result":{"ok":true,"version":"0.2.1","protocol":2}}\n' "$id"; continue ;;
      '"outline"')
        if [ ! -f "$0.once" ]; then : > "$0.once"; exit 0; fi
        [ "$params" = '"params":{"path":"lib.rs","content":"fn greet() {}","max_bytes":64}}' ] ;;
      '"shutdown"') exit 0 ;;
      *) exit 1 ;;
    esac
    printf '{"id":%s,"result":%s}\n' "$id" "$result"
    result='{"outline":null}'
done
"#,
        );
        let client = CodeSearchClient::new(move || Some(bin.clone()));
        let request = OutlineRequest {
            path: "lib.rs".into(),
            content: "fn greet() {}".into(),
            max_bytes: 64,
        };
        assert_eq!(client.outline(&request).as_deref(), Some("fn greet"));
        assert_eq!(client.outline(&request), None);
        assert_eq!(CodeSearchClient::new(|| None).outline(&request), None);
    }

    #[test]
    fn spawn_forwards_optional_pool_capacity_and_prewarm_max_bytes() {
        let folder = Folder::new();
        let bin = folder.0.join("mock");
        install(
            &bin,
            r#"#!/bin/sh
set -eu
if [ "$(uname)" = Darwin ]; then parent=" --parent-pid $PPID"; else parent=; fi
[ "$*" = "serve --idle-secs 120 --pool-capacity 3 --prewarm-max-bytes 33554432$parent" ]
while IFS=':,' read -r key id field method params; do
    case "$method" in
      '"ping"') printf '{"id":%s,"result":{"ok":true,"version":"0.2.1","protocol":2}}\n' "$id" ;;
      '"search"') printf '{"id":%s,"result":{"text":"configured","referenced_paths":[],"provenance":{"version":1,"complete":true,"blocks":[{"start":0,"end":10}]}},"error":null}\n' "$id" ;;
      '"shutdown"')
        printf '{"id":%s,"result":{"ok":true},"error":null}\n' "$id"
        exit 0 ;;
      *) exit 1 ;;
    esac
done
"#,
        );
        let config = ClientConfig {
            idle_secs: 120,
            ..ClientConfig::default()
        };
        let limits = SpawnLimits::default()
            .with_pool_capacity(3)
            .with_prewarm_max_bytes(32 * 1024 * 1024);
        let client =
            CodeSearchClient::with_config_and_limits(config, limits, move || Some(bin.clone()));
        let reply = client.search(&search_request("check"), &|| false).unwrap();
        assert_eq!(reply.text, "configured");
        client.shutdown();
    }

    #[test]
    fn live_search_retries_a_disconnect_then_cancels_and_shuts_down_the_warm_child() {
        let folder = Folder::new();
        let bin = folder.0.join("mock");
        install(
            &bin,
            r#"#!/bin/sh
set -eu
if [ "$(uname)" = Darwin ]; then parent=" --parent-pid $PPID"; else parent=; fi
[ "$*" = "serve --idle-secs 180$parent" ]
while IFS=':,' read -r key id field method params; do
    echo "$method" >> "$0.log"
    case "$method" in
      '"git_snapshot"')
        result='{"branch":"main","head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ahead_behind":{"ahead":2,"behind":1},"staged":["src/lib.rs"],"unstaged":["src/main.rs"],"untracked":["notes.md"],"diff_stat":"1 file changed, 3 insertions(+)","recent_commits":[{"hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","timestamp":1700000000,"subject":"initial"}],"truncated":false}' ;;
      '"search"')
        case "$params" in
          *'"query":"retry"'*)
            if [ ! -f "$0.once" ]; then
              : > "$0.once"
              exit 0
            fi
            result='{"text":"reconnected","referenced_paths":[],"provenance":{"version":1,"complete":true,"blocks":[{"start":0,"end":11}]}}' ;;
          *'"query":"wait"'*) waiting=$id; continue ;;
          *'"query":"done"'*) result='{"text":"cancelled","referenced_paths":[],"provenance":{"version":1,"complete":true,"blocks":[{"start":0,"end":9}]}}'; [ "$cancelled" = yes ] ;;
          *) exit 1 ;;
        esac ;;
      '"cancel"')
        case "$params" in
          *'"request_id":'"$waiting"'}}') cancelled=yes ;;
          *) exit 1 ;;
        esac
        result='{"cancelled":true}' ;;
      '"shutdown"')
        printf '{"id":%s,"result":{"ok":true},"error":null}\n' "$id"
        exit 0 ;;
      '"ping"') result='{"ok":true,"version":"0.2.1","protocol":2}' ;;
      *) result='{"ok":true}' ;;
    esac
    printf '{"id":%s,"result":%s,"error":null}\n' "$id" "$result"
done
"#,
        );
        let client = CodeSearchClient::new(move || Some(bin.clone()));
        let deadline = Instant::now() + Duration::from_secs(5);
        let timeout = || Instant::now() > deadline;
        let response = client.search(&search_request("retry"), &timeout).unwrap();
        assert_eq!(response.text, "reconnected");
        client.prewarm("project");
        client.invalidate("project", &["source".into()]);
        let ticks = std::cell::Cell::new(0);
        let err = client
            .search(&search_request("wait"), &|| {
                ticks.set(ticks.get() + 1);
                ticks.get() > 1
            })
            .unwrap_err();
        assert_eq!(err, ClientError::Cancelled);
        assert_eq!(
            client
                .search(&search_request("done"), &timeout)
                .unwrap()
                .text,
            "cancelled"
        );
        let snap = client
            .git_snapshot(
                &GitSnapshotRequest {
                    cwd: "project".into(),
                    sandbox: None,
                },
                &timeout,
            )
            .unwrap();
        assert_eq!(snap.branch.as_deref(), Some("main"));
        assert_eq!(
            snap.ahead_behind,
            Some(GitAheadBehind {
                ahead: 2,
                behind: 1
            })
        );
        assert_eq!(snap.staged, ["src/lib.rs"]);
        assert_eq!(snap.unstaged, ["src/main.rs"]);
        assert_eq!(snap.untracked, ["notes.md"]);
        assert_eq!(snap.recent_commits.len(), 1);
        assert!(!snap.truncated);
        client.shutdown();
        let log = fs::read_to_string(folder.0.join("mock.log")).unwrap();
        assert_eq!(
            log.lines()
                .map(|line| line.trim_matches('"'))
                .collect::<Vec<_>>(),
            [
                "ping",
                "search",
                "ping",
                "search",
                "prewarm",
                "invalidate",
                "search",
                "cancel",
                "search",
                "git_snapshot",
                "shutdown"
            ]
        );
    }

    fn write_test_token(socket_path: &Path, token: &str) {
        let mut name = socket_path.file_name().unwrap().to_os_string();
        name.push(".token");
        let token_path = socket_path.parent().unwrap().join(name);
        fs::write(&token_path, format!("{token}\n")).expect("write test token");
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).expect("chmod token");
    }

    fn pgid_of(pid: u32) -> u32 {
        #[cfg(target_os = "linux")]
        {
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("read /proc stat");
            let after_comm = stat.rsplit_once(')').expect("parse /proc stat comm").1;
            let mut fields = after_comm.split_whitespace();
            let _state = fields.next().expect("state");
            let _ppid = fields.next().expect("ppid");
            fields.next().expect("pgrp").parse().expect("parse pgrp")
        }
        #[cfg(not(target_os = "linux"))]
        {
            let out = std::process::Command::new("ps")
                .args(["-o", "pgid=", "-p", &pid.to_string()])
                .output()
                .expect("ps pgid");
            assert!(
                out.status.success(),
                "ps failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse()
                .expect("parse pgid")
        }
    }

    const MOCK_DAEMON_SOCKET_ENV: &str = "TOSHI_TEST_MOCK_DAEMON_SOCKET";
    const MOCK_DAEMON_STATE_ENV: &str = "TOSHI_TEST_MOCK_DAEMON_STATE";

    /// Helper subprocess entry point invoked by `shared_socket_clients_*` tests via `current_exe`.
    /// Does nothing during normal `cargo test` runs when the sentinel env var is unset.
    #[test]
    fn mock_socket_daemon_entry() {
        let Ok(socket_path) = std::env::var(MOCK_DAEMON_SOCKET_ENV) else {
            return;
        };
        let state_dir =
            PathBuf::from(std::env::var(MOCK_DAEMON_STATE_ENV).expect("mock daemon state dir"));
        let socket_path = PathBuf::from(socket_path);

        // Atomic single-instance election without unsafe code: O_CREAT | O_EXCL.
        let lock_path = state_dir.join("daemon.lock");
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => return,
            Err(err) => panic!("mock daemon lock failed: {err}"),
        }

        let pid = std::process::id();
        let token = Arc::new(format!("{pid:064x}"));
        write_test_token(&socket_path, &token);
        {
            let mut winners = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(state_dir.join("winners.log"))
                .expect("open winners log");
            writeln!(winners, "{pid}").expect("record winner pid");
        }

        let listener = UnixListener::bind(&socket_path).expect("bind mock socket");
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).expect("chmod socket");
        listener.set_nonblocking(true).expect("nonblocking");
        let bound_meta = fs::symlink_metadata(&socket_path).expect("stat bound socket");
        let bound_id = (bound_meta.dev(), bound_meta.ino());
        let active_clients = Arc::new(AtomicUsize::new(0));
        let safety_deadline = Instant::now() + Duration::from_secs(30);

        loop {
            while let Ok((stream, _)) = listener.accept() {
                let _ = stream.set_nonblocking(false);
                active_clients.fetch_add(1, Ordering::AcqRel);
                let clients = active_clients.clone();
                let token = token.clone();
                thread::spawn(move || {
                    struct Dec(Arc<AtomicUsize>);
                    impl Drop for Dec {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _dec = Dec(clients);
                    let Ok(mut writer) = stream.try_clone() else {
                        return;
                    };
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let Ok(req) = serde_json::from_str::<Value>(&line) else {
                            break;
                        };
                        let id = req["id"].as_u64().unwrap_or(0);
                        let method = req["method"].as_str().unwrap_or("");
                        let resp = match method {
                            "ping" => json!({
                                "id": id,
                                "result": {
                                    "ok": true,
                                    "version": env!("CARGO_PKG_VERSION"),
                                    "protocol": PROTOCOL_VERSION,
                                    "mode": "socket",
                                    "token": *token,
                                },
                                "error": null,
                            }),
                            "search" => {
                                let text = format!("daemon-pid-{pid}");
                                json!({
                                    "id": id,
                                    "result": {
                                        "text": text,
                                        "referenced_paths": [],
                                        "provenance": {
                                            "version": PROVENANCE_VERSION,
                                            "complete": true,
                                            "blocks": [{"start": 0, "end": text.len()}],
                                        },
                                    },
                                    "error": null,
                                })
                            }
                            "shutdown" => {
                                let frame =
                                    json!({"id": id, "result": {"ok": true}, "error": null});
                                let _ = writeln!(writer, "{frame}");
                                break;
                            }
                            _ => json!({"id": id, "result": {"ok": true}, "error": null}),
                        };
                        if writeln!(writer, "{resp}").is_err() {
                            break;
                        }
                    }
                });
            }
            let still_bound = fs::symlink_metadata(&socket_path).is_ok_and(|meta| {
                meta.file_type().is_socket() && (meta.dev(), meta.ino()) == bound_id
            });
            if (!still_bound && active_clients.load(Ordering::Acquire) == 0)
                || Instant::now() >= safety_deadline
            {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        let _ = fs::write(state_dir.join("exited"), format!("{pid}\n"));
    }

    #[test]
    fn shared_socket_clients_auto_spawn_one_daemon_and_share_it_across_disconnects() {
        let folder = Folder::new();
        let sock_dir = folder.0.join("r");
        fs::create_dir(&sock_dir).unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let socket_path = sock_dir.join("v1.sock");
        assert!(socket_path.as_os_str().as_encoded_bytes().len() <= MAX_SOCKET_PATH_BYTES);

        let state_dir = folder.0.join("st");
        fs::create_dir(&state_dir).unwrap();
        let current_exe = std::env::current_exe().expect("current test binary");
        let bin = folder.0.join("mock-daemon");
        install(
            &bin,
            &format!(
                r#"#!/bin/sh
set -eu
sock=""
while [ "$#" -gt 0 ]; do
    case "$1" in
      --parent-pid|--parent-pid=*) exit 99 ;;
      --socket) shift; sock="$1" ;;
      --socket=*) sock="${{1#--socket=}}" ;;
    esac
    shift
done
[ -n "$sock" ] || exit 2
export {MOCK_DAEMON_SOCKET_ENV}="$sock"
export {MOCK_DAEMON_STATE_ENV}='{state}'
exec '{exe}' --exact tests::unix::mock_socket_daemon_entry --test-threads=1
"#,
                state = state_dir.display(),
                exe = current_exe.display(),
            ),
        );

        let mut clients: Vec<CodeSearchClient> = (0..4)
            .map(|_| {
                let bin = bin.clone();
                CodeSearchClient::new_with_socket(
                    move || Some(bin.clone()),
                    ClientConfig::default(),
                    SpawnLimits::default(),
                    Some(socket_path.clone()),
                )
            })
            .collect();

        // Run concurrent searches across all 4 clients on the fresh socket.
        let mut replies = Vec::new();
        thread::scope(|scope| {
            let handles: Vec<_> = clients
                .iter()
                .enumerate()
                .map(|(i, client)| {
                    scope.spawn(move || {
                        client
                            .search(&search_request(&format!("q{i}")), &|| false)
                            .expect("shared socket search succeeds")
                    })
                })
                .collect();
            for handle in handles {
                replies.push(handle.join().unwrap().text);
            }
        });

        let expected_pid = replies[0].clone();
        assert!(expected_pid.starts_with("daemon-pid-"), "{expected_pid}");
        for reply in &replies {
            assert_eq!(reply, &expected_pid, "all clients must share one daemon");
        }
        let winners = fs::read_to_string(state_dir.join("winners.log")).expect("winners log");
        let winner_lines: Vec<&str> = winners.lines().collect();
        assert_eq!(
            winner_lines.len(),
            1,
            "exactly one daemon should win socket election: {winners:?}"
        );
        // Verify the auto-spawned daemon runs in its own detached process group (process_group(0)).
        let daemon_pid: u32 = winner_lines[0].trim().parse().expect("parse daemon pid");
        let daemon_pgid = pgid_of(daemon_pid);
        let self_pgid = pgid_of(std::process::id());
        assert_eq!(
            daemon_pgid, daemon_pid,
            "spawned daemon must lead its own process group"
        );
        assert_ne!(
            daemon_pgid, self_pgid,
            "spawned daemon must be detached from caller's process group"
        );

        // Drop 1 client; remaining 3 must keep working on the exact same daemon.
        drop(clients.remove(0));
        thread::scope(|scope| {
            let handles: Vec<_> = clients
                .iter()
                .enumerate()
                .map(|(i, client)| {
                    scope.spawn(move || {
                        client
                            .search(&search_request(&format!("after-drop-{i}")), &|| false)
                            .expect("remaining client still works after peer disconnect")
                    })
                })
                .collect();
            for handle in handles {
                assert_eq!(handle.join().unwrap().text, expected_pid);
            }
        });

        // Drop all clients and remove the socket directory; daemon must exit cleanly.
        drop(clients);
        fs::remove_dir_all(&sock_dir).expect("remove socket dir");
        let exited_marker = state_dir.join("exited");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !exited_marker.exists() {
            assert!(
                Instant::now() < deadline,
                "shared daemon did not exit cleanly after socket dir removal"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn shared_socket_falls_back_to_stdio_when_socket_dir_is_unusable() {
        let folder = Folder::new();
        let bin = folder.0.join("mock");
        install(
            &bin,
            &format!(
                r#"#!/bin/sh
set -eu
for arg in "$@"; do
    case "$arg" in
      --socket|--socket=*) exit 1 ;;
    esac
done
while IFS=':,' read -r key id field method params; do
    case "$method" in
      '"ping"') printf '{{"id":%s,"result":{{"ok":true,"version":"{ver}","protocol":2,"mode":"stdio"}}}}\n' "$id" ;;
      '"search"') printf '{{"id":%s,"result":{{"text":"stdio-fallback","referenced_paths":[],"provenance":{{"version":1,"complete":true,"blocks":[{{"start":0,"end":14}}]}}}},"error":null}}\n' "$id" ;;
      '"shutdown"')
        printf '{{"id":%s,"result":{{"ok":true}},"error":null}}\n' "$id"
        exit 0 ;;
      *) exit 1 ;;
    esac
done
"#,
                ver = env!("CARGO_PKG_VERSION"),
            ),
        );

        // Case 1: socket daemon rejects unusable directory -> transparent stdio fallback.
        let bad_dir = folder.0.join("world");
        fs::create_dir(&bad_dir).unwrap();
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let bad_sock = bad_dir.join("v1.sock");
        let bin1 = bin.clone();
        let client1 = CodeSearchClient::new_with_socket(
            move || Some(bin1.clone()),
            ClientConfig::default(),
            SpawnLimits::default(),
            Some(bad_sock),
        );
        let reply1 = client1
            .search(&search_request("fallback"), &|| false)
            .unwrap();
        assert_eq!(reply1.text, "stdio-fallback");
        client1.shutdown();

        // Case 2: overlong (>100 bytes) socket path -> immediate stdio fallback.
        let overlong = PathBuf::from(format!("/{}/v1.sock", "x".repeat(MAX_SOCKET_PATH_BYTES)));
        let bin2 = bin.clone();
        let client2 = CodeSearchClient::new_with_socket(
            move || Some(bin2.clone()),
            ClientConfig::default(),
            SpawnLimits::default(),
            Some(overlong),
        );
        let reply2 = client2.search(&search_request("long"), &|| false).unwrap();
        assert_eq!(reply2.text, "stdio-fallback");
        client2.shutdown();

        // Case 3: running daemon with mismatched version -> refuses reuse and falls back to stdio.
        let sock_dir = folder.0.join("mv");
        fs::create_dir(&sock_dir).unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mismatch_sock = sock_dir.join("v1.sock");
        let valid_token = "a".repeat(64);
        write_test_token(&mismatch_sock, &valid_token);
        let listener = UnixListener::bind(&mismatch_sock).unwrap();
        fs::set_permissions(&mismatch_sock, fs::Permissions::from_mode(0o600)).unwrap();
        let server_token = valid_token.clone();
        let server_thread = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let mut writer = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).is_ok()
                    && let Ok(req) = serde_json::from_str::<Value>(&line)
                {
                    let id = req["id"].as_u64().unwrap_or(0);
                    let reply = json!({
                        "id": id,
                        "result": {
                            "ok": true,
                            "version": "0.0.1-mismatch",
                            "protocol": 2,
                            "token": server_token,
                        },
                        "error": null,
                    });
                    let _ = writeln!(writer, "{reply}");
                }
            }
        });
        let bin3 = bin.clone();
        let client3 = CodeSearchClient::new_with_socket(
            move || Some(bin3.clone()),
            ClientConfig::default(),
            SpawnLimits::default(),
            Some(mismatch_sock),
        );
        let reply3 = client3
            .search(&search_request("mismatch"), &|| false)
            .unwrap();
        assert_eq!(reply3.text, "stdio-fallback");
        client3.shutdown();
        server_thread.join().unwrap();

        // Case 4: running daemon with mismatched session token -> refuses reuse, never sends
        // search RPC to the socket, and falls back to stdio.
        let tok_dir = folder.0.join("tm");
        fs::create_dir(&tok_dir).unwrap();
        fs::set_permissions(&tok_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let tok_sock = tok_dir.join("v1.sock");
        write_test_token(&tok_sock, &"b".repeat(64));
        let tok_listener = UnixListener::bind(&tok_sock).unwrap();
        fs::set_permissions(&tok_sock, fs::Permissions::from_mode(0o600)).unwrap();
        let saw_non_ping = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_non_ping_srv = saw_non_ping.clone();
        let tok_thread = thread::spawn(move || {
            if let Ok((stream, _)) = tok_listener.accept() {
                let mut writer = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if let Ok(req) = serde_json::from_str::<Value>(&line) {
                        if req["method"].as_str() != Some("ping") {
                            saw_non_ping_srv.store(true, Ordering::Relaxed);
                        }
                        let id = req["id"].as_u64().unwrap_or(0);
                        let reply = json!({
                            "id": id,
                            "result": {
                                "ok": true,
                                "version": env!("CARGO_PKG_VERSION"),
                                "protocol": PROTOCOL_VERSION,
                                "token": "c".repeat(64),
                            },
                            "error": null,
                        });
                        let _ = writeln!(writer, "{reply}");
                    }
                    line.clear();
                }
            }
        });
        let bin4 = bin.clone();
        let client4 = CodeSearchClient::new_with_socket(
            move || Some(bin4.clone()),
            ClientConfig::default(),
            SpawnLimits::default(),
            Some(tok_sock),
        );
        let reply4 = client4
            .search(&search_request("token-check"), &|| false)
            .unwrap();
        assert_eq!(reply4.text, "stdio-fallback");
        client4.shutdown();
        tok_thread.join().unwrap();
        assert!(
            !saw_non_ping.load(Ordering::Relaxed),
            "client must never send search RPCs after token mismatch"
        );

        // Case 5: world-writable (0o666) socket inode inside a 0o700 dir -> refused before connect.
        let perm_dir = folder.0.join("pm");
        fs::create_dir(&perm_dir).unwrap();
        fs::set_permissions(&perm_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let perm_sock = perm_dir.join("v1.sock");
        write_test_token(&perm_sock, &"d".repeat(64));
        let _perm_listener = UnixListener::bind(&perm_sock).unwrap();
        fs::set_permissions(&perm_sock, fs::Permissions::from_mode(0o666)).unwrap();
        let bin5 = bin.clone();
        let client5 = CodeSearchClient::new_with_socket(
            move || Some(bin5.clone()),
            ClientConfig::default(),
            SpawnLimits::default(),
            Some(perm_sock),
        );
        let reply5 = client5
            .search(&search_request("bad-sock-mode"), &|| false)
            .unwrap();
        assert_eq!(reply5.text, "stdio-fallback");
        client5.shutdown();

        // Case 6: wedged/silent listener (accepts or holds socket without replying to ping) ->
        // bounded by ping_timeout, falls back to stdio, and shutdown completes promptly.
        let hang_dir = folder.0.join("hg");
        fs::create_dir(&hang_dir).unwrap();
        fs::set_permissions(&hang_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let hang_sock = hang_dir.join("v1.sock");
        write_test_token(&hang_sock, &"e".repeat(64));
        let hang_listener = UnixListener::bind(&hang_sock).unwrap();
        fs::set_permissions(&hang_sock, fs::Permissions::from_mode(0o600)).unwrap();
        let (stop_tx, stop_rx) = mpsc::channel();
        let hang_thread = thread::spawn(move || {
            let _accepted = hang_listener.accept();
            let _ = stop_rx.recv_timeout(Duration::from_secs(5));
        });
        let fast_cfg = ClientConfig {
            ping_timeout: Duration::from_millis(200),
            ..ClientConfig::default()
        };
        let start = Instant::now();
        let bin6 = bin.clone();
        let client6 = CodeSearchClient::new_with_socket(
            move || Some(bin6.clone()),
            fast_cfg.clone(),
            SpawnLimits::default(),
            Some(hang_sock),
        );
        let reply6 = client6
            .search(&search_request("wedged-ping"), &|| false)
            .unwrap();
        assert_eq!(reply6.text, "stdio-fallback");
        client6.shutdown();
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "wedged socket fallback took too long: {:?}",
            start.elapsed()
        );
        let _ = stop_tx.send(());
        hang_thread.join().unwrap();

        // Case 7: slow-drip peer sending 1 byte every 50ms must not extend a 200ms ping_timeout.
        let drip_dir = folder.0.join("dr");
        fs::create_dir(&drip_dir).unwrap();
        fs::set_permissions(&drip_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let drip_sock = drip_dir.join("v1.sock");
        let drip_token = "f".repeat(64);
        write_test_token(&drip_sock, &drip_token);
        let drip_listener = UnixListener::bind(&drip_sock).unwrap();
        fs::set_permissions(&drip_sock, fs::Permissions::from_mode(0o600)).unwrap();
        let drip_thread = thread::spawn(move || {
            if let Ok((mut stream, _)) = drip_listener.accept() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                // Drip 1 byte every 50ms (>3s total if allowed to finish).
                let payload = format!(
                    "{{\"id\":1,\"result\":{{\"ok\":true,\"version\":\"{}\",\"protocol\":2,\"token\":\"{}\"}}}}\n",
                    env!("CARGO_PKG_VERSION"),
                    drip_token
                );
                for byte in payload.as_bytes() {
                    if stream.write_all(&[*byte]).is_err() {
                        break;
                    }
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(50));
                }
            }
        });
        let drip_start = Instant::now();
        let client7 = CodeSearchClient::new_with_socket(
            move || Some(bin.clone()),
            fast_cfg,
            SpawnLimits::default(),
            Some(drip_sock),
        );
        let reply7 = client7
            .search(&search_request("slow-drip"), &|| false)
            .unwrap();
        assert_eq!(reply7.text, "stdio-fallback");
        let drip_elapsed = drip_start.elapsed();
        client7.shutdown();
        assert!(
            drip_elapsed < Duration::from_millis(1200),
            "slow-drip peer extended ping_timeout: {drip_elapsed:?}"
        );
        drip_thread.join().unwrap();
    }
}
