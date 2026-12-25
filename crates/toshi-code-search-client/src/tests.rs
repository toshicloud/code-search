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

#[cfg(unix)]
mod unix {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "code-search-client-{}-{}",
                std::process::id(),
                next_id()
            ));
            fs::create_dir(&dir).unwrap();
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
}
