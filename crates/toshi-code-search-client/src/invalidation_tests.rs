//! Regression tests proving `CodeSearchClient::invalidate` delivers in FIFO order
//! without silently dropping under queue saturation and tears down dead server writers.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::*;

#[cfg(unix)]
struct TempDir(PathBuf);

#[cfg(unix)]
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "code-search-client-inv-{}-{}",
            std::process::id(),
            next_id()
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

#[cfg(unix)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn invalidate_blocks_when_supervisor_queue_is_full_and_preserves_fifo() {
    let (dispatch, rx) = mpsc::sync_channel(QUEUE_SIZE);
    let dispatch = Arc::new(dispatch);
    for i in 0..QUEUE_SIZE {
        dispatch
            .try_send(Action::Prewarm(
                frame(i as u64, "prewarm", json!({"cwd": "p"})).unwrap(),
            ))
            .unwrap();
    }
    let join = thread::spawn(|| {});
    let client = Arc::new(CodeSearchClient {
        supervisor: Mutex::new(Some(Supervisor {
            dispatch: dispatch.clone(),
            join,
        })),
        resolve: Arc::new(|| None),
        config: Arc::new(ClientConfig::default()),
        limits: SpawnLimits::default(),
        socket_path: None,
    });
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let caller_client = client.clone();
    let caller = thread::spawn(move || {
        started_tx.send(()).unwrap();
        caller_client.invalidate("project", &["a.rs".into()]);
        done_tx.send(()).unwrap();
    });
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        done_rx.recv_timeout(Duration::from_millis(80)).is_err(),
        "invalidate must wait for queue space instead of dropping"
    );

    for _ in 0..QUEUE_SIZE {
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Action::Prewarm(_)
        ));
    }

    done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    caller.join().unwrap();

    // Subsequent search must follow the queued invalidation in strict FIFO order.
    let (reply_tx, _reply_rx) = mpsc::channel();
    dispatch
        .send(Action::Search(
            999,
            frame(999, "search", json!({"query": "after"})).unwrap(),
            reply_tx,
        ))
        .unwrap();

    match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
        Action::Invalidate(bytes) => {
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.contains("\"invalidate\""), "{text}");
            assert!(text.contains("a.rs"), "{text}");
        }
        _ => panic!("expected Action::Invalidate before Action::Search"),
    }
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        Action::Search(999, _, _)
    ));
    client.forget(&dispatch);
}

#[test]
fn disconnected_invalidate_forgets_dead_supervisor() {
    let (dispatch, rx) = mpsc::sync_channel(1);
    drop(rx);
    let dispatch = Arc::new(dispatch);
    let join = thread::spawn(|| {});
    let client = CodeSearchClient {
        supervisor: Mutex::new(Some(Supervisor { dispatch, join })),
        resolve: Arc::new(|| None),
        config: Arc::new(ClientConfig::default()),
        limits: SpawnLimits::default(),
        socket_path: None,
    };
    client.invalidate("project", &["a.rs".into()]);
    assert!(client.supervisor.lock().unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn supervise_delivers_invalidate_before_search_across_saturated_writer_queue() {
    let dir = TempDir::new();
    let bin = dir.0.join("mock");
    let script = r#"#!/bin/sh
set -eu
while IFS=':,' read -r key id field method params; do
    case "$method" in
      '"ping"')
        printf '{"id":%s,"result":{"ok":true,"version":"0.2.1","protocol":2}}\n' "$id"
        : > "$0.pinged"
        while [ ! -f "$0.go" ]; do sleep 0.01; done
        ;;
      '"invalidate"')
        echo "invalidate" >> "$0.log"
        ;;
      '"search"')
        echo "search" >> "$0.log"
        printf '{"id":%s,"result":{"text":"ok","referenced_paths":[],"provenance":{"version":1,"complete":true,"blocks":[{"start":0,"end":2}]}},"error":null}\n' "$id"
        ;;
      '"shutdown"')
        printf '{"id":%s,"result":{"ok":true},"error":null}\n' "$id"
        exit 0
        ;;
    esac
done
"#;
    fs::write(&bin, script).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();

    let bin_path = bin.clone();
    let client = CodeSearchClient::new(move || Some(bin_path.clone()));
    let dispatch = client.start(&mut lock(&client.supervisor)).unwrap();
    let (first_tx, _first_rx) = mpsc::channel();
    dispatch
        .send(Action::Search(
            100,
            frame(100, "search", json!({"query": "first"})).unwrap(),
            first_tx,
        ))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !dir.0.join("mock.pinged").exists() {
        assert!(Instant::now() < deadline, "mock server never answered ping");
        thread::sleep(Duration::from_millis(10));
    }
    // Fill the writer queue with prewarms, then send invalidate and a trailing search.
    let caller_client = Arc::new(client);
    let inv_client = caller_client.clone();
    let inv_dispatch = dispatch.clone();
    let feeder = thread::spawn(move || {
        for i in 0..QUEUE_SIZE {
            inv_dispatch
                .send(Action::Prewarm(
                    frame(200 + i as u64, "prewarm", json!({"cwd": "p"})).unwrap(),
                ))
                .unwrap();
        }
        inv_client.invalidate("p", &["mutated.rs".into()]);
        let (done_tx, done_rx) = mpsc::channel();
        inv_dispatch
            .send(Action::Search(
                300,
                frame(300, "search", json!({"query": "after"})).unwrap(),
                done_tx,
            ))
            .unwrap();
        done_rx
    });
    thread::sleep(Duration::from_millis(50));
    fs::write(dir.0.join("mock.go"), b"go").unwrap();
    let done_rx = feeder.join().unwrap();
    let reply = done_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap();
    assert_eq!(reply.id, 300);
    caller_client.shutdown();

    let log = fs::read_to_string(dir.0.join("mock.log")).unwrap();
    let methods: Vec<_> = log.lines().collect();
    let inv_pos = methods
        .iter()
        .position(|m| *m == "invalidate")
        .expect("invalidate delivered");
    let last_search_pos = methods
        .iter()
        .rposition(|m| *m == "search")
        .expect("search delivered");
    assert!(
        inv_pos < last_search_pos,
        "expected invalidate before trailing search: {methods:?}"
    );
}

#[cfg(unix)]
#[test]
fn dead_writer_on_invalidate_tears_down_child() {
    let (writer_tx, writer_rx) = mpsc::sync_channel(1);
    drop(writer_rx);
    let config = Arc::new(ClientConfig::default());
    let dead_child = Connection::test_with_writer(writer_tx, config.clone());
    let (pending_tx, pending_rx) = mpsc::channel();
    lock(&dead_child.pending).insert(42, pending_tx);
    let (disp, actions) = mpsc::sync_channel(4);
    let disp = Arc::new(disp);
    let mut current = Some(dead_child);
    let inv_bytes = frame(43, "invalidate", json!({"root": "p", "paths": ["x.rs"]})).unwrap();
    disp.send(Action::Invalidate(inv_bytes)).unwrap();
    disp.send(Action::Shutdown).unwrap();
    supervise_on(
        actions,
        disp,
        Arc::new(|| None),
        &config,
        SpawnLimits::default(),
        &mut current,
    );
    assert!(
        current.is_none(),
        "dead writer on invalidate must tear down child"
    );
    assert!(
        pending_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .is_err()
    );
}
