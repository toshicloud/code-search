//! The read policy and the provenance of answers, asked of the real `serve` process over its wire: only that process
//! pre-warms, and only it sees a home folder a test may choose.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("toshi-cs-policy-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Server {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
}

impl Server {
    fn start(home: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_toshi-code-search"))
            .args(["serve", "--idle-secs", "60"])
            .env("HOME", home)
            .env("XDG_CACHE_HOME", home.join("cache"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            stdin: child.stdin.take().unwrap(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
            next: 0,
        }
    }

    fn ask(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let frame = json!({"id": self.next, "method": method, "params": params});
        writeln!(self.stdin, "{frame}").unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], self.next, "{reply}");
        assert!(reply["error"].is_null(), "{reply}");
        reply["result"].clone()
    }

    fn search(&mut self, cwd: &Path, query: &str, session: &str, sandbox: Value) -> Value {
        self.ask(
            "search",
            json!({"args": {"query": query}, "cwd": cwd, "session_id": session, "sandbox": sandbox}),
        )
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// How many manifests of whole walks the server has left in its cache.
fn manifests(home: &Path) -> usize {
    fn count(dir: &Path) -> usize {
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        entries
            .flatten()
            .map(|entry| {
                let path = entry.path();
                if path.is_dir() {
                    count(&path)
                } else {
                    usize::from(path.to_string_lossy().contains("manifest"))
                }
            })
            .sum()
    }
    count(&home.join("cache"))
}

fn project(home: &Path) -> PathBuf {
    let repo = home.join("proj");
    fs::create_dir_all(repo.join("private")).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join("open.rs"), "pub fn wire_needle() {}\n").unwrap();
    fs::write(
        repo.join("private/key.rs"),
        "pub fn wire_needle() { hidden() }\n",
    )
    .unwrap();
    fs::write(repo.join("foo.env"), "wire_needle=1\n").unwrap();
    repo
}

#[test]
fn a_prewarm_without_a_policy_walks_nothing_and_one_with_it_serves_only_that_policy() {
    let home = Folder::new("prewarm");
    let repo = project(&home.0);
    let mut server = Server::start(&home.0);

    let skipped = server.ask("prewarm", json!({"cwd": repo}));
    assert_eq!(skipped, json!({"ok": true, "skipped": "no_policy"}));
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(manifests(&home.0), 0, "nothing was walked");

    let strict = json!({"read_denies": ["~/proj/private/**"], "read_exceptions": []});
    let loose = json!({"read_denies": [], "read_exceptions": []});
    let warmed = server.ask("prewarm", json!({"cwd": repo, "sandbox": loose}));
    assert_eq!(warmed, json!({"ok": true}));
    let deadline = Instant::now() + Duration::from_secs(20);
    while manifests(&home.0) == 0 {
        assert!(
            Instant::now() < deadline,
            "the scoped walk leaves a manifest"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // The loose index is warm; the strict session never sees what it holds, cold or warm.
    let open = server.search(&repo, "wire_needle", "a", loose);
    assert!(
        open["text"].as_str().unwrap().contains("private/key.rs"),
        "{open}"
    );
    for _ in 0..2 {
        let held = server.search(&repo, "wire_needle", "b", strict.clone());
        assert!(held["text"].as_str().unwrap().contains("open.rs"), "{held}");
        assert!(!held.to_string().contains("private"), "{held}");
    }
    for reply in [
        &open,
        &server.search(&repo, "wire_needle", "c", Value::Null),
    ] {
        assert!(!reply.to_string().contains("foo.env"), "{reply}");
    }
}

#[test]
fn a_reply_carries_provenance_that_covers_its_text_and_is_its_authority_list() {
    let home = Folder::new("provenance");
    let repo = project(&home.0);
    let mut server = Server::start(&home.0);
    let reply = server.search(
        &repo,
        "wire_needle",
        "a",
        json!({"read_denies": ["private/**"], "read_exceptions": []}),
    );
    assert_eq!(reply["provenance"]["version"], 1);
    assert_eq!(reply["provenance"]["complete"], true);
    let blocks = reply["provenance"]["blocks"].as_array().unwrap();
    let mut at = 0;
    for block in blocks {
        assert_eq!(block["start"], at);
        at = block["end"].as_u64().unwrap();
    }
    assert_eq!(at as usize, reply["text"].as_str().unwrap().len());
    assert_eq!(reply["referenced_paths"], json!(["open.rs"]));
    assert_eq!(
        reply["hits"][0],
        json!({"path": "open.rs", "symbol": "wire_needle", "line": 0, "column": 7})
    );
    // An error names no file, and its provenance still covers its text.
    fs::write(repo.join(".gitignore"), "").unwrap();
    let refused = server.search(
        &repo,
        "wire_needle",
        "b",
        json!({"read_denies": [".gitignore"], "read_exceptions": []}),
    );
    assert_eq!(refused["is_error"], true, "{refused}");
    assert_eq!(refused["referenced_paths"], json!([]));
    assert_eq!(refused["provenance"]["complete"], true);
}
