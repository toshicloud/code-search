//! What a policy keeps from a search is as if it were not there, before anything is read and whatever ran before.

use super::correctness_tests::{TempRepo, run_search};
use super::*;
use crate::disk::freshness::DiskFreshnessStore;
use crate::protocol::SandboxReadPolicyWire;
use std::os::unix::fs::symlink;

fn deny(entries: &[&str]) -> Option<SandboxReadPolicyWire> {
    Some(SandboxReadPolicyWire {
        read_denies: entries.iter().map(|entry| (*entry).to_owned()).collect(),
        read_exceptions: vec![],
    })
}

struct Host {
    cache: CodeSearchCache,
    freshness: DiskFreshnessStore,
}

impl Host {
    fn new() -> Self {
        Self {
            cache: new_server_cache(),
            freshness: DiskFreshnessStore::default(),
        }
    }

    fn ask(&self, at: &Path, args: Value, sandbox: Option<SandboxReadPolicyWire>) -> SearchResult {
        run_search(&self.cache, &self.freshness, at, args, sandbox)
    }
}

#[test]
fn dotenv_files_are_denied_cold_and_warm_and_only_templates_are_read() {
    let _pool = disk::shared_pool_test_lock();
    let repo = TempRepo::new("env");
    repo.write("src/lib.rs", "pub fn env_probe() {}\n");
    let templates = [
        ".env.example",
        ".env.sample",
        ".env.template",
        "foo.env.example",
    ];
    for name in templates {
        repo.write(name, "env_probe=placeholder\n");
    }
    let secret = "env_probe=hunter2\n";
    for name in ["foo.env", ".env.dist", ".env.defaults"] {
        repo.write(name, secret);
    }
    for sandbox in [None, deny(&[])] {
        let host = Host::new();
        for round in ["cold", "warm"] {
            let found = host.ask(
                repo.path(),
                json!({"query": "env_probe", "mode": "search", "limit": 25}),
                sandbox.clone(),
            );
            assert!(!found.text.contains("hunter2"), "{round}: {}", found.text);
            assert_eq!(
                found.referenced_paths,
                [
                    ".env.example",
                    ".env.sample",
                    ".env.template",
                    "foo.env.example",
                    "src/lib.rs"
                ],
                "{round}: {}",
                found.text
            );
            // Made after the index was: the freshness sync meets these.
            repo.write("foo.env.local", secret);
            repo.write(".env.schema", secret);
        }
    }
}

#[test]
fn a_rooted_deny_holds_under_every_name_of_the_file_it_covers() {
    let _pool = disk::shared_pool_test_lock();
    let repo = TempRepo::new("alias");
    repo.write("w/open.rs", "pub fn alias_probe() {}\n");
    repo.write("w/private/key.rs", "pub fn alias_probe() { hidden() }\n");
    repo.write(
        "home/.aws/credentials.rs",
        "pub fn alias_probe() { aws() }\n",
    );
    let workspace = repo.path().join("w");
    // An alias of the denied folder outside, links to denied files inside, and an alias of the workspace itself.
    symlink(workspace.join("private"), repo.path().join("vault")).unwrap();
    symlink(
        repo.path().join("home/.aws/credentials.rs"),
        workspace.join("aws.rs"),
    )
    .unwrap();
    symlink(workspace.join("private/key.rs"), workspace.join("copy.rs")).unwrap();
    symlink(&workspace, repo.path().join("linked")).unwrap();
    let at = |rel: &str| repo.path().join(rel).to_str().unwrap().to_owned();
    for denied in [
        at("vault/**"),
        at("w/private/**"),
        at("linked/private"),
        "private/".to_owned(),
        "**/private/**".to_owned(),
    ] {
        let sandbox = deny(&[&denied, &at("home/.aws/**")]);
        let host = Host::new();
        for cwd in [&workspace, &repo.path().join("linked")] {
            for round in ["cold", "warm"] {
                let found = host.ask(cwd, json!({"query": "alias_probe"}), sandbox.clone());
                assert_eq!(
                    found.referenced_paths,
                    ["open.rs"],
                    "{denied} {round}: {found:?}"
                );
                assert!(!found.text.contains("hidden") && !found.text.contains("aws"));
            }
        }
        let direct = host.ask(
            &workspace,
            json!({"query": "private/key.rs", "mode": "trace"}),
            sandbox,
        );
        assert!(!direct.text.contains("hidden"), "{denied}: {direct:?}");
        assert!(
            !direct
                .referenced_paths
                .iter()
                .any(|path| path.contains("private"))
        );
    }
}

#[test]
fn an_entry_that_needs_a_home_is_resolved_or_the_request_refused() {
    let real = std::env::temp_dir().canonicalize().unwrap();
    let wire = deny(&["~/.aws/**"]).unwrap();
    let anchored = effective_policy(&wire, real.to_str().unwrap(), &real);
    if let Some(home) = std::env::var("HOME")
        .ok()
        .filter(|home| home.starts_with('/'))
    {
        let policy = anchored.expect("a home folder");
        let denied = format!("{home}/.aws/credentials");
        assert!(sandbox_fs::check_read(Some(&policy), &denied).is_err());
        // Anchoring what is anchored changes nothing, so a pre-warm and a search agree on its partition.
        let again = SandboxReadPolicyWire {
            read_denies: policy.read_denies.clone(),
            read_exceptions: policy.read_exceptions.clone(),
        };
        assert_eq!(
            effective_policy(&again, real.to_str().unwrap(), &real).unwrap(),
            policy
        );
    } else {
        assert!(anchored.is_err());
    }
}

#[test]
fn sessions_under_different_policies_never_share_an_index_in_either_order() {
    let _pool = disk::shared_pool_test_lock();
    let repo = TempRepo::new("partition");
    repo.write("open.rs", "pub fn partition_probe() {}\n");
    repo.write("private/key.rs", "pub fn partition_probe() { hidden() }\n");
    let host = Host::new();
    let ask = |sandbox| host.ask(repo.path(), json!({"query": "partition_probe"}), sandbox);
    let (loose, strict) = (deny(&[]), deny(&["private/**"]));
    for _ in 0..2 {
        assert_eq!(
            ask(loose.clone()).referenced_paths,
            ["open.rs", "private/key.rs"]
        );
        let held = ask(strict.clone());
        assert_eq!(held.referenced_paths, ["open.rs"], "{held:?}");
        assert!(!format!("{held:?}").contains("private"));
    }
    let shared = disk::existing_shared_code_searches(repo.path());
    let holding: Vec<bool> = shared
        .iter()
        .map(|index| index.read().unwrap().has_file("private/key.rs"))
        .collect();
    assert_eq!(shared.len(), 2, "one index for each policy");
    assert_eq!(
        holding.iter().filter(|held| **held).count(),
        1,
        "never read into the strict one"
    );

    // No policy is not leave to share: its walk makes no third shared index and joins neither.
    ask(None);
    assert_eq!(disk::existing_shared_code_searches(repo.path()).len(), 2);
}

#[test]
fn a_prewarm_request_without_a_policy_queues_nothing() {
    let server = Server::new(ServeMode::Stdio, MAX_PENDING_SEARCHES, None);
    let sink = ReplySink::new(io::sink());
    let ask = |params| {
        let request = Request {
            id: 1,
            method: "prewarm".into(),
            params,
        };
        server
            .dispatch(STDIO_CONN_ID, &sink, request)
            .unwrap()
            .unwrap()
            .result
    };
    assert_eq!(
        ask(json!({"cwd": "/w"})),
        json!({"ok": true, "skipped": "no_policy"})
    );
    assert_eq!(
        ask(json!({"cwd": "/w", "sandbox": {"read_denies": []}})),
        json!({"ok": true})
    );
}

/// A repository whose history, diff and calls all touch `aprivate/`, or one where that folder never was.
fn twin(label: &str, present: bool) -> TempRepo {
    let repo = TempRepo::new(label);
    let body = |n: usize| format!("pub fn target() -> usize {{\n    {n}\n}}\n");
    let user = |n: usize| {
        format!("use crate::target;\npub fn user() -> usize {{\n    target() + {n}\n}}\n")
    };
    let hidden = |n: usize| {
        let mut text = user(n).replace("user", "hidden_user");
        for i in 0..40_000 {
            text.push_str(&format!("// target filler {n} {i} {}\n", "x".repeat(24)));
        }
        text
    };
    for n in 0..4 {
        repo.write("lib.rs", &body(n));
        repo.write("user.rs", &user(n));
        if n > 1 {
            repo.write("other.rs", &format!("pub fn other() {{ {n}; }}\n"));
        }
        if present {
            repo.write("aprivate/hidden.rs", &hidden(n));
            // Small enough to be indexed where it may be read.
            repo.write(
                "aprivate/caller.rs",
                &user(n)
                    .replace("user()", "hidden_user()")
                    .replace("target() +", "user() + target() +"),
            );
            for i in 0..45 {
                repo.write(&format!("aprivate/bulk{i}.rs"), &format!("// {n}\n"));
            }
            repo.write(".gitattributes", "*.rs -diff\n");
        }
        if n == 0 {
            repo.init_git();
        } else {
            repo.git(&["add", "."]);
            repo.git(&["commit", "-q", "-m", "change"]);
        }
    }
    repo.write("lib.rs", "pub fn renamed() -> usize {\n    9\n}\n");
    if present {
        repo.write("aprivate/hidden.rs", &hidden(9));
    }
    repo
}

#[test]
fn a_denied_file_leaves_every_answer_as_it_is_where_the_file_never_was() {
    let _pool = disk::shared_pool_test_lock();
    let (denied, absent) = (twin("denied", true), twin("absent", false));
    let sandbox = deny(&["aprivate/**", ".gitattributes"]);
    let asks = [
        json!({"query": "target", "mode": "search"}),
        json!({"query": "target usize filler", "mode": "search", "limit": 25}),
        json!({"query": "target"}),
        json!({"query": "user", "mode": "trace"}),
        json!({"query": "user", "mode": "trace", "depth": 3}),
        json!({"query": "lib.rs", "mode": "trace"}),
        json!({"query": "aprivate/hidden.rs", "mode": "trace"}),
        json!({"query": "hidden_user", "mode": "trace"}),
        json!({"query": "", "mode": "atlas"}),
        json!({"query": "", "mode": "skeleton", "glob": "**/*.rs"}),
        json!({"query": "", "diff": "working"}),
        json!({"query": "", "diff": "HEAD~2"}),
        json!({"query": "", "diff": "HEAD~3..HEAD", "mode": "skeleton"}),
    ];
    let (here, there) = (Host::new(), Host::new());
    for round in ["cold", "warm"] {
        for ask in &asks {
            let with = here.ask(denied.path(), ask.clone(), sandbox.clone());
            let without = there.ask(absent.path(), ask.clone(), sandbox.clone());
            assert_eq!(
                serde_json::to_value(&with).unwrap(),
                serde_json::to_value(&without).unwrap(),
                "{round} {ask}\n--- denied\n{}\n--- absent\n{}",
                with.text,
                without.text
            );
        }
    }
    // Neither side is trivially quiet: the diff and the history do say something, and the file does weigh in where it
    // may be read.
    let diff = here.ask(
        denied.path(),
        json!({"query": "", "diff": "working"}),
        sandbox.clone(),
    );
    assert!(
        diff.text.contains("target") && diff.text.contains("lib.rs"),
        "{}",
        diff.text
    );
    let traced = here.ask(
        denied.path(),
        json!({"query": "lib.rs", "mode": "trace"}),
        sandbox,
    );
    assert!(
        traced.text.contains("also changed with: user.rs"),
        "{}",
        traced.text
    );
    let open = here.ask(
        denied.path(),
        json!({"query": "user", "mode": "trace"}),
        deny(&[]),
    );
    assert!(open.text.contains("aprivate/caller.rs"), "{}", open.text);
    let open = here.ask(
        denied.path(),
        json!({"query": "", "diff": "working"}),
        deny(&[]),
    );
    assert_ne!(
        open.text, diff.text,
        "read, the attributes and the large file do shape the diff"
    );
}

#[test]
fn a_policy_that_may_hide_a_caller_never_certifies_completeness() {
    let _pool = disk::shared_pool_test_lock();
    let (denied, absent) = (TempRepo::new("cc-denied"), TempRepo::new("cc-absent"));
    for repo in [&denied, &absent] {
        repo.write("lib.rs", "pub fn lonely() {}\n");
    }
    denied.write("private/caller.rs", "pub fn calls() { lonely() }\n");
    denied.write("private.key/caller.rs", "pub fn calls() { lonely() }\n");
    let ask = |repo: &TempRepo, sandbox| {
        Host::new()
            .ask(
                repo.path(),
                json!({"query": "lonely", "mode": "trace"}),
                sandbox,
            )
            .text
    };
    // A secret file's name may be a folder's, with sources in it.
    for denies in [
        &["private/**", "private.key/**"][..],
        &["private/**", "private.key"],
        &["private.key"],
        &["**/*.key"],
    ] {
        let hidden = ask(&denied, deny(denies));
        assert!(hidden.contains("caller_check: partial"), "{hidden}");
        if denies.len() == 2 {
            assert_eq!(
                hidden,
                ask(&absent, deny(denies)),
                "no oracle for the hidden file"
            );
        }
    }
    // A deny that can reach nothing here voids no proof.
    let proven = ask(&absent, deny(&["/elsewhere/**"]));
    assert!(proven.contains("caller_check: complete"), "{proven}");
}

/// Five definitions with callers and tests in files of their own, far more than one answer may name.
fn crowded() -> (TempRepo, Vec<String>) {
    let repo = TempRepo::new("crowd");
    let mut files = Vec::new();
    let mut add = |rel: String, text: String| {
        repo.write(&rel, &text);
        files.push(rel);
    };
    for d in 0..5 {
        add(
            format!("src/def_{d}.rs"),
            format!("pub fn crowd_{d}() -> usize {{\n    {d}\n}}\n"),
        );
        for c in 0..20 {
            add(
                format!("src/call_{d}_{c:02}.rs"),
                format!(
                    "use crate::def_{d}::crowd_{d};\npub fn caller_{d}_{c}() -> usize {{\n    crowd_{d}()\n}}\n"
                ),
            );
        }
        for t in 0..10 {
            add(
                format!("tests/test_{d}_{t:02}.rs"),
                format!(
                    "use lib::def_{d}::crowd_{d};\n#[test]\nfn checks_{d}_{t}() {{\n    crowd_{d}();\n}}\n"
                ),
            );
        }
    }
    repo.init_git();
    for d in 0..5 {
        repo.write(&format!("src/def_{d}.rs"), "pub fn replaced() {}\n");
    }
    (repo, files)
}

#[test]
fn an_answer_over_budget_drops_whole_blocks_and_never_a_path_it_still_names() {
    let _pool = disk::shared_pool_test_lock();
    let (repo, files) = crowded();
    let host = Host::new();
    let mut clipped_by_paths = false;
    let asks = [
        json!({"query": "crowd_0 crowd_1 crowd_2 crowd_3 crowd_4", "mode": "trace"}),
        json!({"query": "caller_0_1", "to": "crowd_0", "mode": "trace"}),
        json!({"query": "crowd usize caller", "mode": "search", "limit": 25}),
        json!({"query": "src/def_0.rs", "mode": "trace"}),
        json!({"query": "caller_1_1 caller_2_2"}),
        json!({"query": "", "mode": "atlas"}),
        json!({"query": "", "mode": "skeleton", "glob": "src/**", "limit": 25}),
        json!({"query": "src/call_0_01.rs:3", "mode": "slice"}),
        json!({"query": "", "diff": "working"}),
        json!({"query": "thread 'main' panicked at src/call_0_01.rs:3:5:\nboom\n  at src/call_1_01.rs:3:5"}),
    ];
    // The working tree replaced the definitions; ask of the committed ones too.
    for restored in [false, true] {
        if restored {
            repo.git(&["checkout", "-q", "."]);
        }
        for ask in &asks {
            for cap in [None, Some(256), Some(300), Some(1024), Some(4096)] {
                let mut args = ask.clone();
                if let Some(cap) = cap {
                    args["max_bytes"] = json!(cap);
                }
                let reply = host.ask(repo.path(), args, deny(&[]));
                let label = format!("{ask} {cap:?}: {}", reply.text);
                assert!(!reply.is_error, "{label}");
                assert!(reply.referenced_paths.len() <= 64, "{label}");
                assert!(cap.is_none_or(|cap| reply.text.len() <= cap), "{label}");
                let mut at = 0;
                for block in &reply.provenance.blocks {
                    assert_eq!(block.start, at, "{label}");
                    at = block.end;
                    let named: BTreeSet<&String> =
                        [&block.primary, &block.via, &block.evidence, &block.metadata]
                            .into_iter()
                            .flatten()
                            .collect();
                    let text = &reply.text[block.start..block.end];
                    for file in files.iter().filter(|file| text.contains(file.as_str())) {
                        assert!(named.contains(file), "{file} unproven in block of {label}");
                        assert!(reply.referenced_paths.contains(file), "{file}: {label}");
                    }
                }
                assert_eq!(at, reply.text.len(), "{label}");
                assert!(reply.provenance.complete);
                // Each definition header that is shown is shown whole.
                for line in reply
                    .text
                    .lines()
                    .filter(|line| line.starts_with("src/def_"))
                {
                    assert!(line.contains(".rs"), "cut header {line:?} in {label}");
                }
                if cap.is_none() && reply.truncated && reply.referenced_paths.len() > 32 {
                    clipped_by_paths = true;
                }
            }
        }
    }
    assert!(clipped_by_paths, "some answer met the path budget");
}

#[test]
fn sandbox_checked_fs_batch_methods_match_single_item_policy_subtree_and_secret_semantics() {
    let repo = TempRepo::new("batch-fs");
    repo.write("sub/ok1.rs", "pub fn one() {}\n");
    repo.write("sub/ok2.rs", "pub fn two() {}\n");
    repo.write("sub/denied.rs", "pub fn denied() {}\n");
    repo.write("sub/nested/inside.rs", "pub fn inside() {}\n");
    repo.write("sub/.env", "SECRET=hunter2\n");
    repo.write("other/outside.rs", "pub fn outside() {}\n");
    repo.write(".gitignore", "*.tmp\n");

    let link_parent = TempRepo::new("batch-fs-link");
    let linked = link_parent.path().join("alias");
    symlink(repo.path(), &linked).unwrap();

    let real_root = repo.path().to_str().unwrap().to_owned();
    let req_root = linked.to_str().unwrap().to_owned();
    let wire = SandboxReadPolicyWire {
        read_denies: vec!["sub/denied.rs".into()],
        read_exceptions: vec![],
    };
    let policy = effective_policy(&wire, &req_root, repo.path()).unwrap();
    let search_root = repo.path().join("sub");
    let checked = SandboxCheckedFs {
        disk: disk::DiskFs::open_readable(&real_root, Some(&policy)).unwrap(),
        policy: Some(&policy),
        requested_root: req_root.clone(),
        real_root: real_root.clone(),
        search_root: &search_root,
    };

    let p = |rel: &str| format!("{req_root}/{rel}");
    let paths = [
        p("sub/ok1.rs"),
        p("sub/denied.rs"),
        p("sub/.env"),
        p("other/outside.rs"),
        p(".gitignore"),
        p("sub/missing.rs"),
        p("sub/ok2.rs"),
    ];
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();

    // stat_batch matches stat in exact order, rebasing Stat.path back to requested_root.
    let stats = checked.stat_batch(&refs);
    assert_eq!(stats.len(), refs.len());
    for (path, batch_res) in refs.iter().zip(&stats) {
        let single = checked.stat(path);
        match (&single, batch_res) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "stat mismatch for {path}"),
            (Err(a), Err(b)) => assert_eq!(a.kind, b.kind, "stat err mismatch for {path}"),
            _ => panic!("stat batch vs single differed for {path}: {single:?} vs {batch_res:?}"),
        }
    }
    assert_eq!(stats[0].as_ref().unwrap().as_ref().unwrap().path, paths[0]);
    assert_eq!(
        stats[1].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );
    assert_eq!(
        stats[2].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );
    assert_eq!(
        stats[3].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );
    assert!(stats[4].as_ref().unwrap().is_some());
    assert!(stats[5].as_ref().unwrap().is_none());
    assert_eq!(stats[6].as_ref().unwrap().as_ref().unwrap().path, paths[6]);

    // read_batch matches read in exact order.
    let reads = checked.read_batch(&refs);
    assert_eq!(reads.len(), refs.len());
    for (path, batch_res) in refs.iter().zip(&reads) {
        let single = checked.read(path);
        match (&single, batch_res) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "read mismatch for {path}"),
            (Err(a), Err(b)) => assert_eq!(a.kind, b.kind, "read err mismatch for {path}"),
            _ => panic!("read batch vs single differed for {path}: {single:?} vs {batch_res:?}"),
        }
    }

    // list_batch matches list in exact order and rebases entry paths.
    let dirs = [p("sub"), p("other"), p("sub/nested")];
    let dir_refs: Vec<&str> = dirs.iter().map(String::as_str).collect();
    let lists = checked.list_batch(&dir_refs);
    assert_eq!(lists.len(), dir_refs.len());
    for (dir, batch_res) in dir_refs.iter().zip(&lists) {
        let single = checked.list(dir);
        match (single, batch_res) {
            (Ok(mut a), Ok(b)) => {
                let mut b = b.clone();
                a.sort_by(|x, y| x.path.cmp(&y.path));
                b.sort_by(|x, y| x.path.cmp(&y.path));
                assert_eq!(a, b, "list mismatch for {dir}");
                for entry in &b {
                    assert!(
                        entry.path.starts_with(&req_root),
                        "expected rebased entry under {req_root}, got {}",
                        entry.path
                    );
                }
            }
            (Err(a), Err(b)) => assert_eq!(a.kind, b.kind, "list err mismatch for {dir}"),
            (a, b) => panic!("list batch vs single differed for {dir}: {a:?} vs {b:?}"),
        }
    }
    assert_eq!(
        lists[1].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );

    // verify_digests enforces denials per-path while verifying allowed digests in parallel.
    let ok1_digest = reads[0].as_ref().unwrap().digest.clone();
    let ok2_digest = reads[6].as_ref().unwrap().digest.clone();
    let checks = [
        (refs[0], ok1_digest.as_str()),
        (refs[0], "sha256:0000"),
        (refs[1], "sha256:0000"),
        (refs[2], "sha256:0000"),
        (refs[3], "sha256:0000"),
        (refs[5], "sha256:0000"),
        (refs[6], ok2_digest.as_str()),
    ];
    assert_eq!(
        checked.verify_digests(&checks),
        vec![
            DigestStatus::Same,
            DigestStatus::Drifted,
            DigestStatus::Denied,
            DigestStatus::Denied,
            DigestStatus::Denied,
            DigestStatus::Missing,
            DigestStatus::Same,
        ]
    );

    // scan_raw_batch enforces the exact same denials/confinement as read_batch, never opens or
    // passes denied/outside paths to predicate, and maps predicate indices back to caller indices.
    let seen_indices = std::sync::Mutex::new(Vec::new());
    let scanned = checked.scan_raw_batch(&refs, 1024, &|idx, bytes| {
        seen_indices.lock().unwrap().push(idx);
        bytes.windows(b"two".len()).any(|window| window == b"two")
    });
    assert_eq!(scanned.len(), refs.len());
    let mut seen = seen_indices.into_inner().unwrap();
    seen.sort_unstable();
    assert_eq!(
        seen,
        vec![0, 4, 6],
        "predicate may only observe allowed existing files at original caller indices"
    );
    assert_eq!(scanned[0].as_ref().unwrap(), &None);
    assert_eq!(
        scanned[1].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );
    assert_eq!(
        scanned[2].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );
    assert_eq!(
        scanned[3].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );
    assert_eq!(scanned[4].as_ref().unwrap(), &None);
    assert_eq!(scanned[5].as_ref().unwrap_err().kind, FsErrorKind::NotFound);
    assert_eq!(
        scanned[6].as_ref().unwrap().as_deref(),
        Some(reads[6].as_ref().unwrap().bytes.as_slice())
    );

    // max_bytes cap filters oversized allowed files without relaxing denials on blocked paths.
    let capped = checked.scan_raw_batch(&refs, 2, &|_, _| true);
    assert_eq!(capped[0].as_ref().unwrap(), &None);
    assert_eq!(
        capped[1].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );
    assert_eq!(
        capped[2].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );
    assert_eq!(
        capped[3].as_ref().unwrap_err().kind,
        FsErrorKind::PolicyDenied
    );
    assert_eq!(capped[5].as_ref().unwrap_err().kind, FsErrorKind::NotFound);
    assert_eq!(capped[6].as_ref().unwrap(), &None);
}
