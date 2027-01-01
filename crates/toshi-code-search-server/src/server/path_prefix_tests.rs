//! Cold F7 searches may read the workspace .gitignore, not the rest of the workspace.

use super::*;
use crate::protocol::SandboxReadPolicyWire;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "toshi-prefix-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let fixture = Self(dir.canonicalize().unwrap());
        let repo = fixture.0.join("repo");
        fs::create_dir_all(repo.join("sub/deep")).unwrap();
        fs::create_dir(repo.join("other")).unwrap();
        fs::write(repo.join(".gitignore"), "ignored.rs\n").unwrap();
        for path in [
            "sub/keep.rs",
            "sub/ignored.rs",
            "sub/deep/keep.rs",
            "sub/deep/ignored.rs",
            "other/secret.rs",
        ] {
            fs::write(repo.join(path), "pub fn prefix_probe() {}\n").unwrap();
        }
        fixture
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cold_search(cwd: &Path, prefix: &str, deny: Option<PathBuf>) -> Response {
    let params = SearchParams {
        args: json!({"query": "prefix_probe", "path_prefix": prefix}),
        cwd: Some(cwd.to_str().unwrap().to_owned()),
        session_id: "cold".into(),
        sandbox: deny.map(|path| SandboxReadPolicyWire {
            read_denies: vec![path.to_str().unwrap().to_owned()],
            ..Default::default()
        }),
    };
    search(
        &CodeSearchCache::default(),
        &disk::freshness::DiskFreshnessStore::default(),
        1,
        params,
        &AtomicBool::new(false),
    )
}

fn assert_scoped_matches(cwd: &Path) {
    for prefix in ["sub", "sub/deep"] {
        let reply = cold_search(cwd, prefix, None);
        assert!(reply.error.is_none(), "{reply:?}");
        let result: SearchResult = serde_json::from_value(reply.result).unwrap();
        assert!(!result.is_error, "{result:?}");
        assert!(result.text.contains("sub/deep/keep.rs"), "{result:?}");
        assert_eq!(
            result.text.contains("sub/keep.rs"),
            prefix == "sub",
            "{result:?}"
        );
        assert!(!result.text.contains("ignored.rs"), "{result:?}");
        assert!(!result.text.contains("secret.rs"), "{result:?}");
        let expected = if prefix == "sub" {
            vec!["sub/deep/keep.rs", "sub/keep.rs"]
        } else {
            vec!["sub/deep/keep.rs"]
        };
        assert_eq!(result.referenced_paths, expected);
    }
}

#[test]
fn cold_prefix_obeys_workspace_ignore_and_excludes_siblings() {
    let fixture = Fixture::new();
    assert_scoped_matches(&fixture.0.join("repo"));
}

#[test]
fn linked_workspace_checks_both_names_of_the_root_ignore_file() {
    let fixture = Fixture::new();
    let repo = fixture.0.join("repo");
    let link = fixture.0.join("linked");
    symlink(&repo, &link).unwrap();
    assert_scoped_matches(&link);
    for root in [&repo, &link] {
        let reply = cold_search(&link, "sub", Some(root.join(".gitignore")));
        let result: SearchResult = serde_json::from_value(reply.result).unwrap();
        assert!(
            result.is_error && result.text.contains(".gitignore"),
            "{result:?}"
        );
        assert!(result.referenced_paths.is_empty());
    }
}

#[test]
fn only_the_root_ignore_file_is_readable_outside_the_lease() {
    let fixture = Fixture::new();
    let repo = fixture.0.join("repo");
    let root = repo.to_str().unwrap();
    let prefix = repo.join("sub");
    let checked = SandboxCheckedFs {
        disk: disk::DiskFs::open(root).unwrap(),
        policy: None,
        requested_root: root.to_owned(),
        real_root: root.to_owned(),
        search_root: &prefix,
    };
    for file in [".gitignore", "sub/keep.rs"] {
        checked.read(repo.join(file).to_str().unwrap()).unwrap();
    }
    for file in [
        "other/secret.rs",
        "sub/../other/secret.rs",
        ".ignore",
        "submarine/file",
    ] {
        let path = repo.join(file);
        let err = checked.read(path.to_str().unwrap()).err().unwrap();
        assert_eq!(err.kind, FsErrorKind::PolicyDenied);
    }
    for dir in ["other", ".gitignore"] {
        let err = checked
            .list(repo.join(dir).to_str().unwrap())
            .err()
            .unwrap();
        assert_eq!(err.kind, FsErrorKind::PolicyDenied);
    }
    let nested = repo.join("sub/deep");
    let deeper = SandboxCheckedFs {
        search_root: &nested,
        ..checked
    };
    let err = deeper
        .stat(prefix.join(".gitignore").to_str().unwrap())
        .err()
        .unwrap();
    assert_eq!(err.kind, FsErrorKind::PolicyDenied);
}

#[test]
fn prefix_cannot_cross_a_link_out_of_the_workspace() {
    let fixture = Fixture::new();
    let repo = fixture.0.join("repo");
    symlink(&fixture.0, repo.join("escape")).unwrap();
    let error = cold_search(&repo, "escape", None).error.unwrap();
    assert_eq!(error.code, "permission_denied");
    assert_eq!(error.message, "search prefix crosses a link");
}

#[test]
fn warm_shared_index_is_reused_by_path_prefix_without_leaking_siblings_and_cold_stays_scoped() {
    let _pool_lock = disk::shared_pool_test_lock();
    let fixture = Fixture::new();
    let repo = fixture.0.join("repo");
    let sandbox = Some(SandboxReadPolicyWire::default());
    let cache = new_server_cache();
    let freshness = disk::freshness::DiskFreshnessStore::default();

    // 1. Cold path_prefix query must NOT create a shared pool entry or walk siblings.
    assert!(disk::existing_shared_code_searches(&repo).is_empty());
    let cold_reply = search(
        &cache,
        &freshness,
        1,
        SearchParams {
            args: json!({"query": "prefix_probe", "path_prefix": "sub"}),
            cwd: Some(repo.to_str().unwrap().to_owned()),
            session_id: "cold-prefix-session".into(),
            sandbox: sandbox.clone(),
        },
        &AtomicBool::new(false),
    );
    assert!(cold_reply.error.is_none(), "{cold_reply:?}");
    let cold_res: SearchResult = serde_json::from_value(cold_reply.result).unwrap();
    assert_eq!(
        cold_res.referenced_paths,
        vec!["sub/deep/keep.rs", "sub/keep.rs"]
    );
    assert!(
        disk::existing_shared_code_searches(&repo).is_empty(),
        "cold path_prefix query must not allocate or walk a shared pool workspace"
    );

    // 2. Warm the shared pool via a full-workspace query.
    let warm_reply = search(
        &cache,
        &freshness,
        2,
        SearchParams {
            args: json!({"query": "prefix_probe"}),
            cwd: Some(repo.to_str().unwrap().to_owned()),
            session_id: "warm-root-session".into(),
            sandbox: sandbox.clone(),
        },
        &AtomicBool::new(false),
    );
    assert!(warm_reply.error.is_none(), "{warm_reply:?}");
    let warm_res: SearchResult = serde_json::from_value(warm_reply.result).unwrap();
    assert!(
        warm_res
            .referenced_paths
            .contains(&"other/secret.rs".into())
    );
    assert_eq!(disk::existing_shared_code_searches(&repo).len(), 1);

    // 3. A fresh session with path_prefix reuses the warm shared index without populating per-session cache
    // and never leaks paths outside path_prefix.
    let fresh_cache = new_server_cache();
    assert!(fresh_cache.roots().is_empty());
    for (prefix, expected) in [
        ("sub", vec!["sub/deep/keep.rs", "sub/keep.rs"]),
        ("sub/deep", vec!["sub/deep/keep.rs"]),
    ] {
        let reply = search(
            &fresh_cache,
            &freshness,
            3,
            SearchParams {
                args: json!({"query": "prefix_probe", "path_prefix": prefix}),
                cwd: Some(repo.to_str().unwrap().to_owned()),
                session_id: "reuse-prefix-session".into(),
                sandbox: sandbox.clone(),
            },
            &AtomicBool::new(false),
        );
        assert!(reply.error.is_none(), "{reply:?}");
        let res: SearchResult = serde_json::from_value(reply.result).unwrap();
        assert!(!res.is_error, "{res:?}");
        assert_eq!(res.referenced_paths, expected, "{prefix}: {res:?}");
        assert!(!res.text.contains("secret.rs"), "{prefix}: {res:?}");
        assert!(!res.text.contains("ignored.rs"), "{prefix}: {res:?}");
    }
    assert!(
        fresh_cache.roots().is_empty(),
        "warm path_prefix queries should reuse the shared pool without populating per-session cache"
    );
}

#[test]
fn cold_path_prefix_does_not_open_sibling_tracked_gitattributes_outside_lease() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let fixture = Fixture::new();
    let repo = fixture.0.join("repo");
    let sibling_attrs = repo.join("other/.gitattributes");
    fs::write(&sibling_attrs, "*.rs filter=lfs\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.invalid"],
        &["config", "user.name", "test"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Confirm `open_without_git_index` skips loading `.git/index` and sibling `.gitattributes`.
    assert!(
        !disk::DiskFs::open_without_git_index(repo.to_str().unwrap())
            .unwrap()
            .has_git_index()
    );

    // Deny `other/**` in policy and remove permissions on `other/.gitattributes` to verify a cold
    // `path_prefix: "sub"` query never opens or depends on sibling `.gitattributes`.
    fs::set_permissions(&sibling_attrs, fs::Permissions::from_mode(0o000)).unwrap();
    let reply = cold_search(&repo, "sub", Some(repo.join("other/**")));
    let _ = fs::set_permissions(&sibling_attrs, fs::Permissions::from_mode(0o644));

    assert!(reply.error.is_none(), "{reply:?}");
    let res: SearchResult = serde_json::from_value(reply.result).unwrap();
    assert!(!res.is_error, "{res:?}");
    assert_eq!(
        res.referenced_paths,
        vec!["sub/deep/keep.rs", "sub/keep.rs"]
    );
    assert!(!res.text.contains("secret.rs"), "{res:?}");
}

#[test]
fn cold_path_prefix_uses_lazy_ast_without_siblings_or_shared_pool_entry() {
    let _pool_lock = disk::shared_pool_test_lock();
    let fixture = Fixture::new();
    let repo = fixture.0.join("repo");
    // Exceed LAZY_COLD_MIN_FILES (512) inside sub/ so cold path_prefix activates Lazy-AST.
    for i in 0..520 {
        fs::write(
            repo.join(format!("sub/noise_{i}.rs")),
            format!("pub fn filler_{i}() {{}}
"),
        )
        .unwrap();
    }
    let cache = new_server_cache();
    let freshness = disk::freshness::DiskFreshnessStore::default();
    let sandbox = Some(SandboxReadPolicyWire::default());

    assert!(disk::existing_shared_code_searches(&repo).is_empty());
    let reply = search(
        &cache,
        &freshness,
        1,
        SearchParams {
            args: json!({"query": "prefix_probe", "path_prefix": "sub"}),
            cwd: Some(repo.to_str().unwrap().to_owned()),
            session_id: "lazy-prefix".into(),
            sandbox,
        },
        &AtomicBool::new(false),
    );
    assert!(reply.error.is_none(), "{reply:?}");
    let res: SearchResult = serde_json::from_value(reply.result).unwrap();
    assert!(!res.is_error, "{res:?}");
    assert_eq!(
        res.referenced_paths,
        vec!["sub/deep/keep.rs", "sub/keep.rs"]
    );
    assert!(!res.text.contains("secret.rs"), "{res:?}");
    assert!(!res.text.contains("ignored.rs"), "{res:?}");
    assert!(
        disk::existing_shared_code_searches(&repo).is_empty(),
        "cold Lazy-AST path_prefix must not allocate or populate a shared pool entry"
    );
    // The session cache entry must stay unindexed because Lazy-AST never builds a full subtree index.
    let effective = effective_policy(
        &SandboxReadPolicyWire::default(),
        repo.to_str().unwrap(),
        &repo,
    )
    .unwrap();
    assert!(
        cache
            .warm_covering("lazy-prefix", Some(&effective), repo.join("sub").to_str().unwrap())
            .is_none(),
        "cold Lazy-AST path_prefix must not populate a warm session index"
    );
}
