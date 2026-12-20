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
        reads: RefCell::default(),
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
