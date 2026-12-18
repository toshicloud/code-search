use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::pack::fs::test_fs::MemFs;

#[test]
fn cancelling_during_cold_walk_read_batch_aborts_without_installing_index() {
    struct CancelOnRead {
        inner: MemFs,
        cancel: AtomicBool,
    }
    impl Fs for CancelOnRead {
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            self.inner.stat(path)
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            let out = self.inner.read(path);
            self.cancel.store(true, Ordering::SeqCst);
            out
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            let out = self.inner.read_batch(paths);
            self.cancel.store(true, Ordering::SeqCst);
            out
        }
        fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
            self.inner.list(path)
        }
        fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(path, bytes, if_digest)
        }
        fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(path, if_digest)
        }
    }

    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let cache = CodeSearchCache::default();
    let fs = CancelOnRead {
        inner: MemFs::new(&[("/w/a.rs", "pub fn alpha_needle() {}\n")]),
        cancel: AtomicBool::new(false),
    };
    let args = CodeSearchArgs {
        query: "alpha_needle".into(),
        ..CodeSearchArgs::default()
    };
    let is_cancelled = || fs.cancel.load(Ordering::SeqCst);
    let outcome = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, &cache),
        &args,
        &fs,
        "s1",
        None,
        Some("/w"),
        &is_cancelled,
    );
    assert_eq!(outcome, Err(Failure::Host(FsError::cancelled())));
    assert!(
        !search.read().unwrap().is_workspace_indexed(),
        "cancelled cold walk must not install index"
    );
}

#[test]
fn limit_above_max_clamps_to_max_limit_and_returns_at_most_25_hits() {
    assert_eq!(
        CodeSearchArgs {
            limit: Some(50),
            ..Default::default()
        }
        .display_limit(),
        MAX_LIMIT
    );
    assert_eq!(
        CodeSearchArgs {
            limit: Some(u64::MAX),
            ..Default::default()
        }
        .display_limit(),
        MAX_LIMIT
    );
    assert_eq!(
        CodeSearchArgs {
            limit: Some(0),
            ..Default::default()
        }
        .display_limit(),
        DEFAULT_LIMIT
    );
    let owned: Vec<(String, String)> = (0..30)
        .map(|i| {
            (
                format!("/w/src/f{i:02}.rs"),
                format!("pub fn clamp_target_{i}() {{ clamp_needle(); }}\n"),
            )
        })
        .collect();
    let pairs: Vec<(&str, &str)> = owned
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let fs = MemFs::new(&pairs);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    search.write().unwrap().index_workspace(&fs, None).unwrap();
    let args = CodeSearchArgs {
        query: "clamp_needle".into(),
        limit: Some(50),
        ..Default::default()
    };
    let text = run_code_search(
        &search,
        &CodeSearchCache::default(),
        &args,
        &fs,
        "s1",
        None,
        Some("/w"),
    )
    .expect("clamped limit succeeds")
    .text;
    let shown = text
        .lines()
        .filter(|line| line.contains(" (score "))
        .count();
    assert_eq!(shown, MAX_LIMIT, "{text}");
}

#[test]
fn missing_path_prefix_names_nearest_existing_dir_without_leaking_denied_ancestors() {
    let fs = MemFs::new(&[
        ("/w/src/foo/a.rs", "pub fn needle() {}\n"),
        ("/w/src/secret/b.rs", "pub fn needle() {}\n"),
    ]);
    let warm = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    warm.write().unwrap().index_workspace(&fs, None).unwrap();
    let cold = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let args = CodeSearchArgs {
        query: "needle".into(),
        path_prefix: Some("src/foo/bar/baz".into()),
        ..Default::default()
    };
    for index in [&warm, &cold] {
        let err = run_code_search(
            index,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s1",
            None,
            Some("/w"),
        )
        .expect_err("missing prefix refused");
        assert_eq!(
            err,
            Failure::Refused("code_search: path 'src/foo/bar/baz' does not exist (nearest existing dir: 'src/foo')".into())
        );
    }
    // Denied prefix never reveals nearest existing ancestor.
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/secret".into()],
        ..Default::default()
    };
    let denied = CodeSearchArgs {
        query: "needle".into(),
        path_prefix: Some("src/secret/missing".into()),
        ..Default::default()
    };
    let out = run_code_search(
        &warm,
        &CodeSearchCache::default(),
        &denied,
        &fs,
        "s1",
        Some(&policy),
        Some("/w"),
    )
    .expect("warm denied returns no hits without leaking");
    assert!(!out.text.contains("nearest existing dir"), "{}", out.text);
}
