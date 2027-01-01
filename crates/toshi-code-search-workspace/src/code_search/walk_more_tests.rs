use super::*;

#[test]
fn cancelled_walk_aborts_cleanly_mid_wave_without_poisoning_index_or_cache() {
    let fs = BatchFs::new(&tree());
    let store = Arc::new(InMemoryParseBlobStore::new());
    let mut search = cached(&store);
    let cancel = AtomicBool::new(false);

    struct CancelAfterFirstRead<'a> {
        inner: &'a BatchFs,
        cancel: &'a AtomicBool,
    }
    impl Fs for CancelAfterFirstRead<'_> {
        fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
            self.inner.stat(at)
        }
        fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
            self.inner.stat_batch(paths)
        }
        fn read(&self, at: &str) -> Result<Contents, FsError> {
            self.inner.read(at)
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            let out = self.inner.read_batch(paths);
            self.cancel.store(true, Ordering::SeqCst);
            out
        }
        fn list(&self, folder: &str) -> Result<Vec<Stat>, FsError> {
            self.inner.list(folder)
        }
        fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
            self.inner.list_batch(paths)
        }
        fn write(&self, at: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(at, bytes, if_digest)
        }
        fn delete(&self, at: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(at, if_digest)
        }
    }

    let wrapper = CancelAfterFirstRead {
        inner: &fs,
        cancel: &cancel,
    };
    let error = search
        .index_workspace_with_cancel(&wrapper, None, &|| cancel.load(Ordering::SeqCst))
        .expect_err("walk must abort when cancelled mid-wave");
    assert!(is_walk_cancelled(&error), "unexpected error: {error}");
    assert!(
        !search.is_workspace_indexed(),
        "cancelled walk must not mark workspace indexed"
    );
    assert_eq!(
        search.indexed_files(),
        0,
        "cancelled walk must clear partial indexed state"
    );
    assert!(
        search.last_manifest().is_none(),
        "cancelled walk must not save a manifest"
    );
    assert_eq!(
        sizes(&fs.reads).len(),
        1,
        "must stop after the first read wave"
    );
    assert!(
        store.load_manifest(&content_hash_hex(b"/w")).is_none(),
        "cancelled walk must not persist a partial manifest"
    );
}

#[test]
fn cancellation_during_final_parse_wave_or_explicit_file_read_never_commits_index() {
    // 1) Flip cancel during the sole/final parse batch (after read_batch succeeds).
    struct CancelOnParse {
        inner: InMemoryParseBlobStore,
        cancel: Arc<AtomicBool>,
    }
    impl ParseBlobStore for CancelOnParse {
        fn get_blob(&self, key: &BlobKey) -> Option<AstFileAnalysis> {
            self.cancel.store(true, Ordering::SeqCst);
            self.inner.get_blob(key)
        }
        fn put_blob(&self, key: &BlobKey, analysis: &AstFileAnalysis) {
            self.inner.put_blob(key, analysis);
        }
        fn load_manifest(&self, id: &str) -> Option<MerkleManifest> {
            self.inner.load_manifest(id)
        }
        fn save_manifest(&self, id: &str, m: &MerkleManifest) {
            self.inner.save_manifest(id, m);
        }
    }

    let fs = BatchFs::new(&[
        ("/w/a.rs", "pub fn a() {}\n"),
        ("/w/b.rs", "pub fn b() {}\n"),
    ]);
    let cancel = Arc::new(AtomicBool::new(false));
    let store = Arc::new(CancelOnParse {
        inner: InMemoryParseBlobStore::new(),
        cancel: Arc::clone(&cancel),
    });
    let dyn_store: Arc<dyn ParseBlobStore> = store.clone();
    let mut search = WorkspaceCodeSearch::new("/w")
        .unwrap()
        .with_parse_cache(dyn_store);
    let err = search
        .index_workspace_with_cancel(&fs, None, &|| cancel.load(Ordering::SeqCst))
        .expect_err("cancel during final parse wave must abort before committing");
    assert!(is_walk_cancelled(&err), "{err}");
    assert!(!search.is_workspace_indexed());
    assert_eq!(search.indexed_files(), 0);
    assert!(search.last_manifest().is_none());
    assert!(store.load_manifest(&content_hash_hex(b"/w")).is_none());

    // 2) Flip cancel while reading a single explicit file via index_subtree_with_cancel.
    let cancel_file = AtomicBool::new(false);
    struct CancelOnSingleRead<'a> {
        inner: &'a BatchFs,
        cancel: &'a AtomicBool,
    }
    impl Fs for CancelOnSingleRead<'_> {
        fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
            self.inner.stat(at)
        }
        fn read(&self, at: &str) -> Result<Contents, FsError> {
            let out = self.inner.read(at);
            self.cancel.store(true, Ordering::SeqCst);
            out
        }
        fn list(&self, folder: &str) -> Result<Vec<Stat>, FsError> {
            self.inner.list(folder)
        }
        fn write(&self, at: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(at, bytes, if_digest)
        }
        fn delete(&self, at: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(at, if_digest)
        }
    }
    let wrapper = CancelOnSingleRead {
        inner: &fs,
        cancel: &cancel_file,
    };
    let err = search
        .index_subtree_with_cancel(&wrapper, None, "/w/a.rs", &|| {
            cancel_file.load(Ordering::SeqCst)
        })
        .expect_err("cancel during single-file read must abort and clear index");
    assert!(is_walk_cancelled(&err), "{err}");
    assert_eq!(search.indexed_files(), 0);
}

#[test]
fn binary_extensions_are_skipped_before_read_batch_while_dat_is_read() {
    let fs = BatchFs::new(&[
        ("/w/src/lib.rs", "fn lib_marker() {}"),
        ("/w/data.dat", "keep_dat_payload"),
        ("/w/logo.PNG", "not even binary bytes"),
        ("/w/mod.wasm", "x"),
        ("/w/type.binpb", "x"),
        ("/w/font.woff2", "x"),
        ("/w/pic.JPG", "x"),
        ("/w/archive.tar.gz", "x"),
        ("/w/lib.so", "x"),
        ("/w/app.exe", "x"),
        ("/w/obj.o", "x"),
        ("/w/archive.a", "x"),
    ]);
    let (search, stats) = index(&fs);
    assert_eq!(stats.indexed, 2, "only lib.rs and data.dat are read");
    assert_eq!(stats.skipped_binary, 10);
    let reads = asked(&fs.reads);
    assert!(
        reads.contains(&"/w/data.dat".to_owned()),
        ".dat is never skipped as binary: {reads:?}"
    );
    assert!(reads.contains(&"/w/src/lib.rs".to_owned()));
    for skipped in [
        "logo.PNG",
        "mod.wasm",
        "type.binpb",
        "font.woff2",
        "pic.JPG",
        "archive.tar.gz",
        "lib.so",
        "app.exe",
        "obj.o",
        "archive.a",
    ] {
        assert!(
            !reads.iter().any(|at| at.ends_with(skipped)),
            "{skipped} must not be read"
        );
    }
    assert!(search.has_file("data.dat"));
    assert!(!search.search("keep_dat_payload", 10).is_empty());
}

#[test]
fn dist_build_and_coverage_are_junk_but_vendor_is_walked() {
    let fs = BatchFs::new(&[
        ("/w/src/lib.rs", "srconlytoken"),
        ("/w/dist/a.rs", "distonlytoken"),
        ("/w/build/b.rs", "buildonlytoken"),
        ("/w/coverage/c.rs", "coverageonlytoken"),
        ("/w/vendor/v.rs", "vendoronlytoken"),
    ]);
    let (search, stats) = index(&fs);
    assert_eq!(stats.indexed, 2);
    assert_eq!(stats.skipped_ignored, 3);
    assert!(search.has_file("vendor/v.rs"));
    assert!(!search.search("vendoronlytoken", 10).is_empty());
    for hidden in ["distonlytoken", "buildonlytoken", "coverageonlytoken"] {
        assert!(
            search.search(hidden, 10).is_empty(),
            "{hidden} must not be indexed"
        );
    }
}

#[test]
fn ignore_files_and_git_info_exclude_follow_precedence() {
    let fs = BatchFs::new(&[
        (
            "/w/.git/info/exclude",
            "excluded_by_exclude.txt\nexclude_overridden.txt\nshared.txt\n",
        ),
        (
            "/w/.gitignore",
            "git_ignored.txt\n!exclude_overridden.txt\nshared.txt\nignore_reincluded.txt\n",
        ),
        (
            "/w/.ignore",
            "ignore_ignored.txt\nshared.txt\n!ignore_reincluded.txt\nsub/override.txt\n",
        ),
        ("/w/excluded_by_exclude.txt", "zexcludedonly"),
        ("/w/git_ignored.txt", "zgitignoredonly"),
        ("/w/ignore_ignored.txt", "zignoreignoredonly"),
        ("/w/shared.txt", "zsharedonly"),
        ("/w/exclude_overridden.txt", "zoverriddenonly"),
        ("/w/ignore_reincluded.txt", "zreincludedonly"),
        ("/w/sub/.gitignore", "!override.txt\n*.log\n"),
        ("/w/sub/.ignore", "!keep.log\n"),
        ("/w/sub/override.txt", "znestedoverrideonly"),
        ("/w/sub/keep.log", "zkeeplogonly"),
        ("/w/sub/drop.log", "zdroplogonly"),
    ]);
    let (search, _) = index(&fs);
    for hidden in [
        ("excluded_by_exclude.txt", "zexcludedonly"),
        ("git_ignored.txt", "zgitignoredonly"),
        ("ignore_ignored.txt", "zignoreignoredonly"),
        ("shared.txt", "zsharedonly"),
        ("sub/drop.log", "zdroplogonly"),
    ] {
        assert!(!search.has_file(hidden.0), "{} must be ignored", hidden.0);
        assert!(
            search.search(hidden.1, 10).is_empty(),
            "{} must not be indexed",
            hidden.0
        );
    }
    for shown in [
        ("exclude_overridden.txt", "zoverriddenonly"),
        ("ignore_reincluded.txt", "zreincludedonly"),
        ("sub/override.txt", "znestedoverrideonly"),
        ("sub/keep.log", "zkeeplogonly"),
    ] {
        assert!(search.has_file(shown.0), "{} must be indexed", shown.0);
        assert!(
            !search.search(shown.1, 10).is_empty(),
            "{} must be searchable",
            shown.0
        );
    }
}

#[test]
fn a_single_file_parse_timeout_does_not_abort_base_shard_sealing() {
    let parse_store = Arc::new(InMemoryParseBlobStore::new());
    let dyn_parse: Arc<dyn ParseBlobStore> = parse_store.clone();
    let mem_shards = Arc::new(InMemoryShardStore::new());
    let repo_id = "d".repeat(64);
    mem_shards.set_repo_lineage("/w", &repo_id);
    let shard_store: Arc<dyn IndexShardStore> = mem_shards;
    let mut files: Vec<(String, String)> = (0..SHARD_MIN_FILES)
        .map(|i| {
            (
                format!("/w/src/f{i:02}.rs"),
                format!("pub fn keep_{i:02}() {{}}\n"),
            )
        })
        .collect();
    files.push((
        "/w/src/slow.rs".into(),
        format!("pub fn {FORCED_PARSE_TIMEOUT_MARKER}() {{}}\n"),
    ));
    let fs = BatchFs::new(&files);
    let mut search = WorkspaceCodeSearch::new("/w")
        .unwrap()
        .with_parse_cache(dyn_parse)
        .with_shard_store(Arc::clone(&shard_store));
    set_forced_parse_timeout(true);
    let indexed = search.index_workspace(&fs, None);
    set_forced_parse_timeout(false);
    let stats = indexed.expect("a timed-out parse must not fail the walk");
    assert_eq!(stats.indexed, SHARD_MIN_FILES + 1);
    assert_eq!(
        parse_store.blob_count(),
        SHARD_MIN_FILES,
        "the timed-out parse is not cached"
    );
    assert!(
        search.index.has_base_shard(),
        "one file's timeout must not block base shard sealing"
    );
}

#[test]
fn a_git_file_in_a_linked_worktree_does_not_probe_info_exclude() {
    // A linked Git worktree or submodule has a plain `.git` file, not a folder: probing `.git/info/exclude` would
    // fail with NotADirectory and abort the walk.
    let fs = BatchFs::new(&[
        ("/w/.git", "gitdir: /elsewhere/.git/worktrees/wt\n"),
        ("/w/src/ok.rs", "fn ok() {}\n"),
    ]);
    let (search, stats) = index(&fs);
    assert_eq!(stats.indexed, 1);
    assert!(search.has_file("src/ok.rs"));
    for log in [&fs.stats, &fs.reads] {
        let visited = asked(log);
        assert!(
            !visited.iter().any(|at| at == "/w/.git/info/exclude"),
            "a `.git` file must not probe info/exclude: {visited:?}"
        );
    }
}