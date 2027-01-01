//! Tests of the batched, breadth-first walk and its parallel parse.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use crate::FsErrorKind;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::super::engine::{
    AstFileAnalysis, analyze_file,
    ast::{FORCED_PARSE_TIMEOUT_MARKER, set_forced_parse_timeout, thread_parser_count},
};
use super::parse::{
    MAX_PARSE_THREADS, ParseItem, ParsePool, parse_thread_cap, parse_thread_cap_for,
};
use super::*;
use crate::pack::fs::Stat;
use crate::pack::fs::test_fs::MemFs;
use crate::parse_cache::{
    BlobKey, InMemoryParseBlobStore, MerkleManifest, ParseBlobStore, content_hash_hex,
};
use crate::shard_store::{InMemoryShardStore, IndexShardStore};

/// A [`MemFs`] that records the paths of every batch, with the faults a test sets on it.
#[derive(Default)]
struct BatchFs {
    inner: MemFs,
    lists: RefCell<Vec<Vec<String>>>,
    stats: RefCell<Vec<Vec<String>>>,
    reads: RefCell<Vec<Vec<String>>>,
    /// Paths a listing names and a stat finds nothing at.
    vanished: BTreeSet<String>,
    /// Paths a stat reports under another path, as it does through a link.
    links: BTreeMap<String, String>,
    /// Folders whose listing fails with the kind.
    failing: BTreeMap<String, FsErrorKind>,
    /// The batch, `list`, `stat` or `read`, that answers one path short.
    short: Option<&'static str>,
}

impl BatchFs {
    fn new<P: AsRef<str>, T: AsRef<str>>(files: &[(P, T)]) -> Self {
        let owned: Vec<(String, String)> = files
            .iter()
            .map(|(at, text)| (at.as_ref().to_owned(), text.as_ref().to_owned()))
            .collect();
        Self {
            inner: MemFs::from_owned(&owned),
            ..Self::default()
        }
    }

    fn batch<T>(
        &self,
        op: &str,
        log: &RefCell<Vec<Vec<String>>>,
        paths: &[&str],
        each: impl Fn(&str) -> T,
    ) -> Vec<T> {
        log.borrow_mut()
            .push(paths.iter().map(|at| (*at).to_owned()).collect());
        let answers = paths.len() - usize::from(self.short == Some(op));
        paths.iter().take(answers).map(|at| each(at)).collect()
    }
}

impl Fs for BatchFs {
    fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
        if self.vanished.contains(at) {
            return Ok(None);
        }
        let stat = self.inner.stat(at)?;
        Ok(stat.map(|stat| match self.links.get(at) {
            Some(target) => Stat {
                path: target.clone(),
                ..stat
            },
            None => stat,
        }))
    }

    fn read(&self, at: &str) -> Result<Contents, FsError> {
        self.inner.read(at)
    }

    fn list(&self, folder: &str) -> Result<Vec<Stat>, FsError> {
        match self.failing.get(folder) {
            Some(kind) => Err(FsError::new(*kind, folder.to_owned())),
            None => self.inner.list(folder),
        }
    }

    fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
        self.batch("list", &self.lists, paths, |at| self.list(at))
    }

    fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
        self.batch("stat", &self.stats, paths, |at| self.stat(at))
    }

    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        self.batch("read", &self.reads, paths, |at| self.read(at))
    }

    fn write(&self, at: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
        self.inner.write(at, bytes, if_digest)
    }

    fn delete(&self, at: &str, if_digest: &str) -> Result<(), FsError> {
        self.inner.delete(at, if_digest)
    }
}

fn sizes(log: &RefCell<Vec<Vec<String>>>) -> Vec<usize> {
    log.borrow().iter().map(Vec::len).collect()
}

fn asked(log: &RefCell<Vec<Vec<String>>>) -> Vec<String> {
    log.borrow().concat()
}

/// Five folders under `/w`, each holding eight files and a folder of eight more.
fn tree() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for a in 0..5 {
        for f in 0..8 {
            files.push((
                format!("/w/a{a}/f{f}.rs"),
                format!("fn needle_{a}_{f}() {{}}\n"),
            ));
            files.push((
                format!("/w/a{a}/b/g{f}.rs"),
                format!("fn needle_deep_{a}_{f}() {{}}\n"),
            ));
        }
    }
    files
}

fn index(fs: &BatchFs) -> (WorkspaceCodeSearch, IndexStats) {
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    let stats = search.index_workspace(fs, None).expect("indexed");
    (search, stats)
}

fn cached(store: &Arc<InMemoryParseBlobStore>) -> WorkspaceCodeSearch {
    let store: Arc<dyn ParseBlobStore> = store.clone();
    WorkspaceCodeSearch::new("/w")
        .expect("a root")
        .with_parse_cache(store)
}

#[test]
fn listings_stats_and_reads_are_batched_across_folders() {
    let fs = BatchFs::new(&tree());
    let (_, stats) = index(&fs);
    assert_eq!(
        stats,
        IndexStats {
            indexed: 80,
            ..IndexStats::default()
        }
    );
    // The root, then the five folders together, then their five folders together.
    assert_eq!(sizes(&fs.lists), [1, 5, 5]);
    assert_eq!(sizes(&fs.stats), [5, 45, 40]);
    // The first batch spans two levels, not one folder's eight files.
    assert_eq!(sizes(&fs.reads), [READ_CHUNK, READ_CHUNK, 16]);
}

#[test]
fn a_batch_of_listings_or_stats_is_capped() {
    let files: Vec<(String, String)> = (0..LIST_BATCH + 8)
        .flat_map(|d| (0..3).map(move |f| (format!("/w/d{d:02}/f{f}.txt"), "x".to_owned())))
        .collect();
    let fs = BatchFs::new(&files);
    let (_, stats) = index(&fs);
    assert_eq!(stats.indexed, files.len());
    assert_eq!(sizes(&fs.lists), [1, LIST_BATCH, 8]);
    assert_eq!(
        sizes(&fs.stats),
        [40, STAT_CHUNK, LIST_BATCH * 3 - STAT_CHUNK, 24]
    );
}

#[test]
fn files_are_read_breadth_first_in_path_order_the_same_on_every_walk() {
    let fs = BatchFs::new(&[
        ("/w/z.rs", "fn needle() {}"),
        ("/w/a/b/c.rs", "fn needle() {}"),
        ("/w/a/y.rs", "fn needle() {}"),
        ("/w/m.rs", "fn needle() {}"),
    ]);
    index(&fs);
    assert_eq!(
        asked(&fs.reads),
        ["/w/m.rs", "/w/z.rs", "/w/a/y.rs", "/w/a/b/c.rs"]
    );

    let fs = BatchFs::new(&tree());
    let (one, one_stats) = index(&fs);
    let read_once = asked(&fs.reads);
    fs.reads.borrow_mut().clear();
    let (two, two_stats) = index(&fs);
    assert_eq!(asked(&fs.reads), read_once);
    assert_eq!(one_stats, two_stats);
    assert!(!one.search("needle", 100).is_empty());
    assert_eq!(one.search("needle", 100), two.search("needle", 100));
}

#[test]
fn every_skip_is_counted_and_a_refused_path_is_never_batched() {
    let long = "x".repeat(300);
    let deep = format!("/w{}", "/d".repeat(MAX_DEPTH));
    let (at_limit, past_limit) = (format!("{deep}/kept.rs"), format!("{deep}/d/lost.rs"));
    let mut fs = BatchFs::new(&[
        ("/w/.gitignore", "target/\n*.log\n"),
        ("/w/.git/config", "x"),
        ("/w/target/out.rs", "fn out() {}"),
        ("/w/trace.log", "x"),
        ("/w/blob.dat", "a\0b"),
        ("/w/big.txt", long.as_str()),
        ("/w/secret/key.rs", "fn key() {}"),
        ("/w/hidden.rs", "fn hidden() {}"),
        ("/w/linked/in.rs", "fn linked() {}"),
        ("/w/gone.rs", "fn gone() {}"),
        ("/w/refused.rs", "fn refused() {}"),
        ("/w/closed/a.rs", "fn a() {}"),
        ("/w/removed/b.rs", "fn b() {}"),
        ("/w/ok.rs", "fn ok() {}"),
        (at_limit.as_str(), "fn kept() {}"),
        (past_limit.as_str(), "fn lost() {}"),
    ]);
    // 100 bytes that aren't UTF-8: within the limit as read, past it once each is replaced by three.
    fs.inner.insert("/w/latin.txt", &[0xff; 100]);
    fs.inner = std::mem::take(&mut fs.inner).refusing("/w/refused.rs");
    fs.vanished.insert("/w/gone.rs".into());
    fs.links.insert("/w/linked".into(), "/elsewhere".into());
    fs.failing
        .insert("/w/closed".into(), FsErrorKind::PolicyDenied);
    fs.failing
        .insert("/w/removed".into(), FsErrorKind::NotFound);
    let policy = ReadPolicy {
        read_denies: vec!["/w/secret".into(), "/w/hidden.rs".into()],
        ..Default::default()
    };

    let mut search = WorkspaceCodeSearch::with_max_file_bytes("/w", 256).expect("a root");
    let stats = search.index_workspace(&fs, Some(&policy)).expect("indexed");
    assert_eq!(
        stats,
        IndexStats {
            // `.gitignore`, `ok.rs` and `kept.rs`.
            indexed: 3,
            // `.git`, `target` and `trace.log`.
            skipped_ignored: 3,
            skipped_binary: 1,
            // `big.txt` by its stat and `latin.txt` once read.
            skipped_oversized: 2,
            // `secret`, `hidden.rs`, `refused.rs` and the listing of `closed`.
            skipped_denied: 4,
            skipped_escaped: 1,
            // `gone.rs`, the listing of `removed` and the folder past the depth.
            skipped_other: 3,
            cache_hits: 0,
            cache_misses: 0,
            capped: false,
        }
    );
    assert!(search.is_known_escaped("/w/linked/in.rs"));
    for batched in [asked(&fs.lists), asked(&fs.stats), asked(&fs.reads)] {
        assert!(
            !batched
                .iter()
                .any(|at| at.contains("secret") || at.contains("hidden")),
            "{batched:?}"
        );
    }
}

#[test]
fn a_listing_that_names_no_child_is_left_out() {
    struct Stray(MemFs);
    impl Fs for Stray {
        fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
            self.0.stat(at)
        }
        fn read(&self, at: &str) -> Result<Contents, FsError> {
            self.0.read(at)
        }
        fn list(&self, folder: &str) -> Result<Vec<Stat>, FsError> {
            let mut entries = self.0.list(folder)?;
            entries.push(Stat {
                path: "/etc/passwd".into(),
                dir: false,
                size: 1,
                digest: String::new(),
            });
            Ok(entries)
        }
        fn write(&self, at: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.0.write(at, bytes, if_digest)
        }
        fn delete(&self, at: &str, if_digest: &str) -> Result<(), FsError> {
            self.0.delete(at, if_digest)
        }
    }
    let fs = Stray(MemFs::new(&[("/w/a.rs", "fn a() {}")]));
    let stats = WorkspaceCodeSearch::new("/w")
        .expect("a root")
        .index_workspace(&fs, None)
        .expect("indexed");
    assert_eq!((stats.indexed, stats.skipped_escaped), (1, 1));
}

#[test]
fn an_unexpected_listing_error_ends_the_walk() {
    for (folder, kind) in [
        ("/w", FsErrorKind::PolicyDenied),
        ("/w", FsErrorKind::InvalidArgument),
        ("/w/a0", FsErrorKind::InvalidArgument),
    ] {
        let mut fs = BatchFs::new(&tree());
        fs.failing.insert(folder.into(), kind);
        let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
        assert!(
            search.index_workspace(&fs, None).is_err(),
            "{folder} {kind:?}"
        );
        assert!(!search.is_workspace_indexed());
    }
    // The start of a subtree walk is held to the same.
    let mut fs = BatchFs::new(&tree());
    fs.failing.insert("/w/a1".into(), FsErrorKind::NotFound);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    assert!(search.index_subtree(&fs, None, "/w/a1").is_err());
    assert_eq!(
        search
            .index_subtree(&fs, None, "/w/a2")
            .expect("indexed")
            .indexed,
        16
    );
}

#[test]
fn a_batch_that_answers_short_fails_the_walk() {
    for op in ["list", "stat", "read"] {
        let mut fs = BatchFs::new(&tree());
        fs.short = Some(op);
        let error = WorkspaceCodeSearch::new("/w")
            .expect("a root")
            .index_workspace(&fs, None)
            .expect_err(op);
        assert!(error.contains("answers"), "{op}: {error}");
    }
}

#[test]
fn cache_hits_and_misses_are_counted_as_a_serial_walk_counts_them() {
    // The same text many times over in one batch is parsed once and found stored by the rest.
    let mut files: Vec<(String, String)> = (0..20)
        .map(|i| (format!("/w/same{i:02}.rs"), "fn same() {}\n".to_owned()))
        .collect();
    files.extend((0..20).map(|i| (format!("/w/own{i:02}.rs"), format!("fn own_{i}() {{}}\n"))));
    let fs = BatchFs::new(&files);
    let store = Arc::new(InMemoryParseBlobStore::new());
    let stats = cached(&store).index_workspace(&fs, None).expect("indexed");
    assert_eq!(
        (stats.indexed, stats.cache_hits, stats.cache_misses),
        (40, 19, 21)
    );
    assert_eq!(store.blob_count(), 21);
    let mut again = cached(&store);
    let stats = again.index_workspace(&fs, None).expect("indexed");
    assert_eq!(
        (stats.indexed, stats.cache_hits, stats.cache_misses),
        (40, 40, 0)
    );
    assert_eq!(again.cache_stats(), (40, 0));
}

#[test]
fn a_parse_that_runs_out_of_time_is_not_stored() {
    // Close to the parse limit in size, far past its time limit.
    let slow = "fn f() { g(1, [2, 3], h(4)); }\n".repeat(32_000);
    let fs = BatchFs::new(&[("/w/slow.rs", slow.as_str())]);
    let store = Arc::new(InMemoryParseBlobStore::new());
    let stats = cached(&store).index_workspace(&fs, None).expect("indexed");
    assert_eq!((stats.indexed, stats.cache_misses), (1, 1));
    assert_eq!(store.blob_count(), 0);
    // Its harmless twin: a parse that ends in time is stored.
    let fs = BatchFs::new(&[("/w/quick.rs", "fn quick() {}")]);
    cached(&store).index_workspace(&fs, None).expect("indexed");
    assert_eq!(store.blob_count(), 1);
}

/// `count` files of twelve bytes each, flat under `/w`.
fn flat(count: usize) -> BatchFs {
    let files: Vec<(String, String)> = (0..count)
        .map(|i| (format!("/w/f{i:02}.rs"), format!("fn f{i:02}() {{}}\n")))
        .collect();
    BatchFs::new(&files)
}

fn limited(fs: &BatchFs, max_files: usize, max_bytes: usize) -> (WorkspaceCodeSearch, IndexStats) {
    let mut search = WorkspaceCodeSearch::new("/w")
        .expect("a root")
        .with_index_limits(max_files, max_bytes);
    let stats = search.index_workspace(fs, None).expect("indexed");
    (search, stats)
}

#[test]
fn a_walk_stops_at_the_file_limit_and_never_reads_the_files_past_it() {
    let fs = flat(20);
    let (search, stats) = limited(&fs, 5, usize::MAX);
    assert!(stats.capped);
    assert_eq!(stats.indexed, 5);
    assert_eq!(asked(&fs.reads).len(), 5, "no file past the limit is read");
    assert!(
        search.is_workspace_indexed(),
        "a capped walk is the index a search answers from"
    );

    // Its harmless twin: a workspace of exactly the limit has nothing left, so it is not capped.
    let fs = flat(5);
    let (search, stats) = limited(&fs, 5, usize::MAX);
    assert!(!stats.capped);
    assert_eq!(stats.indexed, 5);
    assert!(search.is_workspace_indexed());

    let fs = flat(READ_CHUNK + 40);
    let (_, stats) = limited(&fs, READ_CHUNK + 3, usize::MAX);
    assert!(stats.capped && stats.indexed == READ_CHUNK + 3);
    assert_eq!(asked(&fs.reads).len(), READ_CHUNK + 3);
    assert!(
        asked(&fs.stats).len() <= READ_CHUNK + 3 + STAT_CHUNK,
        "a flat folder is not stated past the limit"
    );
}

#[test]
fn a_walk_stops_at_the_byte_limit() {
    let fs = flat(10);
    let (search, stats) = limited(&fs, usize::MAX, 50);
    assert!(stats.capped);
    assert_eq!(stats.indexed, 4);
    assert_eq!(search.indexed_bytes(), 48);
    assert!(search.is_workspace_indexed());

    // Its harmless twin: text that adds up to the limit exactly fits.
    let fs = flat(5);
    let (search, stats) = limited(&fs, usize::MAX, 60);
    assert!(!stats.capped);
    assert_eq!((stats.indexed, search.indexed_bytes()), (5, 60));
    assert!(search.is_workspace_indexed());
}

#[test]
fn junk_folders_are_pruned_without_a_gitignore_and_never_listed_or_stated() {
    let fs = BatchFs::new(&[
        ("/w/src/lib.rs", "fn kept() {}"),
        ("/w/src/node_modules/deep.rs", "fn deep() {}"),
        ("/w/node_modules/a.rs", "fn a() {}"),
        ("/w/target/b.rs", "fn b() {}"),
        ("/w/.cache/c.rs", "fn c() {}"),
        ("/w/.cargo/d.rs", "fn d() {}"),
        ("/w/.venv/e.rs", "fn e() {}"),
    ]);
    let (search, stats) = index(&fs);
    assert_eq!((stats.indexed, stats.skipped_ignored), (1, 6));
    assert_eq!(search.search("kept", 10).len(), 1);
    for log in [&fs.lists, &fs.stats, &fs.reads] {
        let seen = asked(log);
        assert!(
            !seen
                .iter()
                .any(|at| ["node_modules", "target", ".cache", ".cargo", ".venv"]
                    .iter()
                    .any(|junk| at.contains(junk))),
            "{seen:?}"
        );
    }

    // A walk that starts in one still reads it.
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    let stats = search
        .index_subtree(&fs, None, "/w/target")
        .expect("indexed");
    assert_eq!(stats.indexed, 1);
}

/// Three read batches of text that repeats across them: a hundred copies of one file and a hundred of their own.
fn repeating_tree() -> BatchFs {
    let mut files: Vec<(String, String)> = (0..100)
        .map(|i| (format!("/w/dup{i:03}.rs"), "fn dup() {}\n".to_owned()))
        .collect();
    files.extend((0..100).map(|i| (format!("/w/own{i:03}.rs"), format!("fn own_{i}() {{}}\n"))));
    BatchFs::new(&files)
}

#[test]
fn a_walk_over_many_batches_counts_the_cache_the_same_on_every_run() {
    let fs = repeating_tree();
    let mut runs = Vec::new();
    for _ in 0..4 {
        let store = Arc::new(InMemoryParseBlobStore::new());
        let mut search = cached(&store);
        let stats = search.index_workspace(&fs, None).expect("indexed");
        assert_eq!(store.blob_count(), 101);
        runs.push((stats, search.indexed_paths(|_| true), search.indexed_bytes()));
    }
    let (stats, files, _) = &runs[0];
    // The first copy is the only dup parsed, wherever the batches fall; the rest find it stored.
    assert_eq!(
        (stats.indexed, stats.cache_hits, stats.cache_misses),
        (200, 99, 101)
    );
    assert_eq!(files.len(), 200);
    assert!(sizes(&fs.reads).len() >= 3, "{:?}", sizes(&fs.reads));
    assert!(runs.iter().all(|run| run == &runs[0]));
}

#[test]
fn a_walk_that_fails_after_its_pool_started_ends_and_frees_the_parsers_it_made() {
    // The first batch of unique files is parsed by the pool; the listing of the next folder then fails the walk.
    let mut files: Vec<(String, String)> = (0..READ_CHUNK + 6)
        .map(|i| (format!("/w/f{i:02}.rs"), format!("fn f{i:02}() {{}}\n")))
        .collect();
    files.push(("/w/zz/x.rs".into(), "fn x() {}\n".into()));
    let mut fs = BatchFs::new(&files);
    fs.failing
        .insert("/w/zz".into(), FsErrorKind::InvalidArgument);
    // A parse made on this thread, as a walk's single-file batch makes one.
    analyze_file("/w/a.rs", "fn a() {}");
    assert!(thread_parser_count() > 0);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    assert!(search.index_workspace(&fs, None).is_err());
    assert_eq!(
        sizes(&fs.reads).first(),
        Some(&READ_CHUNK),
        "the pool had work"
    );
    assert_eq!(
        thread_parser_count(),
        0,
        "the walk's end frees this thread's parsers"
    );
}

#[test]
fn a_walk_capped_after_its_pool_started_ends_with_what_fit() {
    let fs = repeating_tree();
    let (search, stats) = limited(&fs, READ_CHUNK + 5, usize::MAX);
    assert!(stats.capped);
    assert_eq!(stats.indexed, READ_CHUNK + 5);
    assert_eq!(search.index.len(), READ_CHUNK + 5);
    let (_, stats) = limited(&fs, usize::MAX, 12 * (READ_CHUNK + 1));
    assert!(stats.capped);
    assert_eq!(stats.indexed, READ_CHUNK + 1);
}

#[test]
fn the_pool_answers_in_place_and_joins_every_thread_on_drop() {
    let items: Vec<ParseItem> = (0..20)
        .map(|at| {
            (
                at,
                format!("/w/f{at}.rs"),
                Arc::from(format!("fn f{at}() {{}}\n")),
                None,
            )
        })
        .collect();
    let mut pool = ParsePool::new(None, 1 << 20, WalkMode::Full);
    let mut answers = pool.run(items);
    answers.sort_by_key(|(at, _)| *at);
    assert_eq!(answers.len(), 20);
    for (position, (at, prepared)) in answers.iter().enumerate() {
        assert_eq!(*at, position);
        assert_eq!(
            prepared.as_ref().and_then(|p| p.doc.as_ref()).map(|doc| doc.path().to_owned()),
            Some(format!("/w/f{at}.rs"))
        );
    }
    assert!(!pool.threads.is_empty() && pool.threads.len() <= parse_thread_cap());
    assert_eq!(MAX_PARSE_THREADS, 8);
    assert_eq!(parse_thread_cap_for(1), 1);
    assert_eq!(parse_thread_cap_for(2), 1);
    assert_eq!(parse_thread_cap_for(4), 2);
    assert_eq!(parse_thread_cap_for(8), 4);
    assert_eq!(parse_thread_cap_for(16), 8);
    assert_eq!(parse_thread_cap_for(64), 8);
    // Each thread holds the queue, so it is gone only once every thread has ended and been joined.
    let queue = Arc::downgrade(&pool.queue);
    drop(pool);
    assert!(queue.upgrade().is_none());
    // A pool never asked to run starts no thread.
    assert!(ParsePool::new(None, 1 << 20, WalkMode::Full).threads.is_empty());
}

/// A store whose lookup waits, within a second, for another lookup to be running at the same time.
#[derive(Default)]
struct MeetingStore {
    inside: AtomicUsize,
    met: AtomicUsize,
}

impl ParseBlobStore for MeetingStore {
    fn get_blob(&self, _: &BlobKey) -> Option<AstFileAnalysis> {
        self.inside.fetch_add(1, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(1);
        while self.inside.load(Ordering::SeqCst) < 2 && Instant::now() < until {
            thread::yield_now();
        }
        if self.inside.load(Ordering::SeqCst) >= 2 {
            self.met.fetch_add(1, Ordering::SeqCst);
        }
        None
    }
    fn put_blob(&self, _: &BlobKey, _: &AstFileAnalysis) {}
    fn load_manifest(&self, _: &str) -> Option<MerkleManifest> {
        None
    }
    fn save_manifest(&self, _: &str, _: &MerkleManifest) {}
}

#[test]
fn the_pool_parses_distinct_files_on_two_threads_at_once() {
    let store = Arc::new(MeetingStore::default());
    let dynamic: Arc<dyn ParseBlobStore> = store.clone();
    let items: Vec<ParseItem> = (0..2)
        .map(|at| {
            (
                at,
                format!("/w/f{at}.rs"),
                Arc::from(format!("fn f{at}() {{}}\n")),
                None,
            )
        })
        .collect();
    let answers = ParsePool::new(Some(dynamic), 1 << 20, WalkMode::Full).run(items);
    assert_eq!(answers.len(), 2);
    assert_eq!(
        store.met.load(Ordering::SeqCst),
        2,
        "both lookups ran while the other was inside"
    );
}

#[test]
fn readable_text_preserves_valid_sha256_digest_and_falls_back_on_lossy_or_malformed() {
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    let mut stats = IndexStats::default();
    let sentinel = "a".repeat(64);
    let ok = Contents {
        bytes: b"pub fn sample() {}\n".to_vec(),
        digest: format!("sha256:{sentinel}"),
        media_type: String::new(),
    };
    let (text, sha) = search
        .readable_text(Ok(ok), &mut stats)
        .unwrap()
        .expect("readable");
    assert_eq!(text, "pub fn sample() {}\n");
    assert_eq!(
        sha,
        hex32(&sentinel),
        "valid UTF-8 with sha256:<hex64> preserves precomputed digest"
    );

    // Verify prepare_walk_file_with_sha256 uses the precomputed digest directly without re-hashing.
    let store = Arc::new(InMemoryParseBlobStore::new());
    let dyn_store: Arc<dyn ParseBlobStore> = store.clone();
    let prepared = prepare_walk_file_with_sha256(
        Some(&dyn_store),
        1 << 20,
        "src/lib.rs".into(),
        Arc::from(text),
        sha,
    );
    assert!(search.insert_walk_prepared(prepared, &mut stats));
    assert_eq!(
        search.file_sha256("src/lib.rs"),
        Some(format!("sha256:{sentinel}").as_str())
    );

    // Non-UTF-8 bytes (lossy replacement changes bytes) must drop precomputed digest so replacement text is hashed.
    let lossy = Contents {
        bytes: vec![b'x', 0xff, b'y'],
        digest: format!("sha256:{sentinel}"),
        media_type: String::new(),
    };
    let (_, lossy_sha) = search
        .readable_text(Ok(lossy), &mut stats)
        .unwrap()
        .expect("readable");
    assert_eq!(
        lossy_sha, None,
        "lossy UTF-8 replacement must not reuse raw byte digest"
    );

    // Malformed digest falls back cleanly to None.
    let bad_digest = Contents {
        bytes: b"fn ok() {}\n".to_vec(),
        digest: "sha256:not-hex".to_owned(),
        media_type: String::new(),
    };
    let (_, bad_sha) = search
        .readable_text(Ok(bad_digest), &mut stats)
        .unwrap()
        .expect("readable");
    assert_eq!(bad_sha, None);
}

#[test]
fn cold_walk_with_external_backing_drops_doc_content_and_reads_verified() {
    use toshi_code_search::shard_store::{ContentBacking, InMemoryShardStore, IndexShardStore, ShardBytes};
    use toshi_code_search::sha256::sha256_bytes;

    struct MapBacking {
        files: std::collections::BTreeMap<String, String>,
    }
    impl ContentBacking for MapBacking {
        fn read_verified(&self, _root: &str, rel_path: &str, expected: &[u8; 32]) -> Option<String> {
            let text = self.files.get(rel_path)?;
            (sha256_bytes(text.as_bytes()) == *expected).then(|| text.clone())
        }
    }
    struct ExtStore {
        inner: InMemoryShardStore,
        backing: Arc<MapBacking>,
    }
    impl IndexShardStore for ExtStore {
        fn load_shard(&self, key: &str) -> Option<ShardBytes> { self.inner.load_shard(key) }
        fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes> { self.inner.store_shard(key, bytes) }
        fn load_opened_shard(&self, key: &str) -> Option<Arc<toshi_code_search::ImmutableShard>> { self.inner.load_opened_shard(key) }
        fn cache_opened_shard(&self, key: &str, shard: &Arc<toshi_code_search::ImmutableShard>) { self.inner.cache_opened_shard(key, shard) }
        fn content_backing(&self) -> Option<Arc<dyn ContentBacking>> { Some(Arc::clone(&self.backing) as Arc<dyn ContentBacking>) }
    }

    let body = format!("pub fn external_walk_marker() -> &'static str {{ \"{}\" }}\n", "x".repeat(1024));
    let mut map = std::collections::BTreeMap::new();
    map.insert("src/big.rs".to_owned(), body.clone());
    let ext_store = Arc::new(ExtStore { inner: InMemoryShardStore::new(), backing: Arc::new(MapBacking { files: map }) });
    let fs = MemFs::new(&[("/w/src/big.rs", body.as_str())]);

    let mut with_ext = WorkspaceCodeSearch::new("/w").unwrap().with_shard_store(ext_store);
    with_ext.index_workspace(&fs, None).unwrap();
    assert!(!with_ext.index.is_sealed(), "1 file stays unsealed");
    assert_eq!(with_ext.index.file_content("src/big.rs").as_deref(), Some(body.as_str()));
    assert!(!with_ext.search("external_walk_marker", 5).is_empty());

    let mut inline = WorkspaceCodeSearch::new("/w").unwrap();
    inline.index_workspace(&fs, None).unwrap();
    assert!(
        with_ext.estimated_heap_bytes() < inline.estimated_heap_bytes(),
        "external walk heap ({}) should be smaller than inline ({})",
        with_ext.estimated_heap_bytes(),
        inline.estimated_heap_bytes(),
    );
}

#[path = "walk_more_tests.rs"]
mod more;
