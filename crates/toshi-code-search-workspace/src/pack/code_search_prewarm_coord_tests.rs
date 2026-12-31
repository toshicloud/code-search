//! PR-CS3B stage 1: the foreground joins publication, but still verifies shared hits.
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;
use crate::code_search::PrewarmCoordinator;
use crate::pack::fs::test_fs::MemFs;

type Index = Arc<RwLock<WorkspaceCodeSearch>>;

const FILE: (&str, &str) = ("/w/live.rs", "pub fn prewarm_needle() {}\n");

fn empty(root: &str) -> Index {
    Arc::new(RwLock::new(WorkspaceCodeSearch::new(root).unwrap()))
}

fn built(files: &[(&str, &str)]) -> WorkspaceCodeSearch {
    let mut index = WorkspaceCodeSearch::new("/w").unwrap();
    index.index_workspace(&MemFs::new(files), None).unwrap();
    index
}

enum Publication {
    Ready(Index),
    Pending(Index),
    Cancel,
    Missing,
}

struct Coordinator {
    publication: Publication,
    lookups: AtomicUsize,
    waits: AtomicUsize,
    cancelled: AtomicBool,
}

impl Coordinator {
    fn new(publication: Publication) -> Arc<Self> {
        Arc::new(Self {
            publication,
            lookups: AtomicUsize::new(0),
            waits: AtomicUsize::new(0),
            cancelled: AtomicBool::new(false),
        })
    }

    fn calls(&self) -> (usize, usize) {
        (
            self.lookups.load(Ordering::Relaxed),
            self.waits.load(Ordering::Relaxed),
        )
    }

    fn ask(self: &Arc<Self>, startup: &Index, fs: &MemFs, policy: Option<&ReadPolicy>) -> Outcome {
        self.ask_with_mode(startup, fs, policy, None)
    }

    fn ask_with_mode(
        self: &Arc<Self>,
        startup: &Index,
        fs: &MemFs,
        policy: Option<&ReadPolicy>,
        mode: Option<&str>,
    ) -> Outcome {
        let cache = CodeSearchCache::default().with_prewarm_coordinator(self.clone());
        let args = CodeSearchArgs {
            query: "prewarm_needle".into(),
            mode: mode.map(str::to_owned),
            ..Default::default()
        };
        run_code_search_with_cancel(
            CodeSearchServices::indexes(startup, &cache),
            &args,
            fs,
            "s1",
            policy,
            Some("/w"),
            &|| self.cancelled.load(Ordering::Relaxed),
        )
    }
}

impl PrewarmCoordinator for Coordinator {
    fn lookup_ready(&self, root: &str, _: Option<&ReadPolicy>) -> Option<Index> {
        assert_eq!(root, "/w");
        self.lookups.fetch_add(1, Ordering::Relaxed);
        match &self.publication {
            Publication::Ready(index) => Some(index.clone()),
            _ => None,
        }
    }

    fn wait_or_cancel_in_flight(
        &self,
        root: &str,
        _: Option<&ReadPolicy>,
        cancel: &dyn Fn() -> bool,
    ) -> Option<Index> {
        assert_eq!(root, "/w");
        assert!(!cancel());
        self.waits.fetch_add(1, Ordering::Relaxed);
        match &self.publication {
            Publication::Ready(_) => panic!("ready lookup must not wait"),
            Publication::Pending(index) => {
                // Publish synchronously: a foreground read lock would prevent installation.
                let walk = built(&[FILE]);
                assert!(index.try_write().unwrap().install_prewarmed(walk));
                Some(index.clone())
            }
            Publication::Cancel => {
                self.cancelled.store(true, Ordering::Relaxed);
                assert!(cancel());
                None
            }
            Publication::Missing => None,
        }
    }
}

#[test]
fn edit_invalidates_the_ready_pool_before_searching_a_new_file() {
    struct Pool(std::sync::Mutex<Option<Index>>);
    impl PrewarmCoordinator for Pool {
        fn invalidate_paths(&self, paths: &[&str]) {
            assert_eq!(paths, ["/repo/new.rs"]);
            self.0.lock().unwrap().take();
        }

        fn lookup_ready(&self, root: &str, _: Option<&ReadPolicy>) -> Option<Index> {
            assert_eq!(root, "/repo");
            self.0.lock().unwrap().clone()
        }

        fn wait_or_cancel_in_flight(
            &self,
            _: &str,
            _: Option<&ReadPolicy>,
            _: &dyn Fn() -> bool,
        ) -> Option<Index> {
            None
        }
    }

    let old = ("/repo/old.rs", "fn old() {}");
    let stale = empty("/repo");
    stale
        .write()
        .unwrap()
        .index_workspace(&MemFs::new(&[old]), None)
        .unwrap();
    let pool = Arc::new(Pool(std::sync::Mutex::new(Some(stale))));
    let cache = CodeSearchCache::default().with_prewarm_coordinator(pool.clone());
    cache.evict_other_sessions("s1", ["/repo/new.rs"]);
    assert!(pool.0.lock().unwrap().is_none());
    let fs = MemFs::new(&[old, ("/repo/new.rs", FILE.1)]);
    let args = CodeSearchArgs {
        query: "prewarm_needle".into(),
        ..Default::default()
    };
    let result = run_code_search_with_cancel(
        CodeSearchServices::indexes(&empty("/startup"), &cache),
        &args,
        &fs,
        "s2",
        None,
        Some("/repo"),
        &|| false,
    )
    .unwrap();
    assert!(result.text.contains("new.rs"), "{}", result.text);
}

#[test]
fn ready_pool_checks_policy_and_reads_back_changed_and_deleted_hits_without_walking() {
    let denied = ("/w/private.rs", "pub fn prewarm_needle() { secret(); }\n");
    let index = built(&[
        FILE,
        denied,
        ("/w/drift.rs", "pub fn prewarm_needle() { stale(); }\n"),
        ("/w/gone.rs", "pub fn prewarm_needle() { deleted(); }\n"),
    ]);
    let coord = Coordinator::new(Publication::Ready(Arc::new(RwLock::new(index))));
    let fs = MemFs::new(&[FILE, denied, ("/w/drift.rs", "pub fn replacement() {}\n")]);
    let policy = ReadPolicy {
        read_denies: vec![denied.0.into()],
        ..Default::default()
    };
    let text = coord
        .ask(&empty("/startup"), &fs, Some(&policy))
        .unwrap()
        .text;
    assert_eq!(coord.calls(), (1, 0));
    assert!(text.contains("live.rs"), "{text}");
    for hidden in [
        "private.rs",
        "secret",
        "drift.rs",
        "stale",
        "gone.rs",
        "deleted",
    ] {
        assert!(!text.contains(hidden), "{text}");
    }
    assert!(!fs.touched(denied.0));
    assert!(fs.touched("/w/drift.rs") && fs.touched("/w/gone.rs"));
    assert!(!fs.touched("list "), "{:?}", fs.calls());
}

#[test]
fn pending_publishes_to_startup_or_pool_without_a_foreground_walk() {
    // Trace queries always join an in-flight prewarm before touching the filesystem.
    for startup_root in ["/w", "/startup"] {
        let index = empty("/w");
        let startup = if startup_root == "/w" {
            index.clone()
        } else {
            empty(startup_root)
        };
        let coord = Coordinator::new(Publication::Pending(index));
        let fs = MemFs::new(&[FILE]);
        let text = coord
            .ask_with_mode(&startup, &fs, None, Some("trace"))
            .unwrap()
            .text;
        assert!(text.contains("live.rs"), "{text}");
        assert_eq!(coord.calls(), (usize::from(startup_root != "/w"), 1));
        assert!(!fs.touched("list "), "{:?}", fs.calls());
    }
    // Small-repo auto queries fall below the lazy threshold and still join the in-flight prewarm.
    for startup_root in ["/w", "/startup"] {
        let index = empty("/w");
        let startup = if startup_root == "/w" {
            index.clone()
        } else {
            empty(startup_root)
        };
        let coord = Coordinator::new(Publication::Pending(index));
        let fs = MemFs::new(&[FILE]);
        let text = coord.ask(&startup, &fs, None).unwrap().text;
        assert!(text.contains("live.rs"), "{text}");
        assert_eq!(coord.calls(), (usize::from(startup_root != "/w"), 1));
    }
}

#[test]
fn cancellation_during_either_wait_never_starts_a_walk() {
    // Trace queries wait before touching the filesystem, so cancellation leaves zero FS calls.
    for startup_root in ["/w", "/startup"] {
        let coord = Coordinator::new(Publication::Cancel);
        let fs = MemFs::new(&[FILE]);
        let outcome = coord.ask_with_mode(&empty(startup_root), &fs, None, Some("trace"));
        assert_eq!(outcome, Err(Failure::Host(FsError::cancelled())));
        assert_eq!(coord.calls(), (usize::from(startup_root != "/w"), 1));
        assert!(fs.calls().is_empty());
    }
    // Small-repo auto queries also cancel cleanly when joining the deferred prewarm wait.
    for startup_root in ["/w", "/startup"] {
        let coord = Coordinator::new(Publication::Cancel);
        let fs = MemFs::new(&[FILE]);
        let outcome = coord.ask(&empty(startup_root), &fs, None);
        assert_eq!(outcome, Err(Failure::Host(FsError::cancelled())));
        assert_eq!(coord.calls(), (usize::from(startup_root != "/w"), 1));
        assert!(fs.reads().is_empty());
    }
}

#[test]
fn cold_auto_search_above_lazy_threshold_skips_in_flight_wait_and_triggers_background_prewarm() {
    let _guard = super::lazy::LazyMinFilesGuard::set(4);
    struct NonBlockingCoord {
        waits: AtomicUsize,
        bg: AtomicUsize,
    }
    impl PrewarmCoordinator for NonBlockingCoord {
        fn lookup_ready(&self, _: &str, _: Option<&ReadPolicy>) -> Option<Index> {
            None
        }
        fn wait_or_cancel_in_flight(
            &self,
            _: &str,
            _: Option<&ReadPolicy>,
            _: &dyn Fn() -> bool,
        ) -> Option<Index> {
            self.waits.fetch_add(1, Ordering::Relaxed);
            panic!("cold lazy search must not block on wait_or_cancel_in_flight")
        }
        fn start_background_prewarm(&self, root: &str, policy: Option<&ReadPolicy>) {
            assert_eq!(root, "/w");
            assert!(policy.is_some());
            self.bg.fetch_add(1, Ordering::Relaxed);
        }
    }

    let mut files = vec![("/w/live.rs".to_owned(), FILE.1.to_owned())];
    for i in 0..5 {
        files.push((format!("/w/f{i}.rs"), format!("pub fn other_{i}() {{}}\n")));
    }
    let fs = MemFs::from_owned(&files);
    let coord = Arc::new(NonBlockingCoord {
        waits: AtomicUsize::new(0),
        bg: AtomicUsize::new(0),
    });
    let cache = CodeSearchCache::default().with_prewarm_coordinator(coord.clone());
    let policy = ReadPolicy::default();
    let args = CodeSearchArgs {
        query: "prewarm_needle".into(),
        ..Default::default()
    };
    for startup_root in ["/w", "/startup"] {
        let out = run_code_search_with_cancel(
            CodeSearchServices::indexes(&empty(startup_root), &cache),
            &args,
            &fs,
            "s1",
            Some(&policy),
            Some("/w"),
            &|| false,
        )
        .unwrap();
        assert!(out.text.contains("live.rs"), "{startup_root}: {}", out.text);
    }
    assert_eq!(coord.waits.load(Ordering::Relaxed), 0);
    assert_eq!(coord.bg.load(Ordering::Relaxed), 2);
}

#[test]
fn query2_in_same_session_adopts_completed_pool_index_after_cold_lazy_query1() {
    let _guard = super::lazy::LazyMinFilesGuard::set(4);
    struct CompletingPoolCoord {
        ready: std::sync::Mutex<Option<Index>>,
        lookups: AtomicUsize,
        bg_calls: AtomicUsize,
    }
    impl PrewarmCoordinator for CompletingPoolCoord {
        fn lookup_ready(&self, root: &str, _: Option<&ReadPolicy>) -> Option<Index> {
            assert_eq!(root, "/w");
            self.lookups.fetch_add(1, Ordering::Relaxed);
            self.ready.lock().unwrap().clone()
        }
        fn wait_or_cancel_in_flight(
            &self,
            _: &str,
            _: Option<&ReadPolicy>,
            _: &dyn Fn() -> bool,
        ) -> Option<Index> {
            panic!("neither lazy query 1 nor warm query 2 should block on in-flight wait")
        }
        fn start_background_prewarm(&self, root: &str, policy: Option<&ReadPolicy>) {
            assert_eq!(root, "/w");
            assert!(policy.is_some());
            self.bg_calls.fetch_add(1, Ordering::Relaxed);
        }
    }

    let mut files = vec![("/w/live.rs".to_owned(), FILE.1.to_owned())];
    for i in 0..5 {
        files.push((format!("/w/f{i}.rs"), format!("pub fn other_{i}() {{}}\n")));
    }
    let coord = Arc::new(CompletingPoolCoord {
        ready: std::sync::Mutex::new(None),
        lookups: AtomicUsize::new(0),
        bg_calls: AtomicUsize::new(0),
    });
    let cache = CodeSearchCache::default().with_prewarm_coordinator(coord.clone());
    let startup = empty("/startup");
    let policy = ReadPolicy::default();
    let args = CodeSearchArgs {
        query: "prewarm_needle".into(),
        ..Default::default()
    };

    // Query 1 on non-startup workspace: runs Lazy-AST (leaves unindexed session cache entry)
    // and kicks off async background prewarm.
    let fs1 = MemFs::from_owned(&files);
    let out1 = run_code_search_with_cancel(
        CodeSearchServices::indexes(&startup, &cache),
        &args,
        &fs1,
        "s1",
        Some(&policy),
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(out1.text.contains("live.rs"), "{}", out1.text);
    assert_eq!(coord.lookups.load(Ordering::Relaxed), 1);
    assert_eq!(coord.bg_calls.load(Ordering::Relaxed), 1);

    // Background prewarm finishes and publishes a full index to the shared pool.
    let mut warmed = WorkspaceCodeSearch::new("/w").unwrap();
    warmed.index_workspace(&MemFs::from_owned(&files), None).unwrap();
    *coord.ready.lock().unwrap() = Some(Arc::new(RwLock::new(warmed)));

    // Query 2 in the SAME session MUST adopt the ready pooled index with ZERO list() calls.
    let fs2 = MemFs::from_owned(&files);
    let out2 = run_code_search_with_cancel(
        CodeSearchServices::indexes(&startup, &cache),
        &args,
        &fs2,
        "s1",
        Some(&policy),
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(out2.text.contains("live.rs"), "{}", out2.text);
    assert_eq!(coord.lookups.load(Ordering::Relaxed), 2);
    assert_eq!(
        coord.bg_calls.load(Ordering::Relaxed),
        1,
        "warm Query 2 must not re-run lazy search or re-trigger background prewarm"
    );
    assert!(
        !fs2.touched("list "),
        "warm Query 2 must adopt ready pool without listing: {:?}",
        fs2.calls()
    );
}

#[test]
fn missing_or_unusable_pool_entry_falls_back_to_the_session_walk() {
    for publication in [Publication::Missing, Publication::Ready(empty("/w"))] {
        let coord = Coordinator::new(publication);
        let fs = MemFs::new(&[FILE]);
        let text = coord.ask(&empty("/startup"), &fs, None).unwrap().text;
        assert!(text.contains("live.rs"), "{text}");
        assert_eq!(fs.count("list /w"), 1);
    }
}
