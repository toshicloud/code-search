//! A foreground full walk joins a sibling's active prewarm before consulting its shard.

use super::*;
use crate::disk::DiskFs;
use crate::disk::shard_store::DiskShardStore;
use crate::server::correctness_tests::TempRepo;
use crate::workspace::code_search::{AstFileAnalysis, PrewarmCoordinator};
use crate::workspace::parse_cache::{
    BlobKey, InMemoryParseBlobStore, MerkleManifest, ParseBlobStore,
};
use crate::workspace::shard_store::IndexShardStore;

struct PauseBeforeWalk {
    entered: mpsc::Sender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
    paused: AtomicBool,
}

impl ParseBlobStore for PauseBeforeWalk {
    fn get_blob(&self, _: &BlobKey) -> Option<AstFileAnalysis> {
        None
    }
    fn put_blob(&self, _: &BlobKey, _: &AstFileAnalysis) {}
    fn load_manifest(&self, _: &str) -> Option<MerkleManifest> {
        if !self.paused.swap(true, Ordering::AcqRel) {
            self.entered.send(()).unwrap();
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
        }
        None
    }
    fn save_manifest(&self, _: &str, _: &MerkleManifest) {}
}

#[test]
fn foreground_reopens_sibling_prewarm_without_parsing_again() {
    let main = TempRepo::new("foreground-main");
    for i in 0..65 {
        main.write(&format!("f{i}.rs"), &format!("fn seed_{i}() {{}}\n"));
    }
    main.init_git();
    let scratch = TempRepo::new("prewarm-linked");
    let linked = scratch.path().join("linked");
    let linked = linked.to_str().unwrap();
    main.git(&["worktree", "add", "-q", "--detach", linked]);
    let root = main.path().to_str().unwrap();
    let store = Arc::new(DiskShardStore::with_limits(
        scratch.path().join("cache"),
        4,
        1 << 24,
    ));
    let repo = store.repo_lineage_id(root).unwrap();
    assert_eq!(store.repo_lineage_id(linked).unwrap(), repo);
    let (entered, start) = mpsc::channel();
    let (resume, wait) = mpsc::channel();
    let pause = Arc::new(PauseBeforeWalk {
        entered,
        resume: Mutex::new(wait),
        paused: AtomicBool::new(false),
    });
    let background = store.clone();
    let prewarmer = Arc::new(SessionPrewarmer::new(
        Duration::ZERO,
        2,
        4,
        4,
        Arc::new(|_, _| true),
        Arc::new(SharedWorkspacePool::default()),
        Arc::new(move |path| {
            Ok(WorkspaceCodeSearch::new(path)?
                .with_shard_store(background.clone())
                .with_parse_cache(pause.clone()))
        }),
    ));
    assert_eq!(prewarmer.enqueue(linked, true), EnqueueOutcome::Queued);
    start.recv_timeout(Duration::from_secs(5)).unwrap();
    let coord = pool::BundlePrewarmCoordinator(prewarmer.clone());
    let policy = ReadPolicy::default();
    let partition = crate::workspace::policy_partition(Some(&policy));
    let mut index = WorkspaceCodeSearch::new(root)
        .unwrap()
        .with_shard_store(store)
        .with_parse_cache(Arc::new(InMemoryParseBlobStore::new()));
    let disk = DiskFs::open(root).unwrap();
    let (joined, waiter) = mpsc::channel();
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            coord.walk_foreground(&mut index, &disk, Some(&policy), None, &|| {
                if repo_seed::shared_repo_seed_gate().has_waiter(&repo, &partition) {
                    let _ = joined.send(());
                }
                false
            })
        });
        let waiting = waiter.recv_timeout(Duration::from_secs(5));
        resume.send(()).unwrap();
        waiting.expect("foreground must wait on the prewarm's repository slot");
        let stats = handle.join().unwrap().unwrap();
        assert_eq!(stats.indexed, 65);
        assert_eq!(
            (stats.cache_hits, stats.cache_misses),
            (0, 0),
            "reopen without parsing"
        );
    });
    prewarmer.wait_idle();
    assert!(coord.lookup_ready(linked, Some(&policy)).is_some());
    assert!(index.has_file("f42.rs"));
}
