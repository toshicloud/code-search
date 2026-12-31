//! Tests for debounced, `should_prewarm`-gated, concurrency-bounded session `cwd` pre-warming.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, RwLock};
use std::time::Duration;

use crate::workspace::FsError;
use crate::workspace::code_search::{AstFileAnalysis, WorkspaceCodeSearch};
use crate::workspace::pack::fs::{Contents, Fs, Stat};
use crate::workspace::parse_cache::{
    BlobKey, LayeredParseBlobStore, MerkleManifest, ParseBlobStore,
};
use crate::workspace::shard_store::IndexShardStore;

use super::guard::is_prewarm_eligible_dir_with_home;
use super::reaper::{ReapWindow, SharedIndexes, idle_advise_threshold, reap_once_with};
use super::*;
use crate::disk::DiskFs;
use crate::disk::parse_cache::DiskParseBlobStore;
use crate::disk::shard_store::{DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES, DiskShardStore};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "toshi-session-prewarm-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(std::fs::canonicalize(&path).expect("canonical temp dir"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct SpyParseStore {
    inner: Arc<LayeredParseBlobStore>,
    clears: Arc<AtomicUsize>,
}

impl ParseBlobStore for SpyParseStore {
    fn get_blob(&self, key: &BlobKey) -> Option<AstFileAnalysis> {
        self.inner.get_blob(key)
    }

    fn put_blob(&self, key: &BlobKey, analysis: &AstFileAnalysis) {
        self.inner.put_blob(key, analysis);
    }

    fn load_manifest(&self, workspace_id: &str) -> Option<MerkleManifest> {
        self.inner.load_manifest(workspace_id)
    }

    fn save_manifest(&self, workspace_id: &str, manifest: &MerkleManifest) {
        self.inner.save_manifest(workspace_id, manifest);
    }

    fn clear_memory(&self) {
        self.clears.fetch_add(1, Ordering::AcqRel);
        self.inner.clear_memory();
    }
}

/// [`DiskFs`] wrapper that stamps `sha256:` content digests on `stat` (matching `toshi.backend-runtime`'s local
/// backend) and counts `read` calls to prove Turn 1 reopens the pre-warmed base shard without reading source files.
struct DigestDiskFs {
    inner: DiskFs,
    reads: AtomicUsize,
}

impl Fs for DigestDiskFs {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        self.inner.stat(path)
    }

    fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
        self.inner.stat_batch(paths)
    }

    fn read(&self, path: &str) -> Result<Contents, FsError> {
        self.reads.fetch_add(1, Ordering::AcqRel);
        self.inner.read(path)
    }

    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        self.reads.fetch_add(paths.len(), Ordering::AcqRel);
        self.inner.read_batch(paths)
    }

    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        self.inner.list(path)
    }

    fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
        self.inner.list_batch(paths)
    }

    fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
        self.inner.write(path, bytes, if_digest)
    }

    fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
        self.inner.delete(path, if_digest)
    }
}

/// A wrapper simulating a backend that omits `stat.digest`, verifying parse-cache hits without shard reopen.
struct NoDigestDiskFs(DiskFs);

impl Fs for NoDigestDiskFs {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        Ok(self.0.stat(path)?.map(|mut stat| {
            stat.digest.clear();
            stat
        }))
    }

    fn read(&self, path: &str) -> Result<Contents, FsError> {
        self.0.read(path)
    }

    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        self.0.list(path)
    }

    fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
        self.0.write(path, bytes, if_digest)
    }

    fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
        self.0.delete(path, if_digest)
    }
}

fn make_caches(
    cache_dir: &Path,
) -> (
    Arc<dyn ParseBlobStore>,
    Arc<dyn IndexShardStore>,
    Arc<AtomicUsize>,
) {
    let disk_parse: Arc<dyn ParseBlobStore> =
        Arc::new(DiskParseBlobStore::new(cache_dir.to_path_buf()));
    let layered = Arc::new(LayeredParseBlobStore::with_memory_limits(
        Some(disk_parse),
        256,
        4 * 1024 * 1024,
    ));
    let clears = Arc::new(AtomicUsize::new(0));
    let parse_store: Arc<dyn ParseBlobStore> = Arc::new(SpyParseStore {
        inner: layered,
        clears: Arc::clone(&clears),
    });
    let shard_store: Arc<dyn IndexShardStore> = Arc::new(DiskShardStore::with_limits(
        cache_dir.to_path_buf(),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    ));
    (parse_store, shard_store, clears)
}

#[test]
fn eligible_project_root_prewarms_shared_parse_and_shard_caches_without_blocking() {
    let home = TempDir::new("home");
    let repo = TempDir::new("repo");
    let cache = TempDir::new("cache");
    std::fs::write(repo.0.join(".git"), "").unwrap();
    std::fs::create_dir_all(repo.0.join("src")).unwrap();
    // 65 files crosses `SHARD_MIN_FILES` (64) so both parse blobs and a sealed base shard are written.
    for i in 0..65 {
        std::fs::write(
            repo.0.join(format!("src/mod_{i}.rs")),
            format!("pub fn session_prewarm_symbol_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }

    let (parse_store, shard_store, _) = make_caches(&cache.0);
    let root = repo.0.to_str().unwrap().to_owned();
    let home_dir = home.0.clone();
    let parse_for_walk = Arc::clone(&parse_store);
    let shard_for_walk = Arc::clone(&shard_store);
    let prewarmer = SessionPrewarmer::new(
        Duration::from_secs(60),
        2,
        16,
        16,
        Arc::new(move |real, dir| is_prewarm_eligible_dir_with_home(real, dir, Some(&home_dir))),
        Arc::new(SharedWorkspacePool::default()),
        Arc::new(move |r| {
            Ok(WorkspaceCodeSearch::new(r)?
                .with_parse_cache(Arc::clone(&parse_for_walk))
                .with_shard_store(Arc::clone(&shard_for_walk)))
        }),
    );

    assert_eq!(prewarmer.enqueue(&root, true), EnqueueOutcome::Queued);
    prewarmer.wait_idle();

    // Verify MerkleManifest and base shard were written to the shared stores.
    // Under the partition of the policy the walk ran with, and no other.
    let policy = ReadPolicy::default();
    let partition = crate::workspace::policy_partition(Some(&policy));
    assert!(
        parse_store
            .load_manifest(&manifest_id(&root, None))
            .is_none()
    );
    let workspace_id = manifest_id(&root, partition.as_deref());
    let manifest = parse_store
        .load_manifest(&workspace_id)
        .expect("manifest saved by prewarm");
    assert_eq!(manifest.files.len(), 65);
    let shards: Vec<_> = std::fs::read_dir(cache.0.join("shards"))
        .expect("shards folder created")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tshidx"))
        .collect();
    assert_eq!(shards.len(), 1, "sealed base shard written for >= 64 files");

    // Turn 1 with stat digests (production local backend): reopens the sealed base shard with ZERO file reads!
    let digest_fs = DigestDiskFs {
        inner: DiskFs::from_canonical(&root, repo.0.clone()).unwrap(),
        reads: AtomicUsize::new(0),
    };
    let mut turn1_reopen = WorkspaceCodeSearch::new(&root)
        .unwrap()
        .with_parse_cache(Arc::clone(&parse_store))
        .with_shard_store(Arc::clone(&shard_store));
    let stats_reopen = turn1_reopen
        .index_workspace(&digest_fs, Some(&policy))
        .unwrap();
    assert_eq!(stats_reopen.indexed, 65);
    assert_eq!(
        digest_fs.reads.load(Ordering::Acquire),
        0,
        "Turn 1 reopens sealed base shard with zero reads"
    );
    assert!(
        !turn1_reopen
            .search("session_prewarm_symbol_42", 5)
            .is_empty()
    );

    // Turn 1 without stat digests: still hits 100% prewarmed AST parses with zero cold parses.
    let mut turn1_parse = WorkspaceCodeSearch::new(&root)
        .unwrap()
        .with_parse_cache(Arc::clone(&parse_store))
        .with_shard_store(Arc::clone(&shard_store));
    let stats = turn1_parse
        .index_workspace(
            &NoDigestDiskFs(DiskFs::from_canonical(&root, repo.0.clone()).unwrap()),
            None,
        )
        .unwrap();
    assert_eq!(stats.indexed, 65);
    assert_eq!(
        stats.cache_hits, 65,
        "Turn 1 hits 100% prewarmed AST parses"
    );
    assert_eq!(stats.cache_misses, 0, "Turn 1 parses zero files cold");

    // Unified startup/session shared index: unindexed slot gets installed, and a second request skips walking.
    let pool = Arc::new(SharedWorkspacePool::default());
    let (shared_slot, _) = pool.startup(&repo.0, &root, WorkspaceCodeSearch::new(&root).unwrap());
    let walks = Arc::new(AtomicUsize::new(0));
    let walks_cb = Arc::clone(&walks);
    let shared_prewarmer = SessionPrewarmer::new(
        Duration::ZERO,
        2,
        16,
        16,
        Arc::new(|_, _| true),
        pool,
        Arc::new(move |r| {
            walks_cb.fetch_add(1, Ordering::AcqRel);
            WorkspaceCodeSearch::new(r)
        }),
    );
    assert_eq!(
        shared_prewarmer.enqueue(&root, true),
        EnqueueOutcome::Queued
    );
    shared_prewarmer.wait_idle();
    assert!(shared_slot.read().unwrap().is_workspace_indexed());
    assert_eq!(walks.load(Ordering::Acquire), 1);

    assert_eq!(
        shared_prewarmer.enqueue(&root, true),
        EnqueueOutcome::Queued
    );
    shared_prewarmer.wait_idle();
    assert_eq!(
        walks.load(Ordering::Acquire),
        1,
        "already-indexed shared root is not walked again"
    );
}

#[test]
fn ineligible_roots_and_disabled_mode_are_skipped() {
    let home = TempDir::new("ineligible-home");
    let bare = TempDir::new("bare");
    let marked = TempDir::new("marked");
    std::fs::write(home.0.join(".git"), "").unwrap();
    std::fs::write(marked.0.join("Cargo.toml"), "").unwrap();

    let walks = Arc::new(AtomicUsize::new(0));
    let walks_cb = Arc::clone(&walks);
    let home_dir = home.0.clone();
    let prewarmer = SessionPrewarmer::new(
        Duration::from_secs(60),
        2,
        16,
        16,
        Arc::new(move |real, dir| is_prewarm_eligible_dir_with_home(real, dir, Some(&home_dir))),
        Arc::new(SharedWorkspacePool::default()),
        Arc::new(move |r| {
            walks_cb.fetch_add(1, Ordering::AcqRel);
            WorkspaceCodeSearch::new(r)
        }),
    );

    assert_eq!(
        prewarmer.enqueue(marked.0.to_str().unwrap(), false),
        EnqueueOutcome::SkippedDisabled
    );
    assert_eq!(prewarmer.enqueue("", true), EnqueueOutcome::SkippedInvalid);
    assert_eq!(
        prewarmer.enqueue("relative/path", true),
        EnqueueOutcome::SkippedInvalid
    );

    let missing = marked.0.join("does-not-exist");
    for cwd in [
        missing.to_str().unwrap(),
        home.0.to_str().unwrap(),
        "/tmp",
        bare.0.to_str().unwrap(),
    ] {
        assert_eq!(prewarmer.enqueue(cwd, true), EnqueueOutcome::Queued);
    }
    prewarmer.wait_idle();
    assert_eq!(
        walks.load(Ordering::Acquire),
        0,
        "ineligible roots never run a walk"
    );
}

#[test]
fn repeated_create_session_deduplicates_and_bounds_concurrency_and_queue() {
    let home = TempDir::new("dedup-home");
    let repo1 = TempDir::new("dedup-repo1");
    let repo2 = TempDir::new("dedup-repo2");
    let repo3 = TempDir::new("dedup-repo3");
    for (dir, marker, file, src) in [
        (&repo1, "Cargo.toml", "lib.rs", "pub fn one() {}\n"),
        (
            &repo2,
            "package.json",
            "index.js",
            "export function two() {}\n",
        ),
        (
            &repo3,
            "go.mod",
            "main.go",
            "package main\nfunc three() {}\n",
        ),
    ] {
        std::fs::write(dir.0.join(marker), "").unwrap();
        std::fs::write(dir.0.join(file), src).unwrap();
    }

    // max_concurrent = 1, max_pending = 1 tests in-flight dedup, bounded concurrency, and bounded queue!
    let walks = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let root1 = repo1.0.to_str().unwrap().to_owned();
    let root1_alias = format!("{root1}/.");
    let root2 = repo2.0.to_str().unwrap().to_owned();
    let root3 = repo3.0.to_str().unwrap().to_owned();

    let (walks_cb, active_cb, peak_cb) =
        (Arc::clone(&walks), Arc::clone(&active), Arc::clone(&peak));
    let (entered_cb, release_cb, first_root) =
        (Arc::clone(&entered), Arc::clone(&release), root1.clone());
    let home_dir = home.0.clone();
    let prewarmer = SessionPrewarmer::new(
        Duration::from_secs(60),
        1,
        1,
        16,
        Arc::new(move |real, dir| is_prewarm_eligible_dir_with_home(real, dir, Some(&home_dir))),
        Arc::new(SharedWorkspacePool::default()),
        Arc::new(move |r| {
            let now_active = active_cb.fetch_add(1, Ordering::AcqRel) + 1;
            peak_cb.fetch_max(now_active, Ordering::AcqRel);
            walks_cb.fetch_add(1, Ordering::AcqRel);
            if r == first_root {
                entered_cb.wait();
                release_cb.wait();
            }
            active_cb.fetch_sub(1, Ordering::AcqRel);
            WorkspaceCodeSearch::new(r)
        }),
    );

    // Enqueue repo1 (returns immediately without blocking) and wait until background thread enters factory.
    assert_eq!(prewarmer.enqueue(&root1, true), EnqueueOutcome::Queued);
    entered.wait();

    // Queue repo2 (fills max_pending = 1); duplicate repo2 is SkippedDuplicate; repo3 hits SkippedFull.
    assert_eq!(prewarmer.enqueue(&root2, true), EnqueueOutcome::Queued);
    assert_eq!(
        prewarmer.enqueue(&root2, true),
        EnqueueOutcome::SkippedDuplicate
    );
    assert_eq!(prewarmer.enqueue(&root3, true), EnqueueOutcome::SkippedFull);

    // Release repo1; background thread finishes repo1 then drains repo2 cleanly, never exceeding max_concurrent = 1.
    release.wait();
    prewarmer.wait_idle();
    assert_eq!(walks.load(Ordering::Acquire), 2);
    assert_eq!(
        peak.load(Ordering::Acquire),
        1,
        "concurrency never exceeded max_concurrent"
    );

    // Same root (raw and canonical alias) within debounce window -> deduplicated to 0 new walks.
    for path in [root1.as_str(), root1_alias.as_str()] {
        assert_eq!(prewarmer.enqueue(path, true), EnqueueOutcome::Queued);
        prewarmer.wait_idle();
    }
    assert_eq!(
        walks.load(Ordering::Acquire),
        2,
        "debounced root and alias do not re-walk"
    );
}

#[test]
fn open_dir_nofollow_refuses_symlink_in_ancestor_or_leaf() {
    let base = TempDir::new("symlink-check");
    let real_parent = base.0.join("real_parent");
    let leaf = real_parent.join("proj");
    std::fs::create_dir_all(&leaf).unwrap();
    let linked_parent = base.0.join("linked_parent");
    std::os::unix::fs::symlink(&real_parent, &linked_parent).unwrap();
    let linked_leaf = base.0.join("linked_leaf");
    std::os::unix::fs::symlink(&leaf, &linked_leaf).unwrap();

    assert!(
        open_dir_nofollow(&leaf).is_ok(),
        "canonical real path opens"
    );
    assert!(
        open_dir_nofollow(&linked_parent.join("proj")).is_err(),
        "symlinked ancestor component must fail closed"
    );
    assert!(
        open_dir_nofollow(&linked_leaf).is_err(),
        "symlinked leaf component must fail closed"
    );
}

#[test]
fn reap_idle_reclaims_session_prewarm_memory_after_ttl() {
    let repo = TempDir::new("reap-repo");
    let cache = TempDir::new("reap-cache");
    std::fs::write(repo.0.join(".git"), "").unwrap();
    std::fs::write(repo.0.join("lib.rs"), "pub fn reclaimable() {}\n").unwrap();

    let (parse_store, shard_store, clears) = make_caches(&cache.0);
    let root = repo.0.to_str().unwrap().to_owned();
    let walks = Arc::new(AtomicUsize::new(0));
    let (p, s, w) = (
        Arc::clone(&parse_store),
        Arc::clone(&shard_store),
        Arc::clone(&walks),
    );
    let prewarmer = SessionPrewarmer::new(
        Duration::from_secs(60),
        2,
        16,
        16,
        Arc::new(|_, _| true),
        Arc::new(SharedWorkspacePool::default()),
        Arc::new(move |r| {
            w.fetch_add(1, Ordering::AcqRel);
            Ok(WorkspaceCodeSearch::new(r)?
                .with_parse_cache(Arc::clone(&p))
                .with_shard_store(Arc::clone(&s)))
        }),
    );

    assert_eq!(prewarmer.enqueue(&root, true), EnqueueOutcome::Queued);
    prewarmer.wait_idle();
    assert_eq!(walks.load(Ordering::Acquire), 1);

    let shared: SharedIndexes = Mutex::new(Vec::new());
    let ttl = Duration::from_secs(600);
    let long = Duration::from_secs(3600);
    let win = |in_flight, idle| {
        move || ReapWindow {
            in_flight,
            idle,
            ttl,
        }
    };

    // While a pre-warm is in flight or idle < ttl, session prewarm memory stays warm.
    assert_eq!(
        reap_once_with(
            &shared,
            &prewarmer,
            win(1, long),
            WorkspaceCodeSearch::new,
            Some(parse_store.as_ref()),
            Some(shard_store.as_ref())
        ),
        (0, 0, false, 0)
    );
    assert_eq!(
        reap_once_with(
            &shared,
            &prewarmer,
            win(0, Duration::from_secs(5)),
            WorkspaceCodeSearch::new,
            Some(parse_store.as_ref()),
            Some(shard_store.as_ref()),
        ),
        (0, 0, false, 0)
    );
    assert_eq!(clears.load(Ordering::Acquire), 0);

    // Once idle >= ttl with nothing in flight, RAM parse cache & debounce state are cleared.
    assert_eq!(
        reap_once_with(
            &shared,
            &prewarmer,
            win(0, long),
            WorkspaceCodeSearch::new,
            Some(parse_store.as_ref()),
            Some(shard_store.as_ref())
        ),
        (0, 0, true, 0)
    );
    assert_eq!(clears.load(Ordering::Acquire), 1);

    // A second idle pass with no new prewarm does nothing redundant.
    assert_eq!(
        reap_once_with(
            &shared,
            &prewarmer,
            win(0, long),
            WorkspaceCodeSearch::new,
            Some(parse_store.as_ref()),
            Some(shard_store.as_ref())
        ),
        (0, 0, false, 0)
    );
    assert_eq!(clears.load(Ordering::Acquire), 1);

    // As in the daemon, reset the shared index too, before asking for the same root.
    let slot = prewarmer.runner.pool.lookup(&repo.0).unwrap();
    let live = Mutex::new(vec![(root.clone(), Arc::downgrade(&slot))]);
    assert_eq!(
        reaper::reap_in(&live, 0, long, ttl, WorkspaceCodeSearch::new).1,
        1
    );
    // Clearing debounce state lets a subsequent session re-warm the root cleanly.
    assert_eq!(prewarmer.enqueue(&root, true), EnqueueOutcome::Queued);
    prewarmer.wait_idle();
    assert_eq!(walks.load(Ordering::Acquire), 2);
}

#[test]
fn reap_idle_advises_live_shards_at_short_threshold_without_resetting_index_before_ttl() {
    let repo = TempDir::new("advise-repo");
    let cache = TempDir::new("advise-cache");
    std::fs::write(repo.0.join(".git"), "").unwrap();
    std::fs::create_dir_all(repo.0.join("src")).unwrap();
    for i in 0..65 {
        std::fs::write(
            repo.0.join(format!("src/f{i:02}.rs")),
            format!("pub fn idle_advised_{i:02}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }
    let root = repo.0.to_str().unwrap().to_owned();
    let shard_store = Arc::new(DiskShardStore::with_limits(
        cache.0.clone(),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    ));
    let mut built = WorkspaceCodeSearch::new(&root)
        .unwrap()
        .with_shard_store(Arc::clone(&shard_store) as Arc<dyn IndexShardStore>);
    let disk = DiskFs::from_canonical(&root, repo.0.clone()).unwrap();
    built.index_workspace(&disk, None).unwrap();
    let search = Arc::new(RwLock::new(built));
    let shared: SharedIndexes = Mutex::new(vec![(root.clone(), Arc::downgrade(&search))]);
    let prewarmer = SessionPrewarmer::new(
        Duration::from_secs(60),
        1,
        4,
        4,
        Arc::new(|_, _| false),
        Arc::new(SharedWorkspacePool::default()),
        Arc::new(WorkspaceCodeSearch::new),
    );
    let ttl = Duration::from_secs(600);
    let threshold = idle_advise_threshold(ttl);
    assert_eq!(threshold, Duration::from_secs(60));
    assert_eq!(
        idle_advise_threshold(Duration::from_secs(40)),
        Duration::from_secs(10)
    );

    // Below threshold or with pre-warm in flight: neither advises nor resets.
    let win = |in_flight, idle| {
        move || ReapWindow {
            in_flight,
            idle,
            ttl,
        }
    };
    assert_eq!(
        reap_once_with(
            &shared,
            &prewarmer,
            win(0, Duration::from_secs(59)),
            WorkspaceCodeSearch::new,
            None,
            Some(shard_store.as_ref())
        ),
        (0, 0, false, 0)
    );
    assert_eq!(
        reap_once_with(
            &shared,
            &prewarmer,
            win(1, Duration::from_secs(60)),
            WorkspaceCodeSearch::new,
            None,
            Some(shard_store.as_ref())
        ),
        (0, 0, false, 0)
    );

    // At short advisory threshold (< full ttl): advises the live mapped shard WITHOUT resetting the index!
    let (c_ev, s_ev, sess, advised) = reap_once_with(
        &shared,
        &prewarmer,
        win(0, threshold),
        WorkspaceCodeSearch::new,
        None,
        Some(shard_store.as_ref()),
    );
    assert_eq!((c_ev, s_ev, sess, advised), (0, 0, false, 1));
    let advise = |idle| {
        reap_once_with(
            &shared,
            &prewarmer,
            win(0, idle),
            WorkspaceCodeSearch::new,
            None,
            Some(shard_store.as_ref()),
        )
        .3
    };
    assert_eq!(advise(threshold * 2), 0, "same idle window");
    assert_eq!(advise(Duration::ZERO), 0);
    assert_eq!(advise(threshold), 1, "new idle window");
    assert!(
        search.read().unwrap().is_workspace_indexed(),
        "index stays live before full ttl"
    );
    assert!(
        !search
            .read()
            .unwrap()
            .search("idle_advised_42", 5)
            .is_empty(),
        "transparent re-fault still answers queries"
    );

    // At full ttl: index resets and drops the live shard handle.
    let (_, s_ev, _, advised_after) = reap_once_with(
        &shared,
        &prewarmer,
        win(0, ttl),
        WorkspaceCodeSearch::new,
        None,
        Some(shard_store.as_ref()),
    );
    assert_eq!(
        (s_ev, advised_after),
        (1, 0),
        "reset dropped the live shard before advising"
    );
    assert!(!search.read().unwrap().is_workspace_indexed());
}

/// Contract 3: opt-out, canonical LRU, singleflight ownership and join-on-drop.
mod pool_tests {
    use super::pool::BundlePrewarmCoordinator;
    use super::*;
    use crate::workspace::code_search::PrewarmCoordinator;
    use std::sync::mpsc;

    #[test]
    fn prewarm_defaults_on_unless_explicitly_disabled() {
        assert!(guard::prewarm_enabled_for(None));
        assert!(guard::prewarm_enabled_for(Some("1")));
        for off in ["0", " FALSE ", "No", "off"] {
            assert!(!guard::prewarm_enabled_for(Some(off)));
        }
    }

    #[test]
    fn third_root_evicts_the_lru_not_the_first() {
        assert_eq!(DEFAULT_SHARED_POOL_CAPACITY, 2);
        assert_eq!(pool::SHARED_POOL_CAPACITY, 2);
        let pool = SharedWorkspacePool::default();
        assert_eq!(pool.capacity(), 2);

        // LRU eviction: touch root 0 before inserting root 2 so root 1 is evicted.
        let dirs: Vec<_> = (0..3).map(|_| TempDir::new("lru")).collect();
        for (i, dir) in dirs.iter().enumerate() {
            if i == 2 {
                assert!(pool.lookup(&dirs[0].0).is_some());
            }
            let root = dir.0.to_str().unwrap();
            pool.startup(&dir.0, root, WorkspaceCodeSearch::new(root).unwrap());
        }
        assert!(pool.lookup(&dirs[0].0).is_some());
        assert!(pool.lookup(&dirs[1].0).is_none());
        assert!(pool.lookup(&dirs[2].0).is_some());

        // Without touching, the 3rd distinct workspace evicts the oldest entry.
        let fifo_pool = SharedWorkspacePool::default();
        let fifo_dirs: Vec<_> = (0..3).map(|_| TempDir::new("fifo")).collect();
        for dir in &fifo_dirs {
            let root = dir.0.to_str().unwrap();
            fifo_pool.startup(&dir.0, root, WorkspaceCodeSearch::new(root).unwrap());
        }
        assert!(fifo_pool.lookup(&fifo_dirs[0].0).is_none());
        assert!(fifo_pool.lookup(&fifo_dirs[1].0).is_some());
        assert!(fifo_pool.lookup(&fifo_dirs[2].0).is_some());
    }

    #[test]
    fn pool_capacity_bounds_env_parsing_and_custom_capacity() {
        assert_eq!(normalize_pool_capacity(0), DEFAULT_SHARED_POOL_CAPACITY);
        assert_eq!(normalize_pool_capacity(1), MIN_SHARED_POOL_CAPACITY);
        assert_eq!(normalize_pool_capacity(2), 2);
        assert_eq!(normalize_pool_capacity(16), MAX_SHARED_POOL_CAPACITY);
        assert_eq!(normalize_pool_capacity(17), MAX_SHARED_POOL_CAPACITY);
        assert_eq!(normalize_pool_capacity(999), MAX_SHARED_POOL_CAPACITY);

        for raw in [
            None,
            Some(""),
            Some("   "),
            Some("0"),
            Some("-1"),
            Some("abc"),
            Some("99999999999999999999999999999"),
        ] {
            assert_eq!(
                parse_pool_capacity_env(raw),
                DEFAULT_SHARED_POOL_CAPACITY,
                "raw={raw:?}"
            );
        }
        assert_eq!(parse_pool_capacity_env(Some("1")), 1);
        assert_eq!(parse_pool_capacity_env(Some(" 4 ")), 4);
        assert_eq!(parse_pool_capacity_env(Some("16")), 16);
        assert_eq!(parse_pool_capacity_env(Some("64")), 16);

        // Custom capacity 4 retains 4 workspaces and evicts LRU on the 5th.
        let pool4 = SharedWorkspacePool::with_capacity(4);
        assert_eq!(pool4.capacity(), 4);
        let dirs: Vec<_> = (0..5).map(|_| TempDir::new("cap4")).collect();
        for (i, dir) in dirs.iter().enumerate() {
            if i == 4 {
                assert!(pool4.lookup(&dirs[0].0).is_some());
            }
            let root = dir.0.to_str().unwrap();
            pool4.startup(&dir.0, root, WorkspaceCodeSearch::new(root).unwrap());
        }
        for (i, dir) in dirs.iter().enumerate() {
            assert_eq!(pool4.lookup(&dir.0).is_some(), i != 1);
        }

        // Shrinking capacity evicts the oldest entries immediately.
        pool4.set_capacity(1);
        assert_eq!(pool4.capacity(), 1);
        assert!(pool4.lookup(&dirs[4].0).is_some());
        assert!(pool4.lookup(&dirs[0].0).is_none());

        // Zero and out-of-range capacities normalize cleanly.
        assert_eq!(
            SharedWorkspacePool::with_capacity(0).capacity(),
            DEFAULT_SHARED_POOL_CAPACITY
        );
        assert_eq!(
            SharedWorkspacePool::with_capacity(99).capacity(),
            MAX_SHARED_POOL_CAPACITY
        );
    }

    #[test]
    fn prewarm_max_bytes_default_bounds_and_runtime_enforcement() {
        assert_eq!(DEFAULT_PREWARM_MAX_BYTES, 64 * 1024 * 1024);
        assert_eq!(PREWARM_MAX_BYTES, 64 * 1024 * 1024);
        assert_eq!(MIN_PREWARM_MAX_BYTES, 1024 * 1024);
        assert_eq!(MAX_PREWARM_MAX_BYTES, 512 * 1024 * 1024);

        assert_eq!(normalize_prewarm_max_bytes(0), DEFAULT_PREWARM_MAX_BYTES);
        assert_eq!(normalize_prewarm_max_bytes(1), MIN_PREWARM_MAX_BYTES);
        assert_eq!(
            normalize_prewarm_max_bytes(MIN_PREWARM_MAX_BYTES - 1),
            MIN_PREWARM_MAX_BYTES
        );
        assert_eq!(
            normalize_prewarm_max_bytes(MIN_PREWARM_MAX_BYTES),
            MIN_PREWARM_MAX_BYTES
        );
        assert_eq!(
            normalize_prewarm_max_bytes(32 * 1024 * 1024),
            32 * 1024 * 1024
        );
        assert_eq!(
            normalize_prewarm_max_bytes(MAX_PREWARM_MAX_BYTES),
            MAX_PREWARM_MAX_BYTES
        );
        assert_eq!(
            normalize_prewarm_max_bytes(MAX_PREWARM_MAX_BYTES + 1),
            MAX_PREWARM_MAX_BYTES
        );

        for raw in [
            None,
            Some(""),
            Some("  "),
            Some("0"),
            Some("-5"),
            Some("bad"),
            Some("99999999999999999999999999999"),
        ] {
            assert_eq!(
                parse_prewarm_max_bytes_env(raw),
                DEFAULT_PREWARM_MAX_BYTES,
                "raw={raw:?}"
            );
        }
        assert_eq!(
            parse_prewarm_max_bytes_env(Some("512")),
            MIN_PREWARM_MAX_BYTES
        );
        assert_eq!(
            parse_prewarm_max_bytes_env(Some(" 16777216 ")),
            16 * 1024 * 1024
        );
        assert_eq!(
            parse_prewarm_max_bytes_env(Some("1073741824")),
            MAX_PREWARM_MAX_BYTES
        );

        // Runtime enforcement: a ~1.25 MiB workspace is capped at 1 MiB and published at 2 MiB.
        let dir = TempDir::new("prewarm-bytes");
        let padding = "// ".to_owned() + &"a".repeat(32 * 1024) + "\n";
        for i in 0..40 {
            std::fs::write(
                dir.0.join(format!("f{i:02}.rs")),
                format!("pub fn f_{i:02}() {{}}\n{padding}"),
            )
            .unwrap();
        }
        let prewarmer = prewarmer(Arc::new(WorkspaceCodeSearch::new));
        assert_eq!(prewarmer.max_bytes(), DEFAULT_PREWARM_MAX_BYTES);

        prewarmer.set_max_bytes(MIN_PREWARM_MAX_BYTES);
        assert_eq!(prewarmer.max_bytes(), MIN_PREWARM_MAX_BYTES);
        assert_eq!(
            prewarmer.enqueue(dir.0.to_str().unwrap(), true),
            EnqueueOutcome::Queued
        );
        prewarmer.wait_idle();
        assert!(
            prewarmer.runner.pool.lookup(&dir.0).is_none(),
            "walk exceeding 1 MiB cap must not publish"
        );

        prewarmer.set_max_bytes(2 * 1024 * 1024);
        assert_eq!(prewarmer.max_bytes(), 2 * 1024 * 1024);
        assert_eq!(
            prewarmer.enqueue(dir.0.to_str().unwrap(), true),
            EnqueueOutcome::Queued
        );
        prewarmer.wait_idle();
        assert!(
            prewarmer.runner.pool.lookup_ready(&dir.0).is_some(),
            "walk within 2 MiB cap must publish"
        );
    }

    #[test]
    fn configure_limits_never_loses_updates_across_concurrent_singleton_init() {
        // 1. Concurrent configure_limits while `pool` is paused between reading limits and publishing.
        let runtime = Arc::new(RuntimeSingletons::new());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (started_cfg_tx, started_cfg_rx) = mpsc::channel();
        let (done_cfg_tx, done_cfg_rx) = mpsc::channel();

        let init_rt = Arc::clone(&runtime);
        let init_handle = std::thread::spawn(move || {
            let _ = init_rt.shared_pool_with(|| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            });
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let cfg_rt = Arc::clone(&runtime);
        let cfg_handle = std::thread::spawn(move || {
            started_cfg_tx.send(()).unwrap();
            cfg_rt.configure_limits(7, 16 * 1024 * 1024);
            done_cfg_tx.send(()).unwrap();
        });
        started_cfg_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            done_cfg_rx.recv_timeout(Duration::from_millis(40)).is_err(),
            "configure_limits must synchronize with an in-flight pool initializer"
        );

        release_tx.send(()).unwrap();
        init_handle.join().unwrap();
        cfg_handle.join().unwrap();

        assert_eq!(runtime.shared_pool().capacity(), 7);
        assert_eq!(runtime.session_prewarmer().max_bytes(), 16 * 1024 * 1024);

        // 2. Concurrent configure_limits while `prewarmer` is paused before publishing.
        let runtime2 = Arc::new(RuntimeSingletons::new());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (started_cfg_tx, started_cfg_rx) = mpsc::channel();
        let (done_cfg_tx, done_cfg_rx) = mpsc::channel();

        let init_rt2 = Arc::clone(&runtime2);
        let init_handle2 = std::thread::spawn(move || {
            let _ = init_rt2.session_prewarmer_with(|| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            });
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let cfg_rt2 = Arc::clone(&runtime2);
        let cfg_handle2 = std::thread::spawn(move || {
            started_cfg_tx.send(()).unwrap();
            cfg_rt2.configure_limits(9, 24 * 1024 * 1024);
            done_cfg_tx.send(()).unwrap();
        });
        started_cfg_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            done_cfg_rx.recv_timeout(Duration::from_millis(40)).is_err(),
            "configure_limits must synchronize with an in-flight prewarmer initializer"
        );

        release_tx.send(()).unwrap();
        init_handle2.join().unwrap();
        cfg_handle2.join().unwrap();

        assert_eq!(runtime2.shared_pool().capacity(), 9);
        assert_eq!(runtime2.session_prewarmer().max_bytes(), 24 * 1024 * 1024);

        // 3. Configure before init and reconfigure after init both take effect.
        let runtime3 = RuntimeSingletons::new();
        runtime3.configure_limits(5, 32 * 1024 * 1024);
        assert_eq!(runtime3.shared_pool().capacity(), 5);
        assert_eq!(runtime3.session_prewarmer().max_bytes(), 32 * 1024 * 1024);
        runtime3.configure_limits(3, 8 * 1024 * 1024);
        assert_eq!(runtime3.shared_pool().capacity(), 3);
        assert_eq!(runtime3.session_prewarmer().max_bytes(), 8 * 1024 * 1024);
    }

    fn prewarmer(factory: FactoryFn) -> SessionPrewarmer {
        SessionPrewarmer::new(
            Duration::ZERO,
            1,
            4,
            4,
            Arc::new(|_, _| true),
            Arc::default(),
            factory,
        )
    }

    #[test]
    fn session_roots_outside_the_startup_workspace_are_ready_without_another_walk() {
        let startup = TempDir::new("startup");
        let root = startup.0.to_str().unwrap();
        let sessions = [TempDir::new("session-a"), TempDir::new("session-b")];
        let prewarmer = Arc::new(prewarmer(Arc::new(WorkspaceCodeSearch::new)));
        let pool = &prewarmer.runner.pool;
        let (initial, _) = pool.startup(&startup.0, root, WorkspaceCodeSearch::new(root).unwrap());
        for dir in &sessions {
            std::fs::write(dir.0.join("lib.rs"), "pub fn session_symbol() {}").unwrap();
            assert_eq!(
                prewarmer.enqueue(dir.0.to_str().unwrap(), true),
                EnqueueOutcome::Queued
            );
        }
        prewarmer.wait_idle();
        let coord = BundlePrewarmCoordinator(Arc::clone(&prewarmer));
        for dir in &sessions {
            let ready = coord
                .lookup_ready(dir.0.to_str().unwrap(), Some(&ReadPolicy::default()))
                .unwrap();
            assert!(!Arc::ptr_eq(&ready, &initial));
            assert!(!ready.read().unwrap().search("session_symbol", 5).is_empty());
        }
        assert!(
            coord
                .lookup_ready(root, Some(&ReadPolicy::default()))
                .is_none()
        );
        assert!(
            coord
                .lookup_ready("not-a-local-path://missing", Some(&ReadPolicy::default()))
                .is_none()
        );
    }

    #[test]
    fn start_background_prewarm_requires_policy_and_warms_asynchronously() {
        let dir = TempDir::new("bg-prewarm");
        let root = dir.0.to_str().unwrap();
        std::fs::write(dir.0.join("lib.rs"), "pub fn bg_prewarm_symbol() {}\n").unwrap();
        let walks = Arc::new(AtomicUsize::new(0));
        let walks_cb = Arc::clone(&walks);
        let prewarmer = Arc::new(prewarmer(Arc::new(move |r| {
            walks_cb.fetch_add(1, Ordering::AcqRel);
            WorkspaceCodeSearch::new(r)
        })));
        let coord = BundlePrewarmCoordinator(Arc::clone(&prewarmer));

        // Without a policy, background prewarm walks nothing.
        coord.start_background_prewarm(root, None);
        prewarmer.wait_idle();
        assert_eq!(walks.load(Ordering::Acquire), 0);
        assert!(
            coord
                .lookup_ready(root, Some(&ReadPolicy::default()))
                .is_none()
        );

        // With a policy, background prewarm runs asynchronously and populates the ready pool.
        let policy = ReadPolicy::default();
        coord.start_background_prewarm(root, Some(&policy));
        prewarmer.wait_idle();
        assert_eq!(walks.load(Ordering::Acquire), 1);
        let ready = coord
            .lookup_ready(root, Some(&policy))
            .expect("background prewarm published ready workspace");
        assert!(
            !ready
                .read()
                .unwrap()
                .search("bg_prewarm_symbol", 5)
                .is_empty()
        );
    }

    fn paused_prewarm(root: &str) -> (Arc<SessionPrewarmer>, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered, start) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let resume = Mutex::new(resume);
        let prewarmer = Arc::new(prewarmer(Arc::new(move |r| {
            entered.send(()).unwrap();
            resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .unwrap();
            WorkspaceCodeSearch::new(r)
        })));
        assert_eq!(prewarmer.enqueue(root, true), EnqueueOutcome::Queued);
        start.recv_timeout(Duration::from_secs(3)).unwrap();
        (prewarmer, start, release)
    }

    #[test]
    fn edit_evicts_the_pool_and_cancels_an_active_walk() {
        let dir = TempDir::new("edited");
        let root = dir.0.to_str().unwrap();
        let links = TempDir::new("alias");
        let alias = links.0.join("link");
        std::os::unix::fs::symlink(&dir.0, &alias).unwrap();
        let (prewarmer, _, release) = paused_prewarm(root);
        let coord = BundlePrewarmCoordinator(Arc::clone(&prewarmer));
        let pool = &prewarmer.runner.pool;
        pool.startup(&dir.0, root, WorkspaceCodeSearch::new(root).unwrap());
        assert_eq!(
            prewarmer.enqueue(alias.to_str().unwrap(), true),
            EnqueueOutcome::Queued
        );
        coord.invalidate_paths(&[alias.join("deleted.rs").to_str().unwrap()]);
        assert!(prewarmer.runner.state.lock().unwrap().pending.is_empty());
        release.send(()).unwrap();
        prewarmer.wait_idle();
        assert!(pool.lookup(&dir.0).is_none());
    }

    #[test]
    fn cancellation_only_aborts_the_last_waiter_and_covers_queued_aliases() {
        for shared in [false, true] {
            let dir = TempDir::new("flight");
            let queued = TempDir::new("queued");
            let link = dir.0.join("alias");
            std::os::unix::fs::symlink(&queued.0, &link).unwrap();
            let root = dir.0.to_str().unwrap();
            std::fs::write(dir.0.join("lib.rs"), "pub fn unique_needle() {}").unwrap();
            let (prewarmer, start, release) = paused_prewarm(root);
            let coord = BundlePrewarmCoordinator(Arc::clone(&prewarmer));
            assert_eq!(
                prewarmer.enqueue(link.to_str().unwrap(), true),
                EnqueueOutcome::Queued
            );
            assert!(
                coord
                    .wait_or_cancel_in_flight(
                        queued.0.to_str().unwrap(),
                        Some(&ReadPolicy::default()),
                        &|| true
                    )
                    .is_none()
            );
            std::thread::scope(|s| {
                let (waiting, joined) = mpsc::channel();
                let other = shared.then(|| {
                    s.spawn({
                        let coord = &coord;
                        move || {
                            coord.wait_or_cancel_in_flight(
                                root,
                                Some(&ReadPolicy::default()),
                                &|| {
                                    waiting.send(()).unwrap();
                                    false
                                },
                            )
                        }
                    })
                });
                if shared {
                    joined.recv_timeout(Duration::from_secs(3)).unwrap();
                }
                assert!(
                    coord
                        .wait_or_cancel_in_flight(root, Some(&ReadPolicy::default()), &|| true)
                        .is_none()
                );
                let state = prewarmer.runner.state.lock().unwrap();
                assert_eq!(
                    state.in_flight[&PoolKey::from(&dir.0)]
                        .cancel
                        .load(Ordering::Acquire),
                    !shared
                );
                drop(state);
                release.send(()).unwrap();
                if let Some(other) = other {
                    let joined = other.join().unwrap().unwrap();
                    assert!(Arc::ptr_eq(
                        &joined,
                        &coord
                            .lookup_ready(root, Some(&ReadPolicy::default()))
                            .unwrap()
                    ));
                    assert!(!joined.read().unwrap().search("unique_needle", 5).is_empty());
                }
            });
            prewarmer.wait_idle();
            assert_eq!(
                coord
                    .lookup_ready(root, Some(&ReadPolicy::default()))
                    .is_some(),
                shared
            );
            assert!(
                start.try_recv().is_err(),
                "cancelled queued root never walked"
            );
        }
    }

    #[test]
    fn shutdown_and_drop_join_runners_and_wake_a_long_reaper_timer() {
        let dir = TempDir::new("stop");
        for explicit in [false, true] {
            let prewarmer = prewarmer(Arc::new(WorkspaceCodeSearch::new));
            let runner = Arc::clone(&prewarmer.runner);
            let (tx, rx) = mpsc::channel();
            let reaper = reaper::ReaperHandle::start(Duration::from_secs(3600), move || {
                tx.send(()).unwrap()
            });
            assert_eq!(
                prewarmer.enqueue(dir.0.to_str().unwrap(), true),
                EnqueueOutcome::Queued
            );
            let before = Instant::now();
            if explicit {
                prewarmer.shutdown();
                reaper.shutdown();
                assert!(prewarmer.handles.lock().unwrap().is_empty());
                assert_eq!(
                    prewarmer.enqueue(dir.0.to_str().unwrap(), true),
                    EnqueueOutcome::SkippedDisabled
                );
            }
            drop((prewarmer, reaper));
            assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected));
            assert_eq!(Arc::strong_count(&runner), 1);
            assert_eq!(runner.state.lock().unwrap().runners, 0);
            assert!(before.elapsed() < Duration::from_secs(2));
        }
    }

    #[test]
    fn a_stuck_walk_or_reaper_pass_does_not_hold_up_shutdown() {
        let dir = TempDir::new("stuck");
        let (entered, stuck) = mpsc::channel();
        // Neither looks at the cancel flag: each waits until the test is over.
        let block = move || {
            let (release, blocked) = mpsc::channel::<()>();
            entered.send(release).unwrap();
            let _ = blocked.recv_timeout(Duration::from_secs(10));
        };
        let block_walk = Mutex::new(block.clone());
        let prewarmer = prewarmer(Arc::new(move |root| {
            let block = block_walk.lock().unwrap().clone();
            block();
            WorkspaceCodeSearch::new(root)
        }));
        let runner = Arc::clone(&prewarmer.runner);
        assert_eq!(
            prewarmer.enqueue(dir.0.to_str().unwrap(), true),
            EnqueueOutcome::Queued
        );
        let release_walk = stuck.recv_timeout(Duration::from_secs(5)).unwrap();
        let reaper = reaper::ReaperHandle::start(Duration::from_millis(1), block);
        let release_reaper = stuck.recv_timeout(Duration::from_secs(5)).unwrap();

        let limit = Duration::from_millis(150);
        let before = Instant::now();
        assert!(!prewarmer.shutdown_timeout(limit), "the walk is stuck");
        assert!(!reaper.shutdown_timeout(limit), "the reaper is stuck");
        let took = before.elapsed();
        assert!(took >= limit * 2, "both were waited for: {took:?}");
        assert!(took < Duration::from_secs(3), "both were left: {took:?}");
        assert_eq!(runner.state.lock().unwrap().runners, 1, "still running");
        assert_eq!(
            prewarmer.enqueue(dir.0.to_str().unwrap(), true),
            EnqueueOutcome::SkippedDisabled
        );
        // What was left behind is not waited for again.
        let before = Instant::now();
        drop(reaper);
        prewarmer.shutdown();
        assert!(before.elapsed() < Duration::from_millis(900));

        drop((release_walk, release_reaper));
        prewarmer.wait_idle();
        assert!(
            prewarmer.runner.pool.lookup_ready(&dir.0).is_none(),
            "a walk cancelled by the shutdown publishes nothing"
        );
    }
}

mod tests {
    use super::guard::{BROAD_ROOTS, is_prewarm_eligible_root_with_home, is_serve_argv};
    use super::reaper::{PREWARM_IN_FLIGHT, reap_in};
    use super::*;
    use crate::disk::{DiskFs, new_code_search};
    use crate::workspace::code_search::CodeSearchCache;
    use std::sync::Arc;

    #[test]
    fn broad_roots_and_home_are_refused() {
        let home = TempDir::new("prewarm");
        let sub = home.0.join("me");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(home.0.join("Cargo.toml"), "").unwrap();
        std::fs::write(sub.join(".git"), "").unwrap();
        assert!(!is_prewarm_eligible_root_with_home(Path::new("/"), None));
        assert!(
            !is_prewarm_eligible_root_with_home(&sub, Some(&sub)),
            "home itself"
        );
        assert!(
            !is_prewarm_eligible_root_with_home(&home.0, Some(&sub)),
            "an ancestor of home"
        );
        for broad in BROAD_ROOTS {
            assert!(
                !is_prewarm_eligible_root_with_home(Path::new(broad), None),
                "{broad}"
            );
        }
        let bare = TempDir::new("prewarm");
        assert!(
            !is_prewarm_eligible_root_with_home(&bare.0, None),
            "no marker"
        );
    }

    #[test]
    fn a_marked_project_is_accepted() {
        let home = TempDir::new("prewarm");
        for marker in [".git", "Cargo.toml", "package.json"] {
            let dir = TempDir::new("prewarm");
            std::fs::write(dir.0.join(marker), "").unwrap();
            assert!(
                is_prewarm_eligible_root_with_home(&dir.0, Some(&home.0)),
                "{marker}"
            );
        }
    }

    #[test]
    fn only_serve_argv_is_serve() {
        assert!(is_serve_argv(["toshi-agent", "serve", "--daemon"]));
        assert!(is_serve_argv(["toshi-agent", "--home", "/dir", "serve"]));
        assert!(is_serve_argv([
            "toshi-agent",
            "--config",
            "/x",
            "--home=/dir",
            "serve"
        ]));
        assert!(is_serve_argv(["toshi-agent", "-v", "serve"]));
        assert!(is_serve_argv([
            "toshi-agent",
            "-C",
            "/dir",
            "--profile",
            "user",
            "serve"
        ]));
        assert!(!is_serve_argv(["toshi-agent", "--home", "serve", "ask"]));
        assert!(!is_serve_argv(["toshi-agent", "ask", "serve"]));
        assert!(!is_serve_argv(["toshi-agent", "--", "serve"]));
        assert!(!is_serve_argv([
            "toshi-agent",
            "local-shell",
            "--server",
            "stdio",
            "--owned-sessions"
        ]));
        assert!(!is_serve_argv(["toshi-agent", "info"]));
        assert!(!is_serve_argv(["toshi-agent", "help", "serve"]));
        assert!(!is_serve_argv(["toshi-agent", "--help"]));
        assert!(!is_serve_argv(["toshi-agent"]));
    }

    #[test]
    fn capped_walk_is_debounced_without_publication() {
        let dir = TempDir::new("cap");
        for i in 0..4 {
            std::fs::write(dir.0.join(format!("f{i}.rs")), "fn a() {}\n").unwrap();
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let mut prewarmer = SessionPrewarmer::new(
            TTL,
            1,
            1,
            1,
            Arc::new(|_, _| true),
            Arc::new(SharedWorkspacePool::default()),
            Arc::new(move |root| {
                count.fetch_add(1, Ordering::Relaxed);
                WorkspaceCodeSearch::new(root)
            }),
        );
        Arc::get_mut(&mut prewarmer.runner).unwrap().max_files = 2;
        for _ in 0..2 {
            assert_eq!(
                prewarmer.enqueue(dir.0.to_str().unwrap(), true),
                EnqueueOutcome::Queued
            );
            prewarmer.wait_idle();
            assert!(
                prewarmer
                    .runner
                    .state
                    .lock()
                    .unwrap()
                    .recent
                    .contains_key(&PoolKey::from(&dir.0))
            );
            assert!(prewarmer.runner.pool.lookup(&dir.0).is_none());
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_capped_walk_installs_nothing() {
        let dir = TempDir::new("prewarm");
        for i in 0..4 {
            std::fs::write(dir.0.join(format!("f{i}.rs")), "fn a() {}\n").unwrap();
        }
        let root = dir.0.to_str().unwrap().to_owned();
        let disk = DiskFs::from_canonical(&root, dir.0.clone()).expect("a disk view");
        let search = std::sync::RwLock::new(new_code_search(&root).unwrap());
        let mut built = new_code_search(&root)
            .unwrap()
            .with_index_limits(2, PREWARM_MAX_BYTES);
        let stats = built.index_workspace(&disk, None).expect("a walk");
        assert!(stats.capped);
        if !stats.capped {
            search.write().unwrap().install_prewarmed(built);
        }
        assert!(!search.read().unwrap().is_workspace_indexed());
    }

    const TTL: Duration = Duration::from_secs(600);
    const LONG: Duration = Duration::from_secs(3600);

    fn indexed(dir: &TempDir) -> (String, DiskFs, Arc<RwLock<WorkspaceCodeSearch>>) {
        std::fs::write(dir.0.join("a.rs"), "fn needle() {}\n").unwrap();
        let root = dir.0.to_str().unwrap().to_owned();
        let disk = DiskFs::from_canonical(&root, dir.0.clone()).expect("a disk view");
        let mut search = new_code_search(&root).unwrap();
        search.index_workspace(&disk, None).expect("a walk");
        (root, disk, Arc::new(RwLock::new(search)))
    }

    #[test]
    fn reaper_rechecks_flights_and_activity_under_write_lock() {
        let dir = TempDir::new("recheck");
        let (root, _disk, search) = indexed(&dir);
        let shared = Mutex::new(vec![(root, Arc::downgrade(&search))]);
        let stale = ReapWindow {
            in_flight: 0,
            idle: LONG,
            ttl: TTL,
        };
        for fresh in [
            ReapWindow {
                in_flight: 1,
                ..stale
            },
            ReapWindow {
                idle: Duration::ZERO,
                ..stale
            },
        ] {
            let checked = std::cell::Cell::new(false);
            let (_, reset) = reaper::reap_checked(&shared, stale, new_code_search, || {
                assert!(search.try_read().is_err(), "write lock held during recheck");
                checked.set(true);
                fresh
            });
            assert!(checked.get());
            assert_eq!(reset, 0);
            assert!(search.read().unwrap().is_workspace_indexed());
        }
    }

    #[test]
    fn the_reaper_waits_for_a_prewarm_and_for_recent_activity() {
        let dir = TempDir::new("prewarm");
        let (root, _disk, search) = indexed(&dir);
        let shared: SharedIndexes = Mutex::new(vec![(root, Arc::downgrade(&search))]);
        assert_eq!(
            reap_in(&shared, 1, LONG, TTL, new_code_search),
            (0, 0),
            "a pre-warm under way"
        );
        assert_eq!(
            reap_in(&shared, 0, Duration::from_secs(5), TTL, new_code_search),
            (0, 0),
            "asked lately"
        );
        assert!(search.read().unwrap().is_workspace_indexed());
        let guard = begin_prewarm_guard();
        assert!(PREWARM_IN_FLIGHT.load(Ordering::Acquire) >= 1);
        drop(guard);
    }

    #[test]
    fn cache_sweep_runs_below_process_idle_while_shared_index_stays() {
        // F1: the per-entry `CodeSearchCache` sweep is unconditional (each entry checks its own age), even
        // when process-wide `idle < ttl` or a pre-warm is in flight; only the shared reset is gated.
        let dir = TempDir::new("prewarm");
        let (root, _disk, search) = indexed(&dir);
        let shared: SharedIndexes = Mutex::new(vec![(root.clone(), Arc::downgrade(&search))]);
        let cache = CodeSearchCache::default();
        let folder = dir.0.to_str().unwrap().to_owned();
        let ttl = Duration::from_millis(10);
        // Process-wide idle below `ttl`: the cache entry aged past `ttl` is still evicted, shared untouched.
        let _entry = cache
            .workspace("f1-session", None, &folder)
            .expect("a workspace");
        assert_eq!(
            cache.roots().len(),
            1,
            "the cache holds the entry before the sweep"
        );
        std::thread::sleep(Duration::from_millis(25));
        let (cache_evicted, shared_evicted) =
            reap_in(&shared, 0, Duration::ZERO, ttl, new_code_search);
        assert!(
            cache_evicted >= 1,
            "idle < ttl still sweeps aged cache entries"
        );
        assert_eq!(
            shared_evicted, 0,
            "idle < ttl leaves the shared start-up index untouched"
        );
        assert!(cache.roots().is_empty(), "the aged cache entry was evicted");
        assert!(search.read().unwrap().is_workspace_indexed());
        assert_eq!(search.read().unwrap().search("needle", 5).len(), 1);
        // A pre-warm in flight likewise gates only the shared reset, not the cache sweep.
        let _entry = cache
            .workspace("f1-session", None, &folder)
            .expect("a workspace again");
        assert_eq!(cache.roots().len(), 1);
        std::thread::sleep(Duration::from_millis(25));
        let (cache_evicted, shared_evicted) = reap_in(&shared, 1, LONG, ttl, new_code_search);
        assert!(
            cache_evicted >= 1,
            "a pre-warm in flight still sweeps aged cache entries"
        );
        assert_eq!(
            shared_evicted, 0,
            "a pre-warm in flight leaves the shared start-up index untouched"
        );
        assert!(cache.roots().is_empty());
        assert!(search.read().unwrap().is_workspace_indexed());
    }

    #[test]
    fn releasing_allocator_memory_is_a_safe_call() {
        release_allocator_memory();
    }

    #[test]
    fn an_idle_shared_index_is_reset_empty_and_indexes_and_searches_again() {
        let dir = TempDir::new("prewarm");
        let (root, disk, search) = indexed(&dir);
        let dead = Arc::new(RwLock::new(new_code_search(&root).unwrap()));
        let shared: SharedIndexes = Mutex::new(vec![
            (root.clone(), Arc::downgrade(&search)),
            (root.clone(), Arc::downgrade(&dead)),
        ]);
        drop(dead);
        assert_eq!(search.read().unwrap().search("needle", 5).len(), 1);
        let (_, reset) = reap_in(&shared, 0, LONG, TTL, new_code_search);
        assert_eq!(reset, 1);
        assert_eq!(
            shared.lock().unwrap().len(),
            1,
            "a dropped index leaves the list"
        );
        assert!(
            !search.read().unwrap().is_workspace_indexed()
                && search.read().unwrap().search("needle", 5).is_empty()
        );
        assert_eq!(
            reap_in(&shared, 0, LONG, TTL, new_code_search).1,
            0,
            "an empty index has nothing to give back"
        );
        search
            .write()
            .unwrap()
            .index_workspace(&disk, None)
            .expect("a walk");
        assert_eq!(search.read().unwrap().search("needle", 5).len(), 1);
        let busy = search.read().unwrap();
        assert_eq!(
            reap_in(&shared, 0, LONG, TTL, new_code_search).1,
            0,
            "an index being searched is left"
        );
        drop(busy);
    }
}
