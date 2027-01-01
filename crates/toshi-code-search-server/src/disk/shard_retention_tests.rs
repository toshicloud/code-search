//! Shard lineage retention, locking and prefix reads.

use super::*;

#[test]
fn recording_past_lineage_retention_eagerly_unlinks_superseded_shards_below_shard_cap() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store =
        DiskShardStore::with_limits(root.clone(), DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    let repo = "a".repeat(64);
    for n in 0..5 {
        store
            .store_shard(&key(n), b"TSHCS001 superseded")
            .expect("kept");
        store.record_repo_shard(&repo, &key(n));
    }
    assert_eq!(
        shard_files(&root),
        left(&[1, 2, 3, 4]),
        "evicted shard gone even below DEFAULT_MAX_SHARDS"
    );
    assert!(!shard_path(&root, &key(0)).exists());
    assert!(
        store.load_shard(&key(0)).is_none(),
        "a superseded shard no longer loads"
    );
}

#[test]
fn cross_repo_publication_never_records_a_missing_or_concurrently_pruned_shard() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let a = DiskShardStore::with_limits(root.clone(), 64, u64::MAX);
    let b = DiskShardStore::with_limits(root.clone(), 64, u64::MAX);
    let (repo_a, repo_b) = (key(10), key(11));
    b.record_repo_shard(&repo_b, &key(0));
    assert!(b.repo_shards(&repo_b).is_empty());

    for n in 0..=4 {
        a.store_shard(&key(n), b"TSHCS001 shared").unwrap();
        if n < 4 {
            a.record_repo_shard(&repo_a, &key(n));
        }
    }
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|s| {
        s.spawn(|| {
            start.wait();
            a.record_repo_shard(&repo_a, &key(4));
        });
        start.wait();
        b.record_repo_shard(&repo_b, &key(0));
    });
    assert_eq!(a.repo_shards(&repo_a), [key(4), key(3), key(2), key(1)]);
    // Either B published first and protected the file, or A unlinked it first.
    assert_eq!(
        b.repo_shards(&repo_b).contains(&key(0)),
        shard_path(&root, &key(0)).is_file()
    );
}

#[test]
fn a_shard_still_referenced_by_another_repo_lineage_is_not_unlinked() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store = DiskShardStore::with_limits(root.clone(), 64, u64::MAX);
    let (repo_a, repo_b) = ("a".repeat(64), "b".repeat(64));
    store
        .store_shard(&key(0), b"TSHCS001 shared")
        .expect("kept");
    store.record_repo_shard(&repo_a, &key(0));
    store.record_repo_shard(&repo_b, &key(0));
    for n in 1..5 {
        store
            .store_shard(&key(n), b"TSHCS001 repo a")
            .expect("kept");
        store.record_repo_shard(&repo_a, &key(n));
    }
    assert!(
        !store.repo_shards(&repo_a).contains(&key(0)),
        "evicted from repo A"
    );
    assert!(
        store.repo_shards(&repo_b).contains(&key(0)),
        "still referenced by repo B"
    );
    assert!(
        shard_path(&root, &key(0)).exists(),
        "referenced elsewhere, so kept"
    );
    assert_eq!(
        bytes_of(&store.load_shard(&key(0)).expect("still loads")),
        b"TSHCS001 shared"
    );
    for n in 1..5 {
        store.record_repo_shard(&repo_b, &key(n));
    }
    assert!(!store.repo_shards(&repo_b).contains(&key(0)));
    assert!(
        !shard_path(&root, &key(0)).exists(),
        "unlinked once no lineage references it"
    );
}

#[test]
fn a_held_mapping_stays_readable_after_its_superseded_shard_is_unlinked() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store =
        DiskShardStore::with_limits(root.clone(), DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    let repo = "c".repeat(64);
    let payload = b"TSHCS001 held across eager prune";
    let held = store.store_shard(&key(0), payload).expect("kept");
    store.record_repo_shard(&repo, &key(0));
    for n in 1..5 {
        store.store_shard(&key(n), b"TSHCS001 newer").expect("kept");
        store.record_repo_shard(&repo, &key(n));
    }
    assert!(
        !shard_path(&root, &key(0)).exists(),
        "superseded file is unlinked"
    );
    assert!(
        store.load_shard(&key(0)).is_none(),
        "a fresh load never returns a deleted shard"
    );
    assert_eq!(
        bytes_of(&held),
        payload.as_slice(),
        "an already-held mapping keeps its bytes after unlink"
    );
    assert!(
        store.live_shard(&key(0)).is_none(),
        "the unlinked key is dropped from the live map"
    );
}

#[test]
fn a_deferred_superseded_prune_retries_and_unlinks_on_the_next_call() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store =
        DiskShardStore::with_limits(root.clone(), DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    store
        .store_shard(&key(1), b"TSHCS001 deferred")
        .expect("kept");
    store.prune_superseded_with(&[key(1)], |_, _, _| false);
    assert!(
        shard_path(&root, &key(1)).exists(),
        "a failed unlink leaves the file"
    );
    assert_eq!(
        store.pending_prune.lock().unwrap().clone(),
        vec![key(1)],
        "the failed key is deferred"
    );
    store.prune_superseded(&[]);
    assert!(
        !shard_path(&root, &key(1)).exists(),
        "the deferred retry unlinks it"
    );
    assert!(
        store.pending_prune.lock().unwrap().is_empty(),
        "the deferred queue is drained"
    );
}

#[test]
fn load_shard_prefix_reads_only_header_and_paths_docs_on_cold_disk_and_reuses_live_snapshot() {
    use crate::workspace::code_search::WorkspaceCodeSearch;

    let cache = Scratch::new();
    let repo = Scratch::new();
    let root = repo.0.to_str().unwrap();
    for i in 0..65 {
        fs::write(
            repo.0.join(format!("module_{i:02}.rs")),
            format!("pub fn prefix_symbol_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }
    let store = Arc::new(DiskShardStore::with_limits(
        cache.0.clone(),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    ));
    let mut search = WorkspaceCodeSearch::new(root)
        .unwrap()
        .with_shard_store(store.clone());
    assert_eq!(
        search
            .index_workspace(&crate::disk::DiskFs::new(root).unwrap(), None)
            .unwrap()
            .indexed,
        65
    );
    drop(search);

    let files = shard_files(&cache.0);
    assert_eq!(files.len(), 1);
    let shard_key = files[0].strip_suffix(SHARD_SUFFIX).unwrap().to_owned();
    let full_disk = fs::read(shard_path(&cache.0, &shard_key)).unwrap();

    // Cold prefix load reads strictly fewer bytes than the full shard and does not populate live_map.
    let prefix = store.load_shard_prefix(&shard_key).expect("cold prefix");
    assert!(bytes_of(&prefix).len() < full_disk.len());
    assert_eq!(bytes_of(&prefix), &full_disk[..bytes_of(&prefix).len()]);
    assert!(store.live_shard(&shard_key).is_none());

    // Warm prefix load reuses the held full snapshot with zero extra file reads.
    let live = store.load_shard(&shard_key).expect("full load");
    let warm_prefix = store.load_shard_prefix(&shard_key).expect("warm prefix");
    assert!(Arc::ptr_eq(&live, &warm_prefix));
    drop(warm_prefix);
    drop(live);

    // Truncated, short, or bad-header shard files return None cleanly.
    let short_key = key(99);
    fs::write(shard_path(&cache.0, &short_key), b"too short").unwrap();
    assert!(store.load_shard_prefix(&short_key).is_none());
    let bad_key = key(100);
    let mut bad = full_disk.clone();
    bad[0] = b'X';
    fs::write(shard_path(&cache.0, &bad_key), &bad).unwrap();
    assert!(store.load_shard_prefix(&bad_key).is_none());
    let trunc_key = key(101);
    fs::write(
        shard_path(&cache.0, &trunc_key),
        &full_disk[..toshi_code_search::ImmutableShard::HEADER_LEN],
    )
    .unwrap();
    assert!(store.load_shard_prefix(&trunc_key).is_none());
}

#[test]
fn different_repos_acquire_lineage_lock_concurrently() {
    use std::sync::Barrier;

    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.join("cache"));
    let (repo_a, repo_b) = (key(1), key(2));
    let both_locked = Barrier::new(2);

    std::thread::scope(|s| {
        let root_ref = &root;
        let barrier_ref = &both_locked;
        let repo_a_ref = &repo_a;
        let repo_b_ref = &repo_b;
        let a = s.spawn(move || {
            let _guard = LineageLock::acquire_repo(root_ref, repo_a_ref).expect("repo A lock");
            // Both threads can only pass this barrier if they hold their repo locks simultaneously.
            barrier_ref.wait();
        });
        let b = s.spawn(move || {
            let _guard = LineageLock::acquire_repo(root_ref, repo_b_ref).expect("repo B lock");
            barrier_ref.wait();
        });
        a.join().expect("repo A thread");
        b.join().expect("repo B thread");
    });
}

#[test]
fn exclusive_lineage_lock_blocks_until_repo_lock_drops() {
    use std::sync::mpsc;

    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.join("cache"));
    let repo = key(7);
    let repo_guard = LineageLock::acquire_repo(&root, &repo).expect("repo lock");

    let (started_tx, started_rx) = mpsc::channel();
    let (acquired_tx, acquired_rx) = mpsc::channel();
    std::thread::scope(|s| {
        let root_ref = &root;
        s.spawn(move || {
            started_tx.send(()).unwrap();
            let _exclusive = LineageLock::acquire_exclusive(root_ref).expect("exclusive lock");
            acquired_tx.send(()).unwrap();
        });
        started_rx.recv().unwrap();
        // Give the exclusive waiter time to reach the lock; it must stay blocked while repo_guard lives.
        assert!(
            acquired_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "acquire_exclusive must wait for active acquire_repo"
        );
        drop(repo_guard);
        acquired_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("acquire_exclusive must proceed once acquire_repo drops");
    });
}

#[test]
fn same_repo_lineage_lock_serializes_concurrent_writers() {
    use std::sync::mpsc;

    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.join("cache"));
    let repo = key(8);
    let first = LineageLock::acquire_repo(&root, &repo).expect("first repo lock");

    let (started_tx, started_rx) = mpsc::channel();
    let (acquired_tx, acquired_rx) = mpsc::channel();
    std::thread::scope(|s| {
        let root_ref = &root;
        let repo_ref = &repo;
        s.spawn(move || {
            started_tx.send(()).unwrap();
            let _second = LineageLock::acquire_repo(root_ref, repo_ref).expect("second repo lock");
            acquired_tx.send(()).unwrap();
        });
        started_rx.recv().unwrap();
        assert!(
            acquired_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "same repo_id must serialize"
        );
        drop(first);
        acquired_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second writer must proceed once first drops");
    });
}

#[test]
fn lineage_lock_files_are_ignored_by_reference_scan_and_tmp_pruning() {
    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.join("cache"));
    let repo = key(12);
    let shard_key = key(13);
    {
        let _guard = LineageLock::acquire_repo(&root, &repo).expect("repo lock");
        let _ = crate::disk::shard_lineage::record_repo_shard(&root, &repo, &shard_key);
    }
    let lock_path = scratch
        .0
        .join("cache")
        .join(SHARDS_DIR)
        .join("lineage")
        .join(format!(".lineage-{repo}.lock"));
    assert!(lock_path.is_file(), "per-repo lock file created");
    File::options()
        .write(true)
        .open(&lock_path)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH)
        .unwrap();

    crate::disk::shard_lineage::prune_stale_lineage_tmps(&root, STALE_TMP_AGE);
    assert!(
        lock_path.is_file(),
        "tmp pruning must not unlink lock files"
    );
    let referenced = crate::disk::shard_lineage::all_referenced_shards(&root);
    assert_eq!(referenced.len(), 1);
    assert!(referenced.contains(&shard_key));
}
