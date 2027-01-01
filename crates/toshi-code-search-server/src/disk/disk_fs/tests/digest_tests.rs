//! Digest verification, pinned root reuse and pool isolation tests.

use super::*;
use std::sync::mpsc;

#[test]
fn verify_digests_stat_cache_hits_for_older_files_and_detects_drift_missing_and_denied() {
    let folder = Folder::new();
    let outside = Folder::new();
    let body = b"pub fn aged_untracked_file() -> usize { 11 }\n";
    let file = folder.0.join("aged.rs");
    let subdir = folder.0.join("subdir");
    std::fs::write(&file, body).unwrap();
    std::fs::create_dir(&subdir).unwrap();
    let outside_file = outside.0.join("secret.rs");
    std::fs::write(&outside_file, body).unwrap();
    let link = folder.0.join("link.rs");
    std::os::unix::fs::symlink(&outside_file, &link).unwrap();

    // Wait past the strict 2s racy window so both kernel mtime and ctime are strictly older than now - 2s.
    std::thread::sleep(std::time::Duration::from_millis(2_100));

    let root = std::fs::canonicalize(&folder.0)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let path = format!("{root}/aged.rs");
    let missing = format!("{root}/missing.rs");
    let link_path = format!("{root}/link.rs");
    let dir_path = format!("{root}/subdir");
    let expected = format!("sha256:{}", content_hash_hex(body));
    let disk = DiskFs::new(&root).unwrap();

    // First check falls back to reading bytes and populates STAT_DIGEST_CACHE.
    assert_eq!(
        disk.verify_digests(&[
            (path.as_str(), expected.as_str()),
            (missing.as_str(), expected.as_str()),
            (link_path.as_str(), expected.as_str()),
            (dir_path.as_str(), expected.as_str()),
            (path.as_str(), ""),
        ]),
        vec![
            DigestStatus::Same,
            DigestStatus::Missing,
            DigestStatus::Denied,
            DigestStatus::Denied,
            DigestStatus::Drifted,
        ]
    );
    let reads_after_first = disk.verify_fallback_reads.load(Ordering::Relaxed);
    assert_eq!(reads_after_first, 2);

    // Second check on the unchanged aged file hits STAT_DIGEST_CACHE with zero file reads.
    assert_eq!(
        disk.verify_digests(&[(path.as_str(), expected.as_str())]),
        vec![DigestStatus::Same]
    );
    assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 1);
    assert_eq!(
        disk.verify_fallback_reads.load(Ordering::Relaxed),
        reads_after_first
    );

    // Modify the file (same length) -> immediately reports Drifted.
    std::fs::write(&file, b"pub fn aged_untracked_file() -> usize { 12 }\n").unwrap();
    assert_eq!(
        disk.verify_digests(&[(path.as_str(), expected.as_str())]),
        vec![DigestStatus::Drifted]
    );

    // Delete the file -> immediately reports Missing.
    std::fs::remove_file(&file).unwrap();
    assert_eq!(
        disk.verify_digests(&[(path.as_str(), expected.as_str())]),
        vec![DigestStatus::Missing]
    );

    // Swap the path for a symlink pointing at matching bytes -> Denied.
    std::os::unix::fs::symlink(&outside_file, &file).unwrap();
    assert_eq!(
        disk.verify_digests(&[(path.as_str(), expected.as_str())]),
        vec![DigestStatus::Denied]
    );

    // Swap the path for a directory -> Denied.
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    assert_eq!(
        disk.verify_digests(&[(path.as_str(), expected.as_str())]),
        vec![DigestStatus::Denied]
    );
}

#[test]
fn verify_digests_never_caches_within_racy_window_on_same_length_write() {
    let folder = Folder::new();
    let file = folder.0.join("racy.rs");
    let v1 = b"pub fn same_len() -> u32 { 1 }\n";
    let v2 = b"pub fn same_len() -> u32 { 2 }\n";
    assert_eq!(v1.len(), v2.len());
    std::fs::write(&file, v1).unwrap();

    let root = std::fs::canonicalize(&folder.0)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let path = format!("{root}/racy.rs");
    let expected_v1 = format!("sha256:{}", content_hash_hex(v1));
    let disk = DiskFs::new(&root).unwrap();

    // Both read() and verify_digests() within 2s must not trust or store a stat cache entry.
    assert_eq!(disk.read(&path).unwrap().digest, expected_v1);
    assert_eq!(
        disk.verify_digests(&[(path.as_str(), expected_v1.as_str())]),
        vec![DigestStatus::Same]
    );
    assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 0);

    // Rapid same-second overwrite with identical length (even with backdated mtime, ctime is fresh).
    std::fs::write(&file, v2).unwrap();
    let past = SystemTime::now() - std::time::Duration::from_secs(10);
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .and_then(|f| f.set_modified(past));

    assert_eq!(
        disk.verify_digests(&[(path.as_str(), expected_v1.as_str())]),
        vec![DigestStatus::Drifted]
    );
    assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 0);
}

#[test]
fn stat_digest_cache_enforces_capacity_and_second_chance_eviction() {
    let make_key = |ino: u64| StatKey {
        dev: 1,
        ino,
        mode: 0o100644,
        size: 16,
        mtime: 100,
        mtime_nsec: 0,
        ctime: 100,
        ctime_nsec: 0,
    };
    let mut cache = StatDigestCache::with_capacity(2);
    cache.insert(make_key(1), [1u8; 32]);
    cache.insert(make_key(2), [2u8; 32]);
    // Re-touching key 1 keeps it alive on eviction when key 3 arrives.
    assert_eq!(cache.get(&make_key(1)), Some([1u8; 32]));
    cache.insert(make_key(3), [3u8; 32]);
    assert_eq!(cache.entries.len(), 2);
    assert_eq!(cache.get(&make_key(3)), Some([3u8; 32]));
}

#[test]
fn cached_ancestor_replaced_with_link_is_refused_even_for_identical_content() {
    let scratch = Folder::new();
    let ws = scratch.0.join("workspace");
    std::fs::create_dir_all(ws.join("src/nested")).unwrap();
    let text = "fn sibling() {}";
    let digest = content_hash(text.as_bytes());
    std::fs::write(ws.join("src/nested/file.rs"), text).unwrap();
    let read = || DiskContentBacking.read_verified(ws.to_str().unwrap(), "src/nested/file.rs", &digest);
    assert_eq!(read().as_deref(), Some(text));
    std::fs::rename(ws.join("src"), scratch.0.join("old")).unwrap();
    std::os::unix::fs::symlink(scratch.0.join("old"), ws.join("src")).unwrap();
    assert_eq!(read(), None);
}

#[test]
fn disk_content_backing_caches_root_fd_and_refreshes_when_root_changes() {
    let scratch = Folder::new();
    let ws = scratch.0.join("ws_cached_root");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    let text_v1 = "pub fn cached_root_v1() {}\n";
    let sha_v1 = content_hash(text_v1.as_bytes());
    std::fs::write(ws.join("src/lib.rs"), text_v1).unwrap();
    let root = ws.to_str().unwrap();

    let backing = DiskContentBacking;
    assert_eq!(
        backing
            .read_verified(root, "src/lib.rs", &sha_v1)
            .as_deref(),
        Some(text_v1)
    );
    assert_eq!(
        backing
            .read_verified(root, "src/lib.rs", &sha_v1)
            .as_deref(),
        Some(text_v1)
    );
    {
        let cache = root_fd_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = cache.entries.get(root).expect("root fd cached");
        assert!(entry.hits >= 1, "expected cached root fd reuse");
    }

    // Replace workspace root directory with a fresh inode at the exact same path.
    std::fs::remove_dir_all(&ws).unwrap();
    std::fs::create_dir_all(ws.join("src")).unwrap();
    let text_v2 = "pub fn cached_root_v2() {}\n";
    let sha_v2 = content_hash(text_v2.as_bytes());
    std::fs::write(ws.join("src/lib.rs"), text_v2).unwrap();

    assert_eq!(backing.read_verified(root, "src/lib.rs", &sha_v1), None);
    assert_eq!(
        backing
            .read_verified(root, "src/lib.rs", &sha_v2)
            .as_deref(),
        Some(text_v2)
    );

    // Removing the root directory drops the stale entry and returns None.
    std::fs::remove_dir_all(&ws).unwrap();
    assert_eq!(backing.read_verified(root, "src/lib.rs", &sha_v2), None);
    assert!(
        !root_fd_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .contains_key(root)
    );

    // Verify RootFdCache strictly enforces its capacity cap.
    let mut small = RootFdCache::with_capacity(2);
    let dir_fd = Arc::new(
        crate::disk::code_search_prewarm::open_dir_nofollow(
            &std::fs::canonicalize(&scratch.0).unwrap(),
        )
        .unwrap(),
    );
    small.insert("r1".into(), 1, 1, Arc::clone(&dir_fd));
    small.insert("r2".into(), 1, 2, Arc::clone(&dir_fd));
    assert!(small.get("r1").is_some());
    small.insert("r3".into(), 1, 3, Arc::clone(&dir_fd));
    assert_eq!(small.entries.len(), 2);
    assert!(small.entries.contains_key("r1"));
    assert!(!small.entries.contains_key("r2"));
    assert!(small.entries.contains_key("r3"));
}

#[test]
fn verify_digests_matches_fallback_parity_for_oversized_file() {
    let folder = Folder::new();
    let file = folder.0.join("oversized.rs");
    let bytes = vec![b'a'; DEFAULT_MAX_FILE_BYTES + 1];
    std::fs::write(&file, &bytes).unwrap();

    let root = std::fs::canonicalize(&folder.0)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let path = format!("{root}/oversized.rs");
    let disk = DiskFs::new(&root).unwrap();

    let read = disk.read(&path).unwrap();
    assert_eq!(read.bytes.len(), DEFAULT_MAX_FILE_BYTES + 1);
    assert!(read.digest.is_empty());

    let expected = toshi_code_search::sha256::sha256_prefixed(&read.bytes);
    let wrong = format!("sha256:{}", "0".repeat(64));
    let checks = [
        (path.as_str(), expected.as_str()),
        (path.as_str(), wrong.as_str()),
        (path.as_str(), ""),
    ];
    let via_fallback = crate::workspace::pack::fs::verify_digests_via_read_batch(&disk, &checks);
    let actual = disk.verify_digests(&checks);
    assert_eq!(actual, via_fallback);
    assert_eq!(
        actual,
        vec![
            DigestStatus::Same,
            DigestStatus::Drifted,
            DigestStatus::Drifted,
        ]
    );
    assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 0);
}

#[test]
fn scan_raw_batch_skips_hashing_non_matches_enforces_limits_and_populates_oid_map_for_matches() {
    use std::process::Command;

    let repo = Folder::new();
    let outside = Folder::new();
    let cache = Folder::new();
    std::fs::create_dir_all(repo.0.join("src")).unwrap();
    std::fs::create_dir_all(repo.0.join("subdir")).unwrap();

    let past = SystemTime::now() - std::time::Duration::from_secs(10);
    let mut paths = Vec::new();
    for i in 0..24 {
        let file = repo.0.join(format!("src/item_{i:02}.rs"));
        let body = if i == 3 || i == 17 {
            format!("pub fn raw_needle_match_{i:02}() -> usize {{ {i} }}\n")
        } else {
            format!("pub fn unrelated_file_{i:02}() -> usize {{ {i} }}\n")
        };
        std::fs::write(&file, &body).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .and_then(|f| f.set_modified(past))
            .unwrap();
        paths.push(file);
    }
    let oversized = repo.0.join("src/oversized.rs");
    std::fs::write(
        &oversized,
        format!(
            "pub fn raw_needle_match_big() {{ /* {} */ }}\n",
            "a".repeat(256)
        ),
    )
    .unwrap();
    let outside_file = outside.0.join("outside.rs");
    std::fs::write(&outside_file, "pub fn raw_needle_match_link() {}\n").unwrap();
    let link = repo.0.join("src/link.rs");
    std::os::unix::fs::symlink(&outside_file, &link).unwrap();

    for args in [["init", "-q"], ["add", "src"]] {
        assert!(
            Command::new("git")
                .current_dir(&repo.0)
                .env("HOME", &outside.0)
                .env("XDG_CONFIG_HOME", &outside.0)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }

    let root = std::fs::canonicalize(&repo.0)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let mut batch_paths: Vec<String> = paths
        .iter()
        .enumerate()
        .map(|(i, _)| format!("{root}/src/item_{i:02}.rs"))
        .collect();
    batch_paths.push(format!("{root}/src/oversized.rs")); // idx 24
    batch_paths.push(format!("{root}/src/link.rs")); // idx 25
    batch_paths.push(format!("{root}/subdir")); // idx 26
    batch_paths.push(format!("{root}/src/missing.rs")); // idx 27
    let refs: Vec<&str> = batch_paths.iter().map(String::as_str).collect();

    let matched_3_digest = format!(
        "sha256:{}",
        content_hash_hex(b"pub fn raw_needle_match_03() -> usize { 3 }\n")
    );
    let matched_17_digest = format!(
        "sha256:{}",
        content_hash_hex(b"pub fn raw_needle_match_17() -> usize { 17 }\n")
    );
    let unmatched_0_digest = format!(
        "sha256:{}",
        content_hash_hex(b"pub fn unrelated_file_00() -> usize { 0 }\n")
    );

    let predicate_calls = AtomicUsize::new(0);
    {
        let disk = DiskFs::new(&root)
            .unwrap()
            .with_cache_root(CacheRoot::Direct(cache.0.clone()));
        let results = disk.scan_raw_batch(&refs, 128, &|idx, bytes| {
            assert!(
                idx < 24,
                "oversized/link/dir/missing must not reach predicate (idx={idx})"
            );
            predicate_calls.fetch_add(1, Ordering::Relaxed);
            bytes
                .windows(b"raw_needle_match_".len())
                .any(|w| w == b"raw_needle_match_")
        });
        assert_eq!(results.len(), refs.len());
        assert_eq!(predicate_calls.load(Ordering::Relaxed), 24);
        assert_eq!(
            disk.scan_raw_hashes.load(Ordering::Relaxed),
            2,
            "only the 2 matching files may be hashed"
        );

        for (idx, res) in results.iter().enumerate().take(24) {
            let maybe = res.as_ref().expect("regular file scan succeeds");
            if idx == 3 || idx == 17 {
                let bytes = maybe.as_ref().expect("matching file returns bytes");
                assert!(
                    std::str::from_utf8(bytes)
                        .unwrap()
                        .contains(&format!("raw_needle_match_{idx:02}"))
                );
            } else {
                assert!(maybe.is_none(), "non-matching file {idx} must return None");
            }
        }
        assert!(
            results[24].as_ref().unwrap().is_none(),
            "oversized file must return Ok(None)"
        );
        assert!(fs_denied(results[25].as_ref().unwrap_err()));
        assert!(fs_denied(results[26].as_ref().unwrap_err()));
        assert!(fs_not_found(results[27].as_ref().unwrap_err()));
    }

    // Fresh DiskFs reloads flushed oid-map: matched files hit Tier 1 with 0 fallback reads,
    // while non-matching files were never inserted into oid-map.
    let reloaded = DiskFs::new(&root)
        .unwrap()
        .with_cache_root(CacheRoot::Direct(cache.0.clone()));
    assert_eq!(
        reloaded.verify_digests(&[
            (batch_paths[3].as_str(), matched_3_digest.as_str()),
            (batch_paths[17].as_str(), matched_17_digest.as_str()),
        ]),
        vec![DigestStatus::Same, DigestStatus::Same]
    );
    assert_eq!(reloaded.verify_oid_hits.load(Ordering::Relaxed), 2);
    assert_eq!(reloaded.verify_fallback_reads.load(Ordering::Relaxed), 0);

    assert_eq!(
        reloaded.verify_digests(&[(batch_paths[0].as_str(), unmatched_0_digest.as_str())]),
        vec![DigestStatus::Same]
    );
    assert_eq!(
        reloaded.verify_oid_hits.load(Ordering::Relaxed),
        2,
        "unmatched file must not have been recorded in oid-map"
    );
}

#[test]
fn foreground_and_background_pools_run_independently() {
    use std::sync::{Barrier, Condvar};
    use std::time::Duration;

    let folder = Folder::new();
    let mut paths = Vec::new();
    for i in 0..8 {
        let file = folder.0.join(format!("fg_{i}.rs"));
        std::fs::write(&file, format!("pub fn fg_fn_{i}() {{}}\n")).unwrap();
        paths.push(file.to_string_lossy().into_owned());
    }
    let root = std::fs::canonicalize(&folder.0)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let fg_paths: Vec<String> = (0..8).map(|i| format!("{root}/fg_{i}.rs")).collect();

    let bg_slots = bg_pool_threads();
    assert!((2..=4).contains(&bg_slots));
    assert!((4..=16).contains(&fg_pool_threads()));

    let all_bg_entered = Arc::new(Barrier::new(bg_slots + 1));
    let release_gate = Arc::new((Mutex::new(false), Condvar::new()));

    struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let (lock, cv) = &*self.0;
            *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
            cv.notify_all();
        }
    }
    let _release_guard = ReleaseOnDrop(Arc::clone(&release_gate));

    let entered_bg = Arc::clone(&all_bg_entered);
    let gate_bg = Arc::clone(&release_gate);
    let bg_holder = std::thread::spawn(move || {
        let items: Vec<usize> = (0..bg_slots).collect();
        par_map_slice_with(PoolPriority::Background, &items, |_| {
            entered_bg.wait();
            let (lock, cv) = &*gate_bg;
            let mut done = lock.lock().unwrap_or_else(PoisonError::into_inner);
            while !*done {
                done = cv.wait(done).unwrap_or_else(PoisonError::into_inner);
            }
        });
    });

    // Wait until every single BG_POOL worker thread is blocked.
    all_bg_entered.wait();

    // While BG_POOL is 100% saturated, foreground stat_batch and scan_raw_batch must complete immediately.
    let (tx, rx) = mpsc::channel();
    let fg_root = root.clone();
    let fg_paths_clone = fg_paths.clone();
    let fg_runner = std::thread::spawn(move || {
        let fg_disk = DiskFs::new(&fg_root).unwrap();
        assert_eq!(fg_disk.pool_priority, PoolPriority::Foreground);
        let refs: Vec<&str> = fg_paths_clone.iter().map(String::as_str).collect();
        let stats = fg_disk.stat_batch(&refs);
        let scans = fg_disk.scan_raw_batch(&refs, 1024, &|idx, bytes| {
            idx == 2 && bytes.starts_with(b"pub fn fg_fn_2")
        });
        let _ = tx.send((
            stats.len(),
            scans
                .into_iter()
                .filter(|r| matches!(r, Ok(Some(_))))
                .count(),
        ));
    });

    let (stat_len, scan_hits) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("foreground pool must not be blocked by saturated background pool");
    assert_eq!(stat_len, 8);
    assert_eq!(scan_hits, 1);
    fg_runner.join().unwrap();

    // Unblock BG_POOL and verify with_background_priority sets Background mode cleanly.
    drop(_release_guard);
    bg_holder.join().unwrap();

    let bg_disk = DiskFs::new(&root).unwrap().with_background_priority();
    assert_eq!(bg_disk.pool_priority, PoolPriority::Background);
    let refs: Vec<&str> = fg_paths.iter().map(String::as_str).collect();
    let bg_scans = bg_disk.scan_raw_batch(&refs, 1024, &|idx, _| idx == 5);
    assert_eq!(bg_scans.len(), 8);
    assert!(bg_scans[5].as_ref().unwrap().is_some());
}

#[test]
fn scan_raw_tls_scratch_reuses_shrinks_oversized_and_clears_on_idle() {
    use crate::disk::disk_fs::pinned::{
        SCAN_SCRATCH_MAX_CAP, clear_scan_read_scratch, scan_read_scratch_cap,
    };

    let repo = crate::server::correctness_tests::TempRepo::new("scan-tls");
    let sub = repo.path().join("pkg/sub");
    std::fs::create_dir_all(&sub).unwrap();
    let small_a = sub.join("a.rs");
    let small_b = sub.join("b.rs");
    let large = sub.join("large.rs");
    let oversized = sub.join("oversized.rs");
    std::fs::write(&small_a, "fn alpha() {}\n").unwrap();
    std::fs::write(&small_b, "fn beta() {}\n").unwrap();
    std::fs::write(&large, vec![b'x'; SCAN_SCRATCH_MAX_CAP + 4096]).unwrap();
    std::fs::write(&oversized, vec![b'y'; SCAN_SCRATCH_MAX_CAP + 8192]).unwrap();

    let root = repo.path().to_str().unwrap();
    let disk = DiskFs::open_without_git_index(root).unwrap();
    let paths_a = [small_a.to_str().unwrap()];
    let paths_b = [small_b.to_str().unwrap()];
    let paths_over = [oversized.to_str().unwrap()];
    let paths_large = [large.to_str().unwrap()];

    // First small file allocates TLS scratch; second reuses the exact same capacity (same thread: len == 1).
    let r1 = disk.scan_raw_batch(&paths_a, SCAN_SCRATCH_MAX_CAP + 8192, &|_, bytes| {
        bytes.starts_with(b"fn alpha")
    });
    assert!(r1[0].as_ref().unwrap().is_some());
    let cap_after_a = scan_read_scratch_cap();
    assert!(cap_after_a > 0 && cap_after_a <= SCAN_SCRATCH_MAX_CAP);
    let r2 = disk.scan_raw_batch(&paths_b, SCAN_SCRATCH_MAX_CAP + 8192, &|_, _| false);
    assert!(r2[0].as_ref().unwrap().is_none());
    assert_eq!(scan_read_scratch_cap(), cap_after_a);

    // Oversized file is rejected via stat before reading or growing TLS scratch.
    let r_over = disk.scan_raw_batch(&paths_over, 64, &|_, _| {
        panic!("oversized file must never reach predicate")
    });
    assert!(r_over[0].as_ref().unwrap().is_none());
    assert_eq!(scan_read_scratch_cap(), cap_after_a);

    // Large file exceeding SCAN_SCRATCH_MAX_CAP shrinks TLS scratch back to 0 immediately.
    let r_large = disk.scan_raw_batch(&paths_large, SCAN_SCRATCH_MAX_CAP + 16384, &|_, _| false);
    assert!(r_large[0].as_ref().unwrap().is_none());
    assert_eq!(scan_read_scratch_cap(), 0);

    // Populate again and verify idle cleanup drops the buffer.
    let _ = disk.scan_raw_batch(&paths_a, SCAN_SCRATCH_MAX_CAP, &|_, _| false);
    assert!(scan_read_scratch_cap() > 0);
    clear_scan_read_scratch();
    assert_eq!(scan_read_scratch_cap(), 0);
}

#[test]
fn grouped_batch_io_preserves_shuffled_order_across_directories() {
    let repo = Folder::new();
    let dirs = ["alpha", "beta", "gamma", "delta"];
    let mut created = Vec::new();
    for (d_idx, dir) in dirs.iter().enumerate() {
        std::fs::create_dir_all(repo.0.join(dir)).unwrap();
        for f_idx in 0..24usize {
            let abs = repo.0.join(dir).join(format!("f_{f_idx:02}.rs"));
            let body = format!("pub fn fn_{d_idx}_{f_idx}() -> usize {{ {f_idx} }}\n");
            std::fs::write(&abs, &body).unwrap();
            created.push((abs.to_string_lossy().into_owned(), body));
        }
    }
    // Deterministic interleaved order so adjacent items always change parent directory.
    let mut shuffled = Vec::with_capacity(created.len());
    for f_idx in 0..24usize {
        for d_idx in (0..dirs.len()).rev() {
            shuffled.push(created[d_idx * 24 + f_idx].clone());
        }
    }
    assert!(shuffled.len() >= 96);
    let paths: Vec<&str> = shuffled.iter().map(|(p, _)| p.as_str()).collect();
    let disk = DiskFs::open_without_git_index(repo.0.to_str().unwrap()).unwrap();

    let stats = disk.stat_batch(&paths);
    assert_eq!(stats.len(), paths.len());
    for (i, res) in stats.into_iter().enumerate() {
        let st = res.unwrap().unwrap();
        assert_eq!(st.path, paths[i]);
        assert_eq!(st.size, shuffled[i].1.len() as u64);
    }

    let reads = disk.read_batch(&paths);
    assert_eq!(reads.len(), paths.len());
    for (i, res) in reads.into_iter().enumerate() {
        let c = res.unwrap();
        assert_eq!(std::str::from_utf8(&c.bytes).unwrap(), shuffled[i].1);
    }

    let scans = disk.scan_raw_batch(&paths, 4096, &|orig_idx, bytes| {
        let expected = shuffled[orig_idx].1.as_bytes();
        bytes == expected && orig_idx % 2 == 0
    });
    assert_eq!(scans.len(), paths.len());
    for (i, res) in scans.into_iter().enumerate() {
        let hit = res.unwrap();
        if i % 2 == 0 {
            assert_eq!(hit.as_deref(), Some(shuffled[i].1.as_bytes()));
        } else {
            assert!(hit.is_none());
        }
    }
}

#[test]
fn snippet_cache_caches_old_files_and_respects_racy_window() {
    let repo = Folder::new();
    let path = repo.0.join("cached.rs");
    std::fs::write(&path, "fn cached(){").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut st_old = fstat_fd(&file).unwrap();
    st_old.st_mtime = 1_000;
    st_old.st_mtime_nsec = 0;
    st_old.st_ctime = 1_000;
    st_old.st_ctime_nsec = 0;
    let mut st_new = st_old;
    st_new.st_mtime = 1_000_000;
    st_new.st_ctime = 1_000_000;
    let now_ns = Some(1_000_001i128 * 1_000_000_000);
    let sha = content_hash(b"fn cached(){");

    snippet_cache::clear();
    assert_eq!(snippet_cache::len(), 0);
    snippet_cache::insert(&st_new, sha, "fn cached(){", now_ns);
    assert_eq!(snippet_cache::len(), 0, "fresh file inside racy window must not cache");
    assert_eq!(snippet_cache::get(&st_new, &sha, now_ns), None);

    snippet_cache::insert(&st_old, sha, "fn cached(){", now_ns);
    assert_eq!(snippet_cache::get(&st_old, &sha, now_ns).as_deref(), Some("fn cached(){"));
    assert_eq!(snippet_cache::get(&st_old, &[9u8; 32], now_ns), None);
    snippet_cache::clear();
    assert_eq!(snippet_cache::len(), 0);
}