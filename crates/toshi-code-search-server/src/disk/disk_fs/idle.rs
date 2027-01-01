//! Idle reclamation of stat digests and pinned workspace handles.

use super::*;

pub(crate) fn clear_idle_caches() {
    super::pinned::clear_scan_read_scratch();
    super::parents::clear();
    super::snippet_cache::clear();
    crate::disk::git_index::clear_snapshot_cache();
    crate::disk::shard_lineage::clear_oid_cache();
    if let Some(cache) = STAT_DIGEST_CACHE.get() {
        clear_digests(cache);
    }
    if let Some(cache) = ROOT_FD_CACHE.get() {
        *cache.lock().unwrap_or_else(PoisonError::into_inner) = RootFdCache::new();
    }
}

fn clear_digests(cache: &Mutex<StatDigestCache>) {
    let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
    *cache = StatDigestCache::with_capacity(cache.max_entries);
}

#[test]
fn idle_releases_digest_storage_and_prunes_unlinked_roots() {
    let repo = crate::server::correctness_tests::TempRepo::new("idle-root");
    let path = repo.path().join("worktree");
    std::fs::create_dir(&path).unwrap();
    let fd = Arc::new(crate::disk::code_search_prewarm::open_dir_nofollow(&path).unwrap());
    let key = StatKey::from_stat(&fstat_fd(&*fd).unwrap()).unwrap();
    let digests = Mutex::new(StatDigestCache::with_capacity(2));
    digests.lock().unwrap().insert(key, [1; 32]);
    clear_digests(&digests);
    let cleared = digests.lock().unwrap();
    assert_eq!(cleared.entries.capacity(), 0);
    assert_eq!(cleared.order.capacity(), 0);

    let roots = Mutex::new(RootFdCache::new());
    roots
        .lock()
        .unwrap()
        .insert(path.to_str().unwrap().into(), key.dev, key.ino, fd.clone());
    prune_roots(&roots);
    assert_eq!(Arc::strong_count(&fd), 2);
    std::fs::remove_dir(&path).unwrap();
    prune_roots(&roots);
    assert_eq!(Arc::strong_count(&fd), 1);
    assert!(roots.lock().unwrap().entries.is_empty());
}

pub(crate) fn prune_stale_root_fds() {
    if let Some(cache) = ROOT_FD_CACHE.get() {
        prune_roots(cache);
    }
}

fn prune_roots(cache: &Mutex<RootFdCache>) {
    // Don't hold the cache lock over filesystem calls. A reader may still use
    // an old handle or replace it between the snapshot and the unlink.
    let roots: Vec<_> = cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entries
        .iter()
        .map(|(root, e)| (root.clone(), e.dev, e.ino, Arc::clone(&e.fd)))
        .collect();
    for (root, dev, ino, fd) in roots {
        if !root_matches(&root, dev, ino, &fd) {
            cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove_if_same(&root, dev, ino);
        }
    }
}

pub(super) fn root_matches(root: &str, dev: u64, ino: u64, fd: &OwnedFd) -> bool {
    std::fs::metadata(root)
        .is_ok_and(|meta| meta.is_dir() && meta.dev() == dev && meta.ino() == ino)
        && fstat_fd(fd).is_ok_and(|st| st.st_nlink > 0)
}
