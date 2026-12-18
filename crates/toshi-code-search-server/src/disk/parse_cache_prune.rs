//! Infrequent cleanup of the legacy loose cache and manifests. Never descend more than one shard deep.

use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use super::{ABSENT, DiskParseBlobStore, pack, try_lock_file};
use crate::disk::safe_fs::{
    TMP_PREFIX, is_regular, list_dir, mtime_of, stat_at, sub_dir, write_atomic,
};
use crate::disk::{OPEN_FOLDER, open_at};

const LEGACY_RECLAIM_MAX_FILES_PER_PASS: usize = 1024;
const LEGACY_BLOB_GRACE: Duration = Duration::from_secs(300);
const DEFAULT_MAX_MANIFEST_AGE: Duration = Duration::from_secs(7 * 86_400);
const MTIME_REFRESH_AGE: Duration = Duration::from_secs(3600);
const MAINTENANCE_THROTTLE: Duration = Duration::from_secs(300);
const STAMP: &CStr = c".prune-stamp";

#[derive(Default)]
pub(crate) struct ReclaimStats {
    pub(crate) removed_files: usize,
    pub(crate) removed_dirs: usize,
}

pub(super) fn refresh_manifest_mtime(file: &File) {
    if let Ok(modified) = file.metadata().and_then(|m| m.modified())
        && modified.elapsed().is_ok_and(|age| age >= MTIME_REFRESH_AGE)
    {
        // SAFETY: the opened regular file stays live; null sets both timestamps to now.
        unsafe { libc::futimens(file.as_raw_fd(), std::ptr::null()) };
    }
}

fn unlink(dir: &OwnedFd, name: &CStr, flags: libc::c_int) -> bool {
    // SAFETY: the parent is pinned and name is one NUL-terminated component. No links are followed.
    unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) == 0 }
}

impl DiskParseBlobStore {
    /// The publishing thread has released its staging/flush locks. Never wait for another GC.
    pub(super) fn maintain(&self) {
        let Some(root) = self.root.open(false) else {
            return;
        };
        let Some(dir) = sub_dir(&root, pack::PACKS_DIR, false) else {
            return;
        };
        let Some(_lock) = try_lock_file(&dir, pack::PACK_GC_LOCK) else {
            return;
        };
        if let Ok(st) = stat_at(&dir, STAMP)
            && is_regular(&st)
            && mtime_of(&st)
                .elapsed()
                .is_ok_and(|age| age < MAINTENANCE_THROTTLE)
        {
            return;
        }
        if !pack::PackStore::has_valid_pack(&dir) {
            return;
        }
        self.reclaim_in(&root, LEGACY_RECLAIM_MAX_FILES_PER_PASS, LEGACY_BLOB_GRACE);
        prune_manifests_in(&root, DEFAULT_MAX_MANIFEST_AGE, pack::DEFAULT_GRACE_WINDOW);
        // Replace a regular stamp atomically, never opening even a hard-linked stamp for writing.
        let _ = write_atomic(&dir, STAMP, b"");
    }

    #[cfg(test)]
    pub(crate) fn reclaim_legacy_blobs_bounded(&self, max_files: usize) -> ReclaimStats {
        let Some(root) = self.root.open(false) else {
            return ReclaimStats::default();
        };
        self.reclaim_in(&root, max_files, Duration::ZERO)
    }

    #[cfg(test)]
    pub(crate) fn prune_stale_manifests_with_age(
        &self,
        max_age: Duration,
        tmp_grace: Duration,
    ) -> usize {
        let Some(root) = self.root.open(false) else {
            return 0;
        };
        prune_manifests_in(&root, max_age, tmp_grace)
    }

    fn reclaim_in(&self, root: &OwnedFd, max_files: usize, min_age: Duration) -> ReclaimStats {
        let mut stats = ReclaimStats::default();
        let Some(blobs) = sub_dir(root, "blobs", false) else {
            return stats;
        };
        let mut remaining = max_files;
        let now = SystemTime::now();
        for name in list_dir(&blobs) {
            if remaining == 0 {
                break;
            }
            let Ok(st) = stat_at(&blobs, &name) else {
                continue;
            };
            if is_regular(&st) {
                if now
                    .duration_since(mtime_of(&st))
                    .is_ok_and(|age| age >= min_age)
                {
                    remaining -= 1;
                    stats.removed_files += usize::from(unlink(&blobs, &name, 0));
                }
            } else if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                // Legacy shard directories are hex strings. Never convert a foreign name lossily.
                let Ok(shard) = name.to_str() else { continue };
                let Ok(child) = open_at(blobs.as_raw_fd(), OsStr::new(shard), OPEN_FOLDER) else {
                    continue;
                };
                for entry in list_dir(&child) {
                    if remaining == 0 {
                        break;
                    }
                    if let Ok(st) = stat_at(&child, &entry)
                        && is_regular(&st)
                        && now
                            .duration_since(mtime_of(&st))
                            .is_ok_and(|age| age >= min_age)
                    {
                        remaining -= 1;
                        stats.removed_files += usize::from(unlink(&child, &entry, 0));
                    }
                }
                if list_dir(&child).is_empty() {
                    drop(child);
                    stats.removed_dirs += usize::from(unlink(&blobs, &name, libc::AT_REMOVEDIR));
                }
            }
        }
        if list_dir(&blobs).is_empty() {
            drop(blobs);
            if unlink(root, c"blobs", libc::AT_REMOVEDIR) {
                stats.removed_dirs += 1;
                self.legacy_blobs.store(ABSENT, Ordering::Relaxed);
            }
        }
        stats
    }
}

fn prune_manifests_in(root: &OwnedFd, max_age: Duration, tmp_grace: Duration) -> usize {
    let Some(dir) = sub_dir(root, "manifests", false) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0;
    for name in list_dir(&dir) {
        let limit = if name.to_bytes().starts_with(TMP_PREFIX.as_bytes()) {
            tmp_grace
        } else if name.to_bytes().ends_with(b".json") {
            max_age
        } else {
            continue;
        };
        if let Ok(st) = stat_at(&dir, &name)
            && is_regular(&st)
            && now
                .duration_since(mtime_of(&st))
                .is_ok_and(|age| age > limit)
            && unlink(&dir, &name, 0)
        {
            removed += 1;
        }
    }
    removed
}
