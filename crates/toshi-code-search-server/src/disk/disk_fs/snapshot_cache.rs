//! Small LRUs of parsed repository files. A miss reads the same descriptor
//! that supplied the key, without holding the LRU lock over I/O or parsing.

use std::fs::File;

use super::{Arc, Mutex, OnceLock, PoisonError, Read, StatKey, VecDeque, fstat_fd};

const CAPACITY: usize = 4;

struct Entry<K, T> {
    key: K,
    stat: StatKey,
    parsed: Arc<OnceLock<Option<Arc<T>>>>,
}

pub(in crate::disk) struct SnapshotCache<K, T>(Mutex<VecDeque<Entry<K, T>>>);

impl<K: Eq, T> SnapshotCache<K, T> {
    pub(in crate::disk) const fn new() -> Self {
        Self(Mutex::new(VecDeque::new()))
    }

    pub(in crate::disk) fn clear(&self) {
        let entries = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        drop(entries);
    }

    pub(in crate::disk) fn load(
        &self,
        key: K,
        file: File,
        cap: u64,
        parse: impl FnOnce(&[u8], (i64, i64)) -> Option<T>,
    ) -> Option<Arc<T>> {
        let st = fstat_fd(&file).ok()?;
        let stat = StatKey::from_stat(&st)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG || stat.size > cap {
            return None;
        }
        let slot = {
            let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let existing = entries
                .iter()
                .position(|e| e.key == key)
                .and_then(|i| entries.remove(i));
            let parsed = existing
                .filter(|e| e.stat == stat)
                .map(|e| e.parsed)
                .unwrap_or_default();
            if entries.len() == CAPACITY {
                entries.pop_front();
            }
            entries.push_back(Entry {
                key,
                stat,
                parsed: parsed.clone(),
            });
            parsed
        };

        // Concurrent opens of this version share one parse. A clear or a newer
        // version detaches this slot, so a slow load cannot repopulate the LRU.
        let result = slot.get_or_init(|| {
            let mut bytes = Vec::with_capacity(stat.size as usize);
            (&file).take(stat.size + 1).read_to_end(&mut bytes).ok()?;
            if bytes.len() as u64 != stat.size
                || StatKey::from_stat(&fstat_fd(&file).ok()?)? != stat
            {
                return None;
            }
            parse(&bytes, (stat.mtime, stat.mtime_nsec)).map(Arc::new)
        });
        if result.is_none() {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|entry| !Arc::ptr_eq(&entry.parsed, &slot));
        }
        result.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::disk_fs::{CacheRoot, GitIndexSnapshot, OidShaMap, clear_idle_caches};
    use crate::server::correctness_tests::TempRepo;
    use std::fs;
    use std::process::Command;

    #[test]
    fn least_recently_used_snapshot_is_evicted() {
        let repo = TempRepo::new("snapshot-lru");
        let path = repo.path().join("file");
        fs::write(&path, "bytes").unwrap();
        let cache = SnapshotCache::new();
        let load = |key| {
            cache
                .load(key, File::open(&path).unwrap(), 10, |_, _| Some(key))
                .unwrap()
        };
        let first = load(0);
        let second = load(1);
        for key in 2..CAPACITY {
            load(key);
        }
        assert!(Arc::ptr_eq(&first, &load(0)));
        load(CAPACITY);
        assert!(Arc::ptr_eq(&first, &load(0)));
        assert!(!Arc::ptr_eq(&second, &load(1)));
    }

    #[test]
    fn parsed_files_hit_reload_on_replacement_and_clear_on_idle() {
        // A process-wide idle clear would race other digest and root-cache tests.
        const CHILD: &str = "TOSHI_TEST_IDLE_SNAPSHOT_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap()])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let log = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success() && log.contains("1 passed"), "{log}");
            return;
        }

        let repo = TempRepo::new("snapshot-files");
        let root = repo.path();
        repo.git(&["init", "-q"]);
        repo.write("a", "tracked");
        repo.git(&["add", "a"]);
        let index = || GitIndexSnapshot::load(root).unwrap();
        let first = index();
        assert!(Arc::ptr_eq(&first, &index()));
        repo.write("b", "second");
        repo.git(&["add", "b"]);
        let second = index();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!((first.entry_count(), second.entry_count()), (1, 2));

        let cache = CacheRoot::Direct(root.join("cache"));
        let id = &second.repo_id;
        let oid = "a".repeat(40);
        let mut writer = OidShaMap::default();
        let load = || OidShaMap::load(&cache, id);
        let sha = "b".repeat(64);
        writer.insert(&oid, 1, &sha);
        writer.flush(&cache, id);
        let old = load();
        assert!(Arc::ptr_eq(&old, &load()));
        let path = cache
            .path()
            .join("shards/lineage")
            .join(format!("oid-map-{id}.json"));
        let before = fs::metadata(&path).unwrap();
        let changed = "c".repeat(64);
        writer.insert(&oid, 1, &changed);
        writer.flush(&cache, id);
        File::open(&path)
            .unwrap()
            .set_modified(before.modified().unwrap())
            .unwrap();
        assert_eq!(fs::metadata(path).unwrap().len(), before.len());
        let new = load();
        assert!(!Arc::ptr_eq(&old, &new));
        assert_eq!(old.lookup(&oid, 1), Some(sha.as_str()));
        assert_eq!(new.lookup(&oid, 1), Some(changed.as_str()));

        clear_idle_caches();
        assert!(!Arc::ptr_eq(&second, &index()));
        assert!(!Arc::ptr_eq(&new, &load()));
    }
}
