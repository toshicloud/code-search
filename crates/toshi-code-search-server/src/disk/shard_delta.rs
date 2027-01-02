//! Small exact-key overlays share the pinned shard directory, atomic writer
//! and retention budget. They never enter the mapped base-shard cache.
use super::*;
use std::io::Read;
use toshi_code_search::shard_store::MAX_DELTA_BYTES;

const SUFFIX: &str = ".tshdelta";

fn name(key: &str) -> Option<CString> {
    if !is_valid_hex64(key) {
        return None;
    }
    CString::new(format!("{key}{SUFFIX}")).ok()
}

/// Retain the suffix for overlays, so neither the lineage protection nor
/// live mmap eviction for a like-named base applies to the overlay.
pub(super) fn retention_key(name: &CStr) -> Option<&str> {
    let name = name.to_str().ok()?;
    if let Some(key) = name.strip_suffix(SHARD_SUFFIX) {
        return is_valid_hex64(key).then_some(key);
    }
    is_valid_hex64(name.strip_suffix(SUFFIX)?).then_some(name)
}

impl DiskShardStore {
    pub(super) fn read_delta(&self, key: &str) -> Option<Vec<u8>> {
        let (file, meta) = open_shard(&self.shards_dir(false)?, &name(key)?)?;
        let size = usize::try_from(meta.len()).ok()?;
        if size > MAX_DELTA_BYTES {
            return None;
        }
        let mut bytes = Vec::with_capacity(size);
        file.take(size as u64 + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() == size).then_some(bytes)
    }

    pub(super) fn write_delta(&self, key: &str, bytes: &[u8]) -> Option<()> {
        if bytes.is_empty()
            || bytes.len() > MAX_DELTA_BYTES
            || bytes.len() as u64 > self.max_total_bytes
        {
            return None;
        }
        let name = name(key)?;
        let dir = self.shards_dir(true)?;
        write_atomic_streaming(
            &dir,
            &name,
            bytes.len() as u64,
            MAX_DELTA_BYTES as u64,
            &mut |out| out.write_all(bytes),
        )?;
        self.prune(&dir, &name);
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::correctness_tests::TempRepo;
    use toshi_code_search::engine::{CodeSearchIndex, GraphCaps};

    #[test]
    fn delta_size_age_and_count_are_bounded() {
        let dir = TempRepo::new("delta-retention");
        let store = DiskShardStore::with_limits(dir.path().to_owned(), 2, MAX_SHARD_BYTES);
        let key = "a".repeat(64);
        assert!(!store.store_delta("not-a-key", b"delta"));
        assert!(!store.store_delta(&key, &vec![0; MAX_DELTA_BYTES + 1]));
        assert!(store.store_delta(&key, b"delta"));
        assert_eq!(store.load_delta(&key).unwrap(), b"delta");
        let path = dir.path().join("shards").join(format!("{key}{SUFFIX}"));
        // Published mappings are read-only; replace the directory entry
        // to simulate an oversized file from another writer.
        std::fs::remove_file(&path).unwrap();
        let file = File::create_new(&path).unwrap();
        file.set_len(MAX_DELTA_BYTES as u64 + 1).unwrap();
        assert!(store.load_delta(&key).is_none());
        file.set_modified(SystemTime::UNIX_EPOCH).unwrap();
        store.store_shard(&"b".repeat(64), b"base").unwrap();
        assert!(!path.exists());
        for c in ["c", "d", "e"] {
            assert!(store.store_delta(&c.repeat(64), b"delta"));
        }
        assert_eq!(list_dir(&store.shards_dir(false).unwrap()).len(), 2);
    }

    #[test]
    fn five_document_overlay_survives_a_new_store_without_source_files() {
        use std::collections::BTreeMap;
        use toshi_code_search::sha256::sha256_hex;
        let dir = TempRepo::new("disk-overlay");
        let root = dir.path().to_str().unwrap();
        let open = || DiskShardStore::with_limits(dir.path().to_owned(), 4, MAX_SHARD_BYTES);
        let store = open();
        let (base, delta) = ("1".repeat(64), "2".repeat(64));
        let mut live = BTreeMap::new();
        let mut index = CodeSearchIndex::new();
        for i in 0..128 {
            let path = format!("src/file{i}.rs");
            let body = format!("pub fn original_{i}() {{}}");
            live.insert(path.clone(), Some(sha256_hex(body.as_bytes())));
            assert!(index.upsert_file(path, &body));
        }
        assert!(index.seal_to_shard_in(&store, &base, Some(root)));
        for i in 0..5 {
            let path = format!("src/file{i}.rs");
            let body = format!("pub fn changed_{i}() {{ original_42(); }}");
            live.insert(path.clone(), Some(sha256_hex(body.as_bytes())));
            assert!(index.upsert_file(path, &body));
        }
        assert!(index.seal_delta_to_store(&store, &delta, &base));
        let shards = dir.path().join("shards");
        let size = |name| std::fs::metadata(shards.join(name)).unwrap().len();
        assert!(size(format!("{delta}{SUFFIX}")) < size(format!("{base}{SHARD_SUFFIX}")));
        assert!(!shards.join(format!("{delta}{SHARD_SUFFIX}")).exists());
        drop(index);
        drop(store);
        let store = open();
        let mut reopened = CodeSearchIndex::new();
        reopened
            .reopen_delta_in(&store, &delta, &live, usize::MAX, Some(root))
            .unwrap();
        assert_eq!(reopened.len(), 128);
        assert_eq!(
            reopened.file_content("src/file0.rs").as_deref(),
            Some("pub fn changed_0() { original_42(); }")
        );
        assert_eq!(reopened.symbols_in("src/file0.rs")[0].name, "changed_0");
        assert_eq!(store.advise_idle_shards(), 1);
    }

    #[test]
    fn idle_releases_opened_graph_blocks() {
        let dir = TempRepo::new("idle-decoded");
        let store = DiskShardStore::with_limits(dir.path().to_owned(), 4, MAX_SHARD_BYTES);
        let key = "d".repeat(64);
        let mut index = CodeSearchIndex::new();
        assert!(index.upsert_file("target.rs", "fn target() {}"));
        assert!(index.upsert_file("caller.rs", "fn caller() { target(); }"));
        assert!(index.seal_to_shard_in(&store, &key, None));
        let opened = store.load_opened_shard(&key).unwrap();
        let symbol = &index.symbols_in("target.rs")[0];
        let query = || {
            index.symbol_graph(
                "target.rs",
                symbol,
                GraphCaps {
                    callers: 10,
                    callees: 10,
                    tests: 10,
                },
                |_| true,
            )
        };
        let before = query();
        let graph_bytes = opened.owned_bytes();
        assert!(graph_bytes > 0);
        index.caller_check("target.rs", symbol, &before, |_| true);
        assert!(opened.owned_bytes() > graph_bytes);
        assert_eq!(store.advise_idle_shards(), 1);
        assert_eq!(opened.owned_bytes(), 0);
        assert_eq!(query(), before);
    }
}
