//! Exercise the real unlinked scratch provider and atomic publisher.
use super::*;
use crate::workspace::code_search::WorkspaceCodeSearch;
use std::io;
use std::os::unix::fs::MetadataExt;
use toshi_code_search::engine::{
    CodeSearchIndex, ColdShardBuilder, prepare_doc_with_sha256_compact,
};

struct Observed {
    disk: DiskShardStore,
    flushes: AtomicUsize,
    refuse: bool,
}

impl IndexShardStore for Observed {
    fn create_scratch_file(&self) -> Option<(File, File)> {
        let pair = self.disk.create_scratch_file()?;
        assert_eq!(pair.0.metadata().unwrap().nlink(), 0);
        assert_eq!(pair.1.metadata().unwrap().nlink(), 0);
        Some(pair)
    }
    fn advise_scratch_dontneed(&self, file: &File) {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        self.disk.advise_scratch_dontneed(file);
    }
    fn content_backing(&self) -> Option<Arc<dyn ContentBacking>> {
        self.disk.content_backing()
    }
    fn load_shard(&self, key: &str) -> Option<ShardBytes> {
        self.disk.load_shard(key)
    }
    fn store_shard(&self, _: &str, _: &[u8]) -> Option<ShardBytes> {
        panic!("cold build must stream")
    }
    fn store_shard_streaming(
        &self,
        key: &str,
        len: u64,
        body: &mut dyn FnMut(&mut dyn io::Write) -> io::Result<()>,
    ) -> Option<ShardBytes> {
        self.disk.store_shard_streaming(key, len, &mut |out| {
            body(out)?;
            if self.refuse {
                return Err(io::Error::other("forced publication failure"));
            }
            Ok(())
        })
    }
}

#[test]
fn full_disk_walk_streams_sorted_paths_and_removes_runs() {
    let cache = Scratch::new();
    let repo = Scratch::new();
    let root = repo.0.to_str().unwrap();
    let store = Arc::new(Observed {
        disk: DiskShardStore::with_limits(cache.0.clone(), 4, MAX_SHARD_BYTES),
        flushes: AtomicUsize::new(0),
        refuse: false,
    });
    fs::create_dir(repo.0.join("a")).unwrap();
    for i in 0..140 {
        let prefix = if i % 2 == 0 { "a/" } else { "" };
        fs::write(
            repo.0.join(format!("{prefix}worker_{i}.rs")),
            format!("pub fn cold_signal_{i}() {{}}\n"),
        )
        .unwrap();
    }
    fs::write(repo.0.join("a/rejected.txt"), b"binary\0").unwrap();
    let mut workspace = WorkspaceCodeSearch::new(root)
        .unwrap()
        .with_shard_store(store.clone());
    let stats = workspace
        .index_workspace(&crate::disk::DiskFs::new(root).unwrap(), None)
        .unwrap();
    assert_eq!(stats.indexed, 140);
    assert_eq!(stats.skipped_binary, 1);
    assert!(store.flushes.load(Ordering::Relaxed) > 1);
    assert!(!workspace.search("cold_signal_42", 5).is_empty());
    let files = names(&cache.0);
    assert_eq!(files.len(), 1);
    let id = files[0].strip_suffix(SHARD_SUFFIX).unwrap();
    assert_eq!(
        ImmutableShard::open(store.load_shard(id).unwrap())
            .unwrap()
            .owned_bytes(),
        0
    );
}

#[test]
fn dropped_runs_and_rejected_stream_leave_previous_shard_untouched() {
    let cache = Scratch::new();
    let store = Arc::new(Observed {
        disk: DiskShardStore::with_limits(cache.0.clone(), 4, MAX_SHARD_BYTES),
        flushes: AtomicUsize::new(0),
        refuse: true,
    });
    let k = key(8);
    let mut previous = CodeSearchIndex::new();
    previous.upsert_file("old.rs", "fn previous() {}");
    assert!(previous.seal_to_shard_in(&store.disk, &k, None));
    let before = fs::read(shard_path(&cache.0, &k)).unwrap();
    let build = || {
        let mut builder = ColdShardBuilder::new(store.clone(), 1024).unwrap();
        for n in 0..12 {
            let text = format!("fn test_worker_{n}() {{ sink({n}); }}");
            builder
                .push(
                    prepare_doc_with_sha256_compact(
                        format!("worker{n:02}.rs"),
                        Arc::from(text),
                        None,
                        None,
                        DEFAULT_MAX_FILE_BYTES,
                        true,
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        builder
    };
    drop(build());
    assert!(store.flushes.load(Ordering::Relaxed) > 0);
    assert_eq!(names(&cache.0), left(&[8]));
    let mut index = CodeSearchIndex::new();
    assert!(
        build()
            .finish(&mut index, &k, cache.0.to_str().unwrap())
            .is_err()
    );
    assert!(index.is_empty());
    assert_eq!(names(&cache.0), left(&[8]));
    assert_eq!(fs::read(shard_path(&cache.0, &k)).unwrap(), before);
}
