//! Unit tests for streaming shard writes, atomic failure cleanup, and page-cache hints.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::thread;

use super::*;
use crate::disk::safe_fs::{TMP_PREFIX, advise_scratch_dontneed, write_atomic_streaming};
use toshi_code_search::engine::CodeSearchIndex;

fn shard_dir_entries(root: &Path) -> Vec<String> {
    let dir = root.join(SHARDS_DIR);
    let Ok(read) = fs::read_dir(dir) else {
        return Vec::new();
    };
    read.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn has_tmp_files(root: &Path) -> bool {
    shard_dir_entries(root)
        .iter()
        .any(|name| name.starts_with(TMP_PREFIX))
}

#[test]
fn streaming_write_publishes_readonly_mmap_shard_across_buffer_boundaries() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store = DiskShardStore::with_limits(root.clone(), 4, MAX_SHARD_BYTES);
    // Larger than the 64 KiB BufWriter capacity so multiple flushes occur.
    let payload: Vec<u8> = (0..(192 * 1024 + 37)).map(|i| (i % 251) as u8).collect();
    let k = key(0x11);

    let stored = store
        .store_shard_streaming(&k, payload.len() as u64, &mut |out| {
            for chunk in payload.chunks(13 * 1024) {
                out.write_all(chunk)?;
            }
            Ok(())
        })
        .expect("streaming store succeeds");

    let path = shard_path(&root, &k);
    let meta = fs::metadata(&path).expect("shard file exists");
    assert_eq!(meta.mode() & 0o777, 0o444, "published shard must be 0444");
    assert_eq!(bytes_of(&stored), payload.as_slice());
    assert_eq!(fs::read(&path).unwrap(), payload);
    assert!(!has_tmp_files(&root), "no leftover temp files");

    // Reusing the exact same key via load_shard returns the cached Arc.
    let loaded = store.load_shard(&k).expect("load stored shard");
    assert!(Arc::ptr_eq(&stored, &loaded));

    // Identical streaming rewrite reuses the same snapshot Arc.
    let rewritten = store
        .store_shard_streaming(&k, payload.len() as u64, &mut |out| out.write_all(&payload))
        .expect("identical streaming rewrite");
    assert!(Arc::ptr_eq(&stored, &rewritten));
    assert!(!has_tmp_files(&root));

    // Unspecified total_len (0) succeeds for valid non-empty data.
    let k2 = key(0x12);
    let small = b"TSHCS001 unknown-len";
    let stored2 = store
        .store_shard_streaming(&k2, 0, &mut |out| out.write_all(small))
        .expect("total_len=0 succeeds");
    assert_eq!(bytes_of(&stored2), small);
    assert_eq!(fs::metadata(shard_path(&root, &k2)).unwrap().mode() & 0o777, 0o444);
    assert!(!has_tmp_files(&root));
}

#[test]
fn streaming_write_failures_preserve_previous_shard_and_clean_temp_files() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store = DiskShardStore::with_limits(root.clone(), 4, MAX_SHARD_BYTES);
    let k = key(0x21);
    let original = b"TSHCS001 original-good-shard".to_vec();
    let prev = store.store_shard(&k, &original).expect("seed shard");
    let path = shard_path(&root, &k);
    let orig_ino = fs::metadata(&path).unwrap().ino();

    // 1. Callback returns Err after writing past the 64 KiB BufWriter buffer.
    let res = store.store_shard_streaming(&k, 200 * 1024, &mut |out| {
        out.write_all(&vec![b'x'; 80 * 1024])?;
        Err(io::Error::other("simulated write failure"))
    });
    assert!(res.is_none());
    assert!(!has_tmp_files(&root));

    // 2. Callback writes zero bytes.
    let res = store.store_shard_streaming(&k, 0, &mut |_out| Ok(()));
    assert!(res.is_none());
    assert!(!has_tmp_files(&root));

    // 3. Callback writes fewer bytes than declared total_len.
    let res = store.store_shard_streaming(&k, 64, &mut |out| out.write_all(b"too short"));
    assert!(res.is_none());
    assert!(!has_tmp_files(&root));

    // 4. Callback writes more bytes than declared total_len.
    let res = store.store_shard_streaming(&k, 8, &mut |out| out.write_all(b"way too long!"));
    assert!(res.is_none());
    assert!(!has_tmp_files(&root));

    // 5. Declared total_len exceeds MAX_SHARD_BYTES (also must not lazily create dirs).
    let fresh_root = scratch.0.join("never-created");
    let fresh_store = DiskShardStore::with_limits(fresh_root.clone(), 4, MAX_SHARD_BYTES);
    assert!(
        fresh_store
            .store_shard_streaming(&k, MAX_SHARD_BYTES + 1, &mut |_| Ok(()))
            .is_none()
    );
    assert!(!fresh_root.exists());

    // 6. Callback exceeds max_bytes cap directly via write_atomic_streaming.
    let dir = store.shards_dir(false).expect("shards dir");
    let name = CString::new(format!("{k}{SHARD_SUFFIX}")).unwrap();
    let res = write_atomic_streaming(&dir, &name, 0, 128, &mut |out| {
        out.write_all(&[b'z'; 129])
    });
    assert!(res.is_none());
    assert!(!has_tmp_files(&root));

    // 7. Callback panics mid-stream: temp file must still be cleaned up.
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _ = store.store_shard_streaming(&k, 1024, &mut |out| {
            out.write_all(b"partial before panic")?;
            panic!("boom");
        });
    }));
    assert!(panicked.is_err());
    assert!(!has_tmp_files(&root));

    // Previous shard must be completely intact (same inode, bytes, and cached Arc).
    let after_meta = fs::metadata(&path).unwrap();
    assert_eq!(after_meta.ino(), orig_ino);
    assert_eq!(after_meta.mode() & 0o777, 0o444);
    assert_eq!(fs::read(&path).unwrap(), original);
    let loaded = store.load_shard(&k).expect("previous shard remains loadable");
    assert!(Arc::ptr_eq(&prev, &loaded));
}

#[test]
fn concurrent_readers_see_old_shard_until_atomic_rename_completes() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store = Arc::new(DiskShardStore::with_limits(root.clone(), 4, MAX_SHARD_BYTES));
    let k = key(0x31);
    let old_bytes = vec![b'A'; 4096];
    let new_bytes = vec![b'B'; 96 * 1024];
    let old_held = store.store_shard(&k, &old_bytes).expect("seed old shard");

    let (started_tx, started_rx) = mpsc::channel();
    let (proceed_tx, proceed_rx) = mpsc::channel();
    let reader_stop = Arc::new(AtomicBool::new(false));

    let writer_store = Arc::clone(&store);
    let writer_key = k.clone();
    let writer_payload = new_bytes.clone();
    let writer = thread::spawn(move || {
        writer_store
            .store_shard_streaming(&writer_key, writer_payload.len() as u64, &mut |out| {
                // Flush first chunk past 64 KiB to prove temp file is written before rename.
                out.write_all(&writer_payload[..70 * 1024])?;
                out.flush()?;
                started_tx.send(()).unwrap();
                proceed_rx.recv().unwrap();
                out.write_all(&writer_payload[70 * 1024..])
            })
            .expect("streaming write succeeds")
    });

    started_rx.recv().unwrap();
    // While the writer holds the temp file mid-stream, readers must still see old_bytes.
    assert!(has_tmp_files(&root), "temp file exists mid-stream");
    assert_eq!(bytes_of(&store.load_shard(&k).unwrap()), old_bytes.as_slice());

    let reader_store = Arc::clone(&store);
    let reader_key = k.clone();
    let stop = Arc::clone(&reader_stop);
    let expected_old = old_bytes.clone();
    let expected_new = new_bytes.clone();
    let reader = thread::spawn(move || {
        let mut saw_old = false;
        let mut saw_new = false;
        while !stop.load(Ordering::Acquire) {
            let snap = reader_store.load_shard(&reader_key).unwrap();
            let data = bytes_of(&snap);
            if data == expected_old.as_slice() {
                saw_old = true;
            } else if data == expected_new.as_slice() {
                saw_new = true;
                break;
            } else {
                panic!("observed torn shard of len {}", data.len());
            }
        }
        (saw_old, saw_new)
    });

    proceed_tx.send(()).unwrap();
    let new_held = writer.join().unwrap();
    let (saw_old, saw_new) = reader.join().unwrap();
    reader_stop.store(true, Ordering::Release);

    assert!(saw_old || saw_new, "reader observed valid snapshots");
    assert!(!Arc::ptr_eq(&old_held, &new_held));
    assert_eq!(bytes_of(&old_held), old_bytes.as_slice());
    assert_eq!(bytes_of(&new_held), new_bytes.as_slice());
    assert_eq!(bytes_of(&store.load_shard(&k).unwrap()), new_bytes.as_slice());
    assert!(!has_tmp_files(&root));
}

#[test]
fn streaming_write_refuses_symlink_destination() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store = DiskShardStore::with_limits(root.clone(), 4, MAX_SHARD_BYTES);
    let _ = store.shards_dir(true).expect("shards dir");
    let k = key(0x41);
    let target = scratch.0.join("victim.bin");
    fs::write(&target, b"untouched").unwrap();
    std::os::unix::fs::symlink(&target, shard_path(&root, &k)).unwrap();

    assert!(
        store
            .store_shard_streaming(&k, 5, &mut |out| out.write_all(b"owned"))
            .is_none()
    );
    assert_eq!(fs::read(&target).unwrap(), b"untouched");
    assert!(!has_tmp_files(&root));
}

#[test]
fn seal_to_shard_in_streams_and_shares_weak_opened_shard() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store = DiskShardStore::with_limits(root.clone(), 4, MAX_SHARD_BYTES);
    let k = key(0x51);
    let mut index = CodeSearchIndex::new();
    index.upsert_file("src/lib.rs", "pub fn stream_seal_needle() {}");
    assert!(index.seal_to_shard_in(&store, &k, None));
    assert!(!has_tmp_files(&root));
    let path = shard_path(&root, &k);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o444);

    let first = store.load_opened_shard(&k).expect("opened after seal");
    let second = store.load_opened_shard(&k).expect("cached weak hit");
    assert!(Arc::ptr_eq(&first, &second));
}

#[test]
fn advise_scratch_dontneed_and_mmap_advise_cold_preserve_readability() {
    let scratch = Scratch::new();
    let temp_path = scratch.0.join("scratch.pack");
    let data: Vec<u8> = (0..(128 * 1024 + 17)).map(|i| (i % 251) as u8).collect();
    {
        let mut f = File::create(&temp_path).unwrap();
        f.write_all(&data).unwrap();
        f.sync_all().unwrap();
        advise_scratch_dontneed(&f);
    }
    let mut read_back = Vec::new();
    File::open(&temp_path)
        .unwrap()
        .read_to_end(&mut read_back)
        .unwrap();
    assert_eq!(read_back, data);

    // Verify MmapShard::advise_cold on a live immutable shard mapping.
    let store = DiskShardStore::with_limits(scratch.0.join("cache"), 4, MAX_SHARD_BYTES);
    let k = key(0x61);
    let held = store.store_shard(&k, &data).expect("stored shard");
    let live = store.live_shard(&k).expect("live snapshot");
    match &live.bytes {
        ShardBacking::Mmap(mapping) => mapping.advise_cold(),
        ShardBacking::Heap(_) => panic!("expected mmap-backed 0444 shard"),
    }
    assert_eq!(bytes_of(&held), data.as_slice());
}
