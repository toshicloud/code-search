use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;

use super::super::{
    AstFileAnalysis, BlobKey, DiskParseBlobStore, ParseBlobStore, ParsedFileBlob, key_hash_of,
};
use super::*;
use crate::workspace::code_search::AstLang;
use crate::workspace::parse_cache::content_hash_hex;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "toshi-pack-cas-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn list_pack_paths(cache: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(cache.join(PACKS_DIR)) else {
        return Vec::new();
    };
    let mut out: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_pack_filename)
        })
        .collect();
    out.sort();
    out
}

#[test]
fn legacy_sweep_is_bounded_and_removes_empty_shards_and_root() {
    let cache = Scratch::new();
    let store = DiskParseBlobStore::new(cache.0.clone());
    let blobs = cache.0.join("blobs");
    for shard in ["ab", "cd"] {
        fs::create_dir_all(blobs.join(shard)).unwrap();
        fs::write(blobs.join(shard).join("old.json"), b"loose").unwrap();
        fs::write(blobs.join(shard).join(".tmp.orphan"), b"partial").unwrap();
    }
    fs::write(blobs.join("loose.json"), b"top").unwrap();
    let first = store.reclaim_legacy_blobs_bounded(2);
    assert_eq!(first.removed_files, 2);
    assert!(blobs.exists());
    let last = store.reclaim_legacy_blobs_bounded(3);
    assert_eq!(last.removed_files, 3);
    assert_eq!(first.removed_dirs + last.removed_dirs, 3);
    assert!(!blobs.exists());
    assert_eq!(
        store.legacy_blobs.load(Ordering::Relaxed),
        super::super::ABSENT
    );
}

#[test]
fn maintenance_requires_a_valid_pack_and_lock_and_honors_grace_and_only_recent_stamps() {
    let cache = Scratch::new();
    let store = DiskParseBlobStore::new(cache.0.clone());
    let dir = store.open_dir(&[PACKS_DIR], true).unwrap();
    let stamp = cache.0.join(PACKS_DIR).join(".prune-stamp");
    let blobs = cache.0.join("blobs");
    fs::create_dir(&blobs).unwrap();
    let old = blobs.join("old.json");
    let fresh = blobs.join("fresh.json");
    let stale = |path: &Path| {
        File::create(path)
            .unwrap()
            .set_modified(UNIX_EPOCH)
            .unwrap()
    };
    stale(&old);
    fs::write(&fresh, b"recent").unwrap();
    fs::write(
        cache.0.join(PACKS_DIR).join("pack-broken.tshcas"),
        b"broken",
    )
    .unwrap();
    store.maintain();
    assert!(old.exists() && !stamp.exists());
    let publish = |text| {
        store.put_blob(
            &BlobKey::new(AstLang::Rust, content_hash_hex(text)),
            &AstFileAnalysis::default(),
        );
        store.flush();
    };
    let lock = try_lock_file(&dir, PACK_GC_LOCK).unwrap();
    publish(b"one");
    assert!(old.exists() && !stamp.exists());
    drop(lock);
    publish(b"two");
    assert!(!old.exists() && fresh.exists() && stamp.is_file());
    stale(&old);
    publish(b"three");
    assert!(
        old.exists(),
        "a recent stamp throttles repeated maintenance"
    );
    File::open(&stamp)
        .unwrap()
        .set_modified(SystemTime::now() + Duration::from_secs(3600))
        .unwrap();
    publish(b"four");
    assert!(!old.exists() && fresh.exists());
}

#[test]
fn legacy_manifest_and_stamp_symlinks_are_never_followed_or_removed() {
    use std::os::unix::fs::symlink;
    let cache = Scratch::new();
    let outside = Scratch::new();
    let victim = outside.0.join("victim.json");
    fs::write(&victim, b"untouched").unwrap();
    File::open(&victim)
        .unwrap()
        .set_modified(UNIX_EPOCH)
        .unwrap();
    let store = DiskParseBlobStore::new(cache.0.clone());
    let blobs = cache.0.join("blobs");
    symlink(&outside.0, &blobs).unwrap();
    assert_eq!(store.reclaim_legacy_blobs_bounded(10).removed_files, 0);
    assert!(blobs.is_symlink() && victim.exists());
    fs::remove_file(&blobs).unwrap();
    fs::create_dir_all(blobs.join("ab")).unwrap();
    fs::create_dir(cache.0.join("manifests")).unwrap();
    fs::create_dir(cache.0.join(PACKS_DIR)).unwrap();
    let links = [
        blobs.join("ab/link.json"),
        blobs.join("cd"),
        cache.0.join("manifests/link.json"),
        cache.0.join(PACKS_DIR).join(".prune-stamp"),
    ];
    for (i, path) in links.iter().enumerate() {
        symlink(if i == 1 { &outside.0 } else { &victim }, path).unwrap();
    }
    assert_eq!(store.reclaim_legacy_blobs_bounded(10).removed_files, 0);
    assert_eq!(
        store.prune_stale_manifests_with_age(Duration::ZERO, Duration::ZERO),
        0
    );
    let old = blobs.join("ab/old.json");
    File::create(&old)
        .unwrap()
        .set_modified(UNIX_EPOCH)
        .unwrap();
    store.put_blob(
        &BlobKey::new(AstLang::Rust, content_hash_hex(b"active")),
        &AstFileAnalysis::default(),
    );
    store.flush();
    assert!(!old.exists());
    assert!(links.iter().all(|p| p.is_symlink()));
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    assert_eq!(
        fs::metadata(victim).unwrap().modified().unwrap(),
        UNIX_EPOCH
    );
    assert_eq!(fs::read_dir(&outside.0).unwrap().count(), 1);
}

#[test]
fn verified_manifest_reads_debounce_mtime_and_expiry_spares_recent_writes() {
    let cache = Scratch::new();
    let store = DiskParseBlobStore::new(cache.0.clone());
    let id = content_hash_hex(b"workspace");
    let manifest = super::super::MerkleManifest::from_entries(Vec::new());
    store.save_manifest(&id, &manifest);
    let dir = cache.0.join("manifests");
    let active = File::open(dir.join(format!("{id}.json"))).unwrap();
    active.set_modified(UNIX_EPOCH).unwrap();
    assert_eq!(store.load_manifest(&id), Some(manifest));
    let updated = active.metadata().unwrap().modified().unwrap();
    assert!(updated.elapsed().unwrap() < Duration::from_secs(60));
    let recent = SystemTime::now() - Duration::from_secs(900);
    active.set_modified(recent).unwrap();
    assert!(store.load_manifest(&id).is_some());
    assert_eq!(active.metadata().unwrap().modified().unwrap(), recent);
    for name in ["expired.json", ".tmp.stale", "other"] {
        File::create(dir.join(name))
            .unwrap()
            .set_modified(UNIX_EPOCH)
            .unwrap();
    }
    for name in ["fresh.json", ".tmp.fresh"] {
        fs::write(dir.join(name), b"new").unwrap();
    }
    assert_eq!(
        store.prune_stale_manifests_with_age(Duration::from_secs(7 * 86400), DEFAULT_GRACE_WINDOW),
        2
    );
    assert!(!dir.join("expired.json").exists() && !dir.join(".tmp.stale").exists());
    assert!(
        dir.join("fresh.json").exists()
            && dir.join(".tmp.fresh").exists()
            && dir.join("other").exists()
    );
    assert!(store.load_manifest(&id).is_some());
}

#[test]
fn restart_batches_deduplicate_and_merge_at_one_quarter_overlap_without_small_packs() {
    let cache = Scratch::new();
    let root = CacheRoot::Direct(cache.0.clone());
    let config = PackConfig {
        compact_small_pack_bytes: 0,
        ..PackConfig::default()
    };
    let publish = |ids: &[u8]| {
        let writer = PackStore::new(config);
        for &i in ids {
            writer.put(&root, content_hash(&[i]), vec![i; 300]);
        }
        writer.flush(&root);
    };
    publish(&[1, 2]);
    let reader = PackStore::new(config);
    assert_eq!(reader.get(&root, content_hash(&[1])), Some(vec![1; 300]));
    let initial = list_pack_paths(&cache.0).pop().unwrap();
    File::open(&initial)
        .unwrap()
        .set_modified(UNIX_EPOCH)
        .unwrap();
    publish(&[1, 2]);
    assert!(!initial.exists());
    assert_eq!(list_pack_paths(&cache.0).len(), 1);
    assert_eq!(reader.get(&root, content_hash(&[1])), Some(vec![1; 300]));
    publish(&[2, 3]);
    assert_eq!(list_pack_paths(&cache.0).len(), 1);
    let fresh = PackStore::new(config);
    for i in 1..=3 {
        assert_eq!(fresh.get(&root, content_hash(&[i])), Some(vec![i; 300]));
    }
}

#[test]
fn stale_invalid_indexes_are_reaped_but_unverified_payloads_do_not_shadow_good_copies() {
    let cache = Scratch::new();
    let root = CacheRoot::Direct(cache.0.clone());
    let dir = sub_dir(&root.open(true).unwrap(), PACKS_DIR, true).unwrap();
    let path = |id| cache.0.join(PACKS_DIR).join(format!("pack-{id}.tshcas"));
    let (mut bytes, _) =
        encode_pack(&HashMap::from([(content_hash(b"k"), b"value".to_vec())])).unwrap();
    fs::write(path(1), &bytes).unwrap();
    File::open(path(1))
        .unwrap()
        .set_modified(UNIX_EPOCH)
        .unwrap();
    let mut foreign = bytes.clone();
    set_version(&mut foreign, 99);
    fs::write(path(2), &foreign).unwrap();
    File::open(path(2))
        .unwrap()
        .set_modified(UNIX_EPOCH)
        .unwrap();
    fs::write(path(3), b"truncated").unwrap();
    bytes[HEADER_LEN] ^= 1;
    fs::write(path(4), &bytes).unwrap();
    PackStore::new(PackConfig::default()).prune_packs_in(&dir, None);
    assert!(!path(2).exists() && path(3).exists());
    assert!(path(1).exists() && path(4).exists());
}

#[test]
fn crc32_matches_ieee_check_value_and_bitwise_reference() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    let data: Vec<_> = (0..=u8::MAX).cycle().take(4097).collect();
    for len in [0, 1, 255, 256, data.len()] {
        let mut crc = u32::MAX;
        for &byte in &data[..len] {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ if crc & 1 == 0 { 0 } else { 0xEDB8_8320 };
            }
        }
        assert_eq!(crc32_ieee(&data[..len]), !crc);
    }
}

// Keep the index checksum valid so version and flag checks are exercised independently.
fn set_version(bytes: &mut [u8], version: u32) {
    bytes[8..12].copy_from_slice(&version.to_le_bytes());
    let footer = bytes.len() - FOOTER_LEN;
    let index = le_u64(&bytes[footer..footer + 8]).unwrap() as usize;
    let checksum = pack_checksum(
        &bytes[..HEADER_LEN],
        &bytes[index..footer],
        &bytes[footer..footer + 20],
    );
    bytes[footer + 20..].copy_from_slice(&checksum);
}

#[test]
fn legacy_json_and_binary_packs_coexist_but_unknown_versions_and_flags_are_ignored() {
    let scratch = Scratch::new();
    let key = |text: &[u8]| BlobKey::new(AstLang::Rust, content_hash_hex(text));
    let (old, new) = (key(b"legacy"), key(b"binary"));
    let blob = ParsedFileBlob {
        schema_version: PARSE_SCHEMA_VERSION,
        analysis: AstFileAnalysis::default(),
    };
    let writer = DiskParseBlobStore::new(scratch.0.clone());
    writer.put_blob(&new, &blob.analysis);
    writer.flush();
    let binary = fs::read(&list_pack_paths(&scratch.0)[0]).unwrap();
    assert_eq!(le_u32(&binary[8..12]), Some(PACK_VERSION_V2));
    let flags = binary.len() - FOOTER_LEN - INDEX_ENTRY_LEN + 48;
    assert_eq!(
        le_u32(&binary[flags..flags + 4]).unwrap() & FLAG_BINARY_BLOB,
        FLAG_BINARY_BLOB
    );
    let (mut legacy, _) = encode_pack(&HashMap::from([(
        key_hash_of(&old).unwrap().1,
        serde_json::to_vec(&blob).unwrap(),
    )]))
    .unwrap();
    set_version(&mut legacy, PACK_VERSION_V1);
    let dir = scratch.0.join(PACKS_DIR);
    fs::write(dir.join("pack-legacy.tshcas"), &legacy).unwrap();
    let reader = DiskParseBlobStore::new(scratch.0.clone());
    assert_eq!(reader.get_blob(&old), Some(blob.analysis.clone()));
    assert_eq!(reader.get_blob(&new), Some(blob.analysis));

    let fd = reader.open_dir(&[PACKS_DIR], false).unwrap();
    let reject = |mut bytes: Vec<u8>, version| {
        set_version(&mut bytes, version);
        fs::write(dir.join("pack-invalid.tshcas"), bytes).unwrap();
        assert!(open_and_index_pack(&fd, "pack-invalid.tshcas").is_none());
    };
    reject(legacy, 99);
    reject(binary.clone(), PACK_VERSION_V1);
    let mut invalid = binary;
    invalid[flags] |= 4;
    reject(invalid, PACK_VERSION_V2);
}

#[test]
fn compaction_publishes_once_preserves_keys_and_prefers_the_newest_duplicate() {
    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.clone());
    let store = PackStore::new(PackConfig::default());
    let duplicate = content_hash(b"shared");
    // Seed three distinct generations before allowing the fourth writer to run GC.
    let dir = sub_dir(&root.open(true).unwrap(), PACKS_DIR, true).unwrap();
    let mut held = try_lock_file(&dir, PACK_GC_LOCK);
    for i in 1_u8..=4 {
        if i == 4 {
            drop(held.take());
        }
        store.put(&root, content_hash(&[i]), vec![i]);
        store.put(&root, duplicate, vec![i; 300]);
        store.flush(&root);
        let paths = list_pack_paths(&scratch.0);
        if i < 4 {
            assert_eq!(paths.len(), usize::from(i));
            let newest = paths
                .iter()
                .max_by_key(|p| p.metadata().unwrap().modified().unwrap())
                .unwrap();
            File::open(newest)
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(i)))
                .unwrap();
        }
    }
    assert_eq!(list_pack_paths(&scratch.0).len(), 1);
    assert_eq!(store.reader.read().unwrap().packs.len(), 1);
    assert_eq!(store.get(&root, duplicate), Some(vec![4; 300]));
    let fresh = PackStore::new(PackConfig::default());
    for i in 1_u8..=4 {
        assert_eq!(fresh.get(&root, content_hash(&[i])), Some(vec![i]));
    }
    assert_eq!(fresh.get(&root, duplicate), Some(vec![4; 300]));
}

#[test]
fn pack_pressure_compacts_only_whole_verified_segments_within_target() {
    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.clone());
    let dir = sub_dir(&root.open(true).unwrap(), PACKS_DIR, true).unwrap();
    let target = MIN_PACK_LEN + 2 * (INDEX_ENTRY_LEN as u64 + 1);
    let store = PackStore::new(PackConfig {
        max_packs: 4,
        compact_min_small_packs: 5,
        compact_target_bytes: target,
        ..PackConfig::default()
    });
    for i in 0_u8..4 {
        let (mut bytes, _) = encode_pack(&HashMap::from([(content_hash(&[i]), vec![i])])).unwrap();
        if i == 1 {
            bytes[HEADER_LEN] ^= 1;
        }
        let path = scratch.0.join(PACKS_DIR).join(format!("pack-{i}.tshcas"));
        fs::write(&path, bytes).unwrap();
        File::open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(i)))
            .unwrap();
    }
    store.prune_packs_in(&dir, None);
    assert_eq!(list_pack_paths(&scratch.0).len(), 3);
    for i in [1, 3] {
        assert!(
            scratch
                .0
                .join(PACKS_DIR)
                .join(format!("pack-{i}.tshcas"))
                .exists()
        );
    }
    for i in [0, 2, 3] {
        assert_eq!(store.get(&root, content_hash(&[i])), Some(vec![i]));
    }
    assert!(store.get(&root, content_hash(&[1])).is_none());
}

#[test]
fn byte_cap_evicts_oldest_pack_and_releases_the_local_handle() {
    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.clone());
    let store = PackStore::new(PackConfig {
        max_total_bytes: 2 * (MIN_PACK_LEN + INDEX_ENTRY_LEN as u64 + 1),
        compact_small_pack_bytes: 0, // Exercise byte eviction independently of small-pack compaction.
        grace_window: Duration::ZERO,
        ..PackConfig::default()
    });
    for i in 0_u8..3 {
        store.put(&root, content_hash(&[i]), vec![i]);
        store.flush(&root);
        if i == 0 {
            File::open(&list_pack_paths(&scratch.0)[0])
                .unwrap()
                .set_modified(UNIX_EPOCH)
                .unwrap();
        }
    }
    assert_eq!(list_pack_paths(&scratch.0).len(), 2);
    assert_eq!(store.reader.read().unwrap().packs.len(), 2);
    assert!(store.get(&root, content_hash(&[0])).is_none());
    for i in [1, 2] {
        assert_eq!(store.get(&root, content_hash(&[i])), Some(vec![i]));
    }
}

#[test]
fn lz4_codec_round_trips_and_rejects_corrupt_or_oversized_inputs() {
    let repetitive =
        r#"{"schema_version":2,"analysis":{"symbols":[{"def":{"name":"foo","kind":"function"}}]}}"#
            .repeat(40);
    let rle = "aaaaaaaaaabbbbbbbbbbccccccccccdddddddddd".repeat(8);
    let incompressible: Vec<u8> = (0u8..=255).collect();
    for case in [
        b"".as_slice(),
        b"tiny",
        repetitive.as_bytes(),
        rle.as_bytes(),
        &incompressible,
    ] {
        let enc = compress_lz4(case);
        assert_eq!(
            decompress_lz4_bounded(&enc, case.len()).as_deref(),
            Some(case)
        );
    }
    let enc = compress_lz4(repetitive.as_bytes());
    assert!(
        enc.len() < repetitive.len() / 2,
        "repetitive JSON compresses well"
    );
    assert!(decompress_lz4_bounded(&enc, repetitive.len() + 1).is_none());
    assert!(decompress_lz4_bounded(&enc, repetitive.len() - 1).is_none());
    assert!(decompress_lz4_bounded(&enc[..enc.len() - 3], repetitive.len()).is_none());
    assert!(decompress_lz4_bounded(&[0x10, b'x', 0x00, 0x00], 10).is_none());
    assert!(
        decompress_lz4_bounded(&[0x40, b'a', b'b', b'c', b'd', 0x04, 0x00], 8).is_none(),
        "match-terminated block rejected"
    );
    let bomb = compress_lz4(&vec![b'A'; 64 * 1024]);
    assert!(decompress_lz4_bounded(&bomb, 128).is_none());
    assert!(decompress_lz4_bounded(&bomb, MAX_BLOB_BYTES as usize + 1).is_none());
}

#[test]
fn corrupt_truncated_bad_magic_and_tampered_packs_are_ignored_safely() {
    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.clone());
    let key = content_hash(b"corrupt-test-key");
    let payload =
        br#"{"schema_version":2,"analysis":{"symbols":[],"imports":[],"refs":[]}}"#.to_vec();
    let store = PackStore::new(PackConfig::default());
    store.put(&root, key, payload.clone());
    store.flush(&root);
    let valid = fs::read(&list_pack_paths(&scratch.0)[0]).unwrap();
    let probe = |bytes: Vec<u8>| {
        let dir = Scratch::new();
        fs::create_dir_all(dir.0.join(PACKS_DIR)).unwrap();
        fs::write(
            dir.0
                .join(PACKS_DIR)
                .join("pack-0000000000000001-1-0.tshcas"),
            bytes,
        )
        .unwrap();
        PackStore::new(PackConfig::default()).get(&CacheRoot::Direct(dir.0.clone()), key)
    };
    assert_eq!(probe(valid.clone()), Some(payload));
    assert!(
        probe(valid[..valid.len() - 5].to_vec()).is_none(),
        "truncated"
    );
    assert!(probe(b"short".to_vec()).is_none(), "too short");
    let mut m = valid.clone();
    m[0] ^= 0xff;
    assert!(probe(m).is_none(), "bad header magic");
    let mut m = valid.clone();
    let p = m.len() - FOOTER_LEN + 12;
    m[p] ^= 0xff;
    assert!(probe(m).is_none(), "bad footer magic");
    let mut m = valid.clone();
    let p = m.len() - 1;
    m[p] ^= 0x01;
    assert!(probe(m).is_none(), "bad footer sha256");
    let mut m = valid.clone();
    m[HEADER_LEN] ^= 0x01;
    assert!(
        probe(m).is_none(),
        "payload byte corruption caught by crc32"
    );
    let mut m = valid;
    m[12..16].copy_from_slice(&(PARSE_SCHEMA_VERSION + 1).to_le_bytes());
    assert!(probe(m).is_none(), "wrong schema version");
}

#[test]
fn generational_gc_enforces_count_bytes_grace_window_flock_and_stale_tmp_cleanup() {
    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.clone());
    // Keep distinct generations for the eviction and grace-window checks, even under count pressure.
    let cfg = PackConfig {
        max_packs: 2,
        max_total_bytes: 1024 * 1024,
        grace_window: Duration::from_secs(300),
        compact_small_pack_bytes: 0,
        ..PackConfig::default()
    };
    let store = PackStore::new(cfg);
    let write_one = |tag: u8, age_secs: u64| -> PathBuf {
        let k = content_hash(&[tag; 16]);
        store.put(
            &root,
            k,
            format!(
                r#"{{"schema_version":2,"tag":{tag},"pad":"{}"}}"#,
                "x".repeat(400)
            )
            .into_bytes(),
        );
        store.flush(&root);
        let newest = list_pack_paths(&scratch.0)
            .into_iter()
            .last()
            .expect("pack written");
        if age_secs > 0 {
            OpenOptions::new()
                .write(true)
                .open(&newest)
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(age_secs))
                .unwrap();
        }
        newest
    };
    let (p1, p2) = (write_one(1, 900), write_one(2, 600));
    let reader = PackStore::new(cfg);
    let k1 = content_hash(&[1u8; 16]);
    assert!(reader.get(&root, k1).is_some());
    let (stale_tmp, fresh_tmp) = (
        scratch.0.join(PACKS_DIR).join(".tmp.stale"),
        scratch.0.join(PACKS_DIR).join(".tmp.fresh"),
    );
    fs::write(&stale_tmp, b"partial").unwrap();
    fs::write(&fresh_tmp, b"active").unwrap();
    OpenOptions::new()
        .write(true)
        .open(&stale_tmp)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(600))
        .unwrap();
    let p3 = write_one(3, 0);
    assert!(!p1.exists() && p2.exists() && p3.exists());
    assert!(!stale_tmp.exists() && fresh_tmp.exists());
    assert!(
        reader.get(&root, k1).is_some(),
        "open FD stays valid after unlink"
    );

    OpenOptions::new()
        .write(true)
        .open(&p2)
        .unwrap()
        .set_modified(SystemTime::now())
        .unwrap();
    let p4 = write_one(4, 0);
    assert_eq!(
        list_pack_paths(&scratch.0).len(),
        3,
        "young packs spared by grace window"
    );
    for p in [&p2, &p3, &p4] {
        OpenOptions::new()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(600))
            .unwrap();
    }
    let packs_fd = sub_dir(&root.open(false).unwrap(), PACKS_DIR, false).unwrap();
    let held = try_lock_file(&packs_fd, PACK_GC_LOCK).expect("acquire pack GC lock");
    let _p5 = write_one(5, 0);
    assert_eq!(
        list_pack_paths(&scratch.0).len(),
        4,
        "GC skips while .pack-gc.lock is held"
    );
    drop(held);
    let _p6 = write_one(6, 0);
    assert_eq!(
        list_pack_paths(&scratch.0).len(),
        2,
        "GC resumes once lock is released"
    );
    let tiny = PackStore::new(PackConfig {
        max_packs: 32,
        max_total_bytes: 1,
        grace_window: Duration::ZERO,
        ..cfg
    });
    tiny.put(
        &root,
        content_hash(&[7u8; 16]),
        br#"{"schema_version":2,"k":7}"#.to_vec(),
    );
    tiny.flush(&root);
    assert_eq!(
        list_pack_paths(&scratch.0).len(),
        1,
        "byte cap evicts older packs"
    );
}

#[test]
fn staging_auto_flushes_when_count_or_byte_threshold_is_reached() {
    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.clone());
    let store = PackStore::new(PackConfig {
        flush_count: 3,
        flush_bytes: 1024 * 1024,
        ..PackConfig::default()
    });
    store.put(
        &root,
        content_hash(&[0]),
        br#"{"schema_version":2}"#.to_vec(),
    );
    store.put(
        &root,
        content_hash(&[1]),
        br#"{"schema_version":2}"#.to_vec(),
    );
    assert!(list_pack_paths(&scratch.0).is_empty());
    store.put(
        &root,
        content_hash(&[2]),
        br#"{"schema_version":2}"#.to_vec(),
    );
    assert_eq!(list_pack_paths(&scratch.0).len(), 1);
}

#[test]
fn parse_cache_pack_refresh_cannot_retire_a_mid_scan_publish() {
    let cache = Scratch::new();
    let root = CacheRoot::Direct(cache.0.clone());
    let dir = sub_dir(&root.open(true).unwrap(), PACKS_DIR, true).unwrap();
    let store = PackStore::new(PackConfig::default());
    // The scan saw an empty directory. Simulate a publish before taking the write lock,
    // even on a filesystem where the directory timestamps have not advanced.
    let absent = store.reader.read().unwrap().by_name.clone();
    let key = content_hash(b"published");
    store
        .write_batch_pack(&dir, &HashMap::from([(key, b"body".to_vec())]))
        .unwrap();
    let stamp = dir_stamp(&fstat_fd(&dir).unwrap());
    store.finish_refresh(&dir, stamp, absent, Vec::new());
    assert!(store.lookup_loaded(key).is_some());

    // A changed stamp also invalidates a removal candidate that predated the scan.
    let absent = store.reader.read().unwrap().by_name.clone();
    let stale = DirSig {
        mtime: UNIX_EPOCH,
        ..stamp
    };
    store.finish_refresh(&dir, stale, absent, Vec::new());
    assert!(store.lookup_loaded(key).is_some());
    assert_eq!(store.reader.read().unwrap().dir_sig, Some(stamp));
}

#[test]
fn parse_cache_pack_cold_miss_skips_walk_until_expiry_or_local_publish() {
    let cache = Scratch::new();
    let root = CacheRoot::Direct(cache.0.join("cold"));
    let store = PackStore::new(PackConfig::default());
    let key = content_hash(b"peer");
    assert!(store.get(&root, key).is_none());
    let expiry = store.reader.read().unwrap().missing_dir_until.unwrap();
    assert!(store.reader.read().unwrap().missing_packs_root.is_none());
    let base = root.open(true).unwrap();
    assert!(store.get(&root, key).is_none());
    assert_eq!(store.reader.read().unwrap().missing_dir_until, Some(expiry));
    store.clear_reader_cache();
    assert!(store.reader.read().unwrap().missing_dir_until.is_none());
    assert!(store.get(&root, key).is_none());
    assert!(store.reader.read().unwrap().missing_packs_root.is_some());
    assert!(store.reader.read().unwrap().missing_dir_until.is_none());
    let dir = sub_dir(&base, PACKS_DIR, true).unwrap();
    let peer = PackStore::new(PackConfig::default());
    peer.write_batch_pack(&dir, &HashMap::from([(key, b"peer".to_vec())]))
        .unwrap();
    assert_eq!(store.get(&root, key), Some(b"peer".to_vec()));
    assert!(store.reader.read().unwrap().missing_packs_root.is_none());
    assert!(store.reader.read().unwrap().missing_dir_until.is_none());

    let local = PackStore::new(PackConfig::default());
    let local_root = CacheRoot::Direct(cache.0.join("local"));
    assert!(local.get(&local_root, key).is_none());
    let dir = sub_dir(&local_root.open(true).unwrap(), PACKS_DIR, true).unwrap();
    local
        .write_batch_pack(
            &dir,
            &HashMap::from([(content_hash(b"local"), b"local".to_vec())]),
        )
        .unwrap();
    assert!(local.reader.read().unwrap().missing_dir_until.is_none());
}

#[test]
fn local_publish_preserves_peer_discovery_and_duplicate_registration_never_orphans_fd() {
    let scratch = Scratch::new();
    let root = CacheRoot::Direct(scratch.0.clone());
    let (store_a, store_b) = (
        PackStore::new(PackConfig::default()),
        PackStore::new(PackConfig::default()),
    );
    let (k_a, k_b) = (content_hash(b"key-from-a"), content_hash(b"key-from-b"));
    // B publishes a pack before A has scanned, then A publishes its own pack and packs/ ages > 50ms.
    store_b.put(&root, k_b, br#"{"schema_version":2,"from":"b"}"#.to_vec());
    store_b.flush(&root);
    store_a.put(&root, k_a, br#"{"schema_version":2,"from":"a"}"#.to_vec());
    store_a.flush(&root);
    std::thread::sleep(Duration::from_millis(60));
    assert!(
        store_a.get(&root, k_b).is_some(),
        "A must still scan and discover B's pre-existing pack"
    );
    // Duplicate registration of the same pack name (concurrent refresh + publish race) must not orphan an FD.
    let pack_path = list_pack_paths(&scratch.0)
        .into_iter()
        .next()
        .expect("pack exists");
    let name = pack_path.file_name().unwrap().to_str().unwrap().to_owned();
    let dup_file = Arc::new(File::open(&pack_path).unwrap());
    let before_packs = store_a.reader.read().unwrap().packs.len();
    store_a.register_published_pack(name, dup_file, &[]);
    {
        let rd = store_a.reader.read().unwrap();
        assert_eq!(
            rd.packs.len(),
            before_packs,
            "duplicate pack registration must not orphan a handle"
        );
        assert_eq!(rd.packs.len(), rd.by_name.len());
    }
}
