//! Unit tests for [`super::DiskShardStore`]: shared snapshots, idle weak-entry cleanup,
//! debounced mtime refresh, LRU pruning, eager lineage-superseded pruning, symlink refusal, and lazy
//! `$HOME/.cache` creation.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;

use crate::workspace::code_search::DEFAULT_MAX_FILE_BYTES;
use crate::workspace::parse_cache::content_hash;

use super::*;

/// One case's folder under the temp folder, removed when the case ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "toshi-agent-shard-store-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("a temporary folder");
        Scratch(path)
    }

    fn content_backing(&self) -> Arc<dyn ContentBacking> {
        let store = DiskShardStore::with_limits(
            self.0.join("cache"),
            DEFAULT_MAX_SHARDS,
            DEFAULT_MAX_TOTAL_BYTES,
        );
        store
            .content_backing()
            .expect("disk shards have a verified content reader")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn content_backing_rechecks_the_indexed_bytes_on_each_read() {
    let scratch = Scratch::new();
    let backing = scratch.content_backing();
    let workspace = scratch.0.join("workspace");
    fs::create_dir_all(workspace.join("src")).unwrap();
    let root = workspace.to_str().unwrap();
    let file = workspace.join("src/lib.rs");
    let text = "fn one() {}\n";
    let digest = content_hash(text.as_bytes());
    let read = || backing.read_verified(root, "src/lib.rs", &digest);
    fs::write(&file, text).unwrap();
    assert_eq!(read().as_deref(), Some(text));
    fs::write(&file, "fn two() {}\n").unwrap();
    assert_eq!(read(), None, "same length but different bytes");
    fs::remove_file(&file).unwrap();
    assert_eq!(read(), None, "deleted");
}

#[test]
fn content_backing_rejects_links_and_invalid_paths_even_with_a_matching_digest() {
    let scratch = Scratch::new();
    let backing = scratch.content_backing();
    let workspace = scratch.0.join("workspace");
    fs::create_dir_all(workspace.join("src")).unwrap();
    let root = workspace.to_str().unwrap();
    let outside = scratch.0.join("secret.rs");
    let bytes = b"fn same() {}\n";
    let digest = content_hash(bytes);
    fs::write(&outside, bytes).unwrap();
    fs::write(workspace.join("src/lib.rs"), bytes).unwrap();
    std::os::unix::fs::symlink(&outside, workspace.join("src/link.rs")).unwrap();
    std::os::unix::fs::symlink(&scratch.0, workspace.join("linked")).unwrap();
    for path in [
        "src/link.rs",
        "linked/secret.rs",
        "../secret.rs",
        outside.to_str().unwrap(),
        "/etc/passwd",
        "./src/lib.rs",
        "src/./lib.rs",
        "src/../src/lib.rs",
        "",
        "src/a\0b.rs",
    ] {
        assert_eq!(backing.read_verified(root, path, &digest), None, "{path:?}");
    }
    assert_eq!(backing.read_verified("", "src/lib.rs", &digest), None);
    assert_eq!(
        backing.read_verified(&format!("{root}\0"), "src/lib.rs", &digest),
        None
    );
}

#[test]
fn content_backing_requires_bounded_regular_utf8_content() {
    let scratch = Scratch::new();
    let backing = scratch.content_backing();
    let root = scratch.0.to_str().unwrap();
    let file = scratch.0.join("lib.rs");
    let read = |bytes: &[u8]| {
        fs::write(&file, bytes).unwrap();
        backing.read_verified(root, "lib.rs", &content_hash(bytes))
    };
    let bytes = vec![b'x'; DEFAULT_MAX_FILE_BYTES + 1];
    assert_eq!(
        read(&bytes[..DEFAULT_MAX_FILE_BYTES]).unwrap().len(),
        DEFAULT_MAX_FILE_BYTES
    );
    assert_eq!(read(&bytes), None, "one byte over the limit");
    assert_eq!(read(&[0xff]), None, "invalid UTF-8");
    assert_eq!(read(b"\x00\xffbin"), None, "NUL-containing binary bytes");
    fs::create_dir(scratch.0.join("dir")).unwrap();
    assert_eq!(backing.read_verified(root, "dir", &content_hash(b"")), None);
}

#[test]
fn content_backing_accepts_lossily_decoded_windows_1252_text_until_modified() {
    let scratch = Scratch::new();
    let backing = scratch.content_backing();
    let workspace = scratch.0.join("workspace");
    fs::create_dir_all(workspace.join("src")).unwrap();
    let root = workspace.to_str().unwrap();
    let file = workspace.join("src/lib.rs");
    let raw = b"fn caf\xe9() {}\n";
    let lossy = String::from_utf8_lossy(raw).into_owned();
    let digest = content_hash(lossy.as_bytes());
    let read = || backing.read_verified(root, "src/lib.rs", &digest);
    fs::write(&file, raw).unwrap();
    assert_eq!(read(), Some("fn caf\u{FFFD}() {}\n".to_string()));
    fs::write(&file, b"fn caf\xe9() {}\n\n").unwrap();
    assert_eq!(read(), None, "modified on disk");
}

/// A valid key, the hex of `n`.
fn key(n: u8) -> String {
    format!("{n:064x}")
}

fn shard_path(root: &Path, key: &str) -> PathBuf {
    root.join(SHARDS_DIR).join(format!("{key}{SHARD_SUFFIX}"))
}

fn bytes_of(shard: &ShardBytes) -> &[u8] {
    (**shard).as_ref()
}

/// The names in `root`'s shards folder, sorted.
fn names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(root.join(SHARDS_DIR))
        .map(|dir| {
            dir.filter_map(|e| Some(e.ok()?.file_name().to_str()?.to_owned()))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// The shard names of `keys`, as [`names`] lists them.
fn left(keys: &[u8]) -> Vec<String> {
    keys.iter()
        .map(|&n| format!("{}{SHARD_SUFFIX}", key(n)))
        .collect()
}

/// The `.tshidx` file names in `root`'s shards folder, sorted.
fn shard_files(root: &Path) -> Vec<String> {
    names(root)
        .into_iter()
        .filter(|name| name.ends_with(SHARD_SUFFIX))
        .collect()
}

fn set_age(root: &Path, key: &str, secs_ago: u64) {
    let file = File::options()
        .write(true)
        .open(shard_path(root, key))
        .expect("a shard");
    file.set_modified(SystemTime::now() - Duration::from_secs(secs_ago))
        .expect("an mtime");
}

#[test]
fn a_stored_shard_loads_back_as_the_same_private_bytes() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store =
        DiskShardStore::with_limits(root.clone(), DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    assert!(store.load_shard(&key(1)).is_none(), "nothing kept yet");
    let kept = store.store_shard(&key(1), b"TSHCS001 first").expect("kept");
    assert_eq!(bytes_of(&kept), b"TSHCS001 first");
    let loaded = store.load_shard(&key(1)).expect("loaded");
    assert_eq!(bytes_of(&loaded), b"TSHCS001 first");
    let mode = |path: &Path| fs::metadata(path).expect("there").permissions().mode() & 0o777;
    assert_eq!(mode(&shard_path(&root, &key(1))), 0o600);
    assert_eq!(mode(&root.join(SHARDS_DIR)), 0o700);
    // A later write replaces the name, never the bytes a reader already maps.
    let replaced = store
        .store_shard(&key(1), b"TSHCS001 second, longer")
        .expect("kept");
    assert_eq!(bytes_of(&replaced), b"TSHCS001 second, longer");
    assert_eq!(bytes_of(&loaded), b"TSHCS001 first");
    assert_eq!(names(&root), left(&[1]), "no temporary file left");
}

#[test]
fn no_link_is_followed_into_or_out_of_the_shards_folder() {
    let scratch = Scratch::new();
    let decoy = scratch.0.join("decoy.bin");
    fs::write(&decoy, b"decoy bytes").expect("a decoy");
    // A linked shard file.
    let root = scratch.0.join("cache");
    let store =
        DiskShardStore::with_limits(root.clone(), DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    fs::create_dir_all(root.join(SHARDS_DIR)).expect("a shards folder");
    std::os::unix::fs::symlink(&decoy, shard_path(&root, &key(1))).expect("a file link");
    assert!(
        store.load_shard(&key(1)).is_none(),
        "a linked shard is never mapped"
    );
    assert!(
        store.store_shard(&key(1), b"new bytes").is_none(),
        "a linked shard is never written over"
    );
    assert_eq!(fs::read(&decoy).expect("the decoy"), b"decoy bytes");
    assert!(
        fs::symlink_metadata(shard_path(&root, &key(1)))
            .expect("still there")
            .file_type()
            .is_symlink()
    );
    assert_eq!(names(&root), left(&[1]), "no temporary file left");
    // A linked shards folder.
    let away = scratch.0.join("away");
    fs::create_dir_all(&away).expect("a folder away");
    fs::write(
        away.join(format!("{}{SHARD_SUFFIX}", key(2))),
        b"away bytes",
    )
    .expect("a shard away");
    let linked = scratch.0.join("linked");
    fs::create_dir_all(&linked).expect("a cache root");
    std::os::unix::fs::symlink(&away, linked.join(SHARDS_DIR)).expect("a folder link");
    let store = DiskShardStore::with_limits(linked, DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    assert!(
        store.load_shard(&key(2)).is_none(),
        "never read through a linked folder"
    );
    assert!(
        store.store_shard(&key(3), b"new bytes").is_none(),
        "never written through a linked folder"
    );
    assert_eq!(fs::read_dir(&away).expect("the folder away").count(), 1);
}

#[test]
fn a_key_that_is_not_lowercase_hex64_is_refused() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store =
        DiskShardStore::with_limits(root.clone(), DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    let upper = key(0xab).to_uppercase();
    let slashed = format!("../{}", &key(1)[3..]);
    for bad in ["../escape", "", "abc", upper.as_str(), slashed.as_str()] {
        assert!(
            store.store_shard(bad, b"bytes").is_none(),
            "{bad:?} is refused"
        );
        assert!(store.load_shard(bad).is_none(), "{bad:?} is refused");
    }
    assert!(!root.exists(), "a refused key makes nothing");
    assert_eq!(
        fs::read_dir(&scratch.0)
            .expect("the scratch folder")
            .count(),
        0
    );
}

#[test]
fn an_empty_or_oversized_shard_is_refused() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store =
        DiskShardStore::with_limits(root.clone(), DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    assert!(store.store_shard(&key(1), b"").is_none());
    // Zeroed and never touched, so it costs no memory.
    let oversized = vec![0_u8; usize::try_from(MAX_SHARD_BYTES).expect("fits") + 1];
    assert!(store.store_shard(&key(2), &oversized).is_none());
    assert!(names(&root).is_empty(), "nothing written");
    // Nor is such a file on disk mapped.
    fs::create_dir_all(root.join(SHARDS_DIR)).expect("a shards folder");
    File::create(shard_path(&root, &key(3))).expect("an empty shard");
    let sparse = File::create(shard_path(&root, &key(4))).expect("a sparse shard");
    sparse.set_len(MAX_SHARD_BYTES + 1).expect("a length");
    assert!(store.load_shard(&key(3)).is_none());
    assert!(store.load_shard(&key(4)).is_none());
}

#[test]
fn truncation_after_open_is_a_miss_and_held_bytes_survive() {
    let cache = Scratch::new();
    let store = DiskShardStore::with_limits(cache.0.clone(), 2, u64::MAX);
    let held = store.store_shard(&key(1), b"immutable").unwrap();
    let dir = store.shards_dir(false).unwrap();
    let (file, meta) = open_shard(&dir, &shard_name(&key(1)).unwrap()).unwrap();
    File::create(shard_path(&cache.0, &key(1))).unwrap();
    assert!(read_shard(file, meta).is_none());
    assert!(store.load_shard(&key(1)).is_none());
    assert_eq!(bytes_of(&held), b"immutable");
}

#[test]
fn same_size_inode_replacement_reloads_while_old_reader_is_live() {
    let cache = Scratch::new();
    let store = DiskShardStore::with_limits(cache.0.clone(), 2, u64::MAX);
    let held = store.store_shard(&key(1), b"old").unwrap();
    let replacement = cache.0.join("replacement");
    fs::write(&replacement, b"new").unwrap();
    fs::rename(replacement, shard_path(&cache.0, &key(1))).unwrap();
    let loaded = store.load_shard(&key(1)).unwrap();
    assert_eq!(bytes_of(&loaded), b"new");
    assert_eq!(bytes_of(&held), b"old");
    assert!(Arc::ptr_eq(&loaded, &store.load_shard(&key(1)).unwrap()));
}

#[test]
fn expiry_and_pressure_preserve_referenced_shards_and_foreign_names() {
    let cache = Scratch::new();
    let store = DiskShardStore::with_limits_and_age(cache.0.clone(), 1, 8, Duration::from_secs(60));
    store.store_shard(&key(1), b"pinned").unwrap();
    store.record_repo_shard(&key(9), &key(1));
    set_age(&cache.0, &key(1), 120);
    let foreign = ["foreign".to_owned(), format!("{TMP_PREFIX}foreign")]
        .map(|key| shard_path(&cache.0, &key));
    for path in &foreign {
        File::create(path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
    }
    store.store_shard(&key(2), b"keep").unwrap();
    assert_eq!(bytes_of(&store.load_shard(&key(1)).unwrap()), b"pinned");
    assert!(foreign.iter().all(|path| path.is_file()));
}

#[test]
fn expiry_ignores_keep_and_links_and_retires_mappings_even_below_both_caps() {
    assert_eq!(DEFAULT_MAX_TOTAL_BYTES, 256 * 1024 * 1024);
    let cache = Scratch::new();
    let outside = Scratch::new();
    let store =
        DiskShardStore::with_limits_and_age(cache.0.clone(), 8, 1024, Duration::from_secs(60));
    let held = store.store_shard(&key(1), b"expired").unwrap();
    store.store_shard(&key(2), b"fresh").unwrap();
    store.store_shard(&key(3), b"keep").unwrap();
    set_age(&cache.0, &key(1), 120);
    set_age(&cache.0, &key(3), 120);
    let victim = outside.0.join("victim");
    fs::write(&victim, b"outside").unwrap();
    File::open(&victim)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH)
        .unwrap();
    let link = shard_path(&cache.0, &key(4));
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    let dir = store.shards_dir(false).unwrap();
    store.prune(&dir, &shard_name(&key(3)).unwrap());
    assert_eq!(shard_files(&cache.0), left(&[2, 3, 4]));
    assert!(!store.live_map().contains_key(&key(1)));
    assert_eq!(bytes_of(&held), b"expired");
    assert!(link.is_symlink());
    assert_eq!(fs::read(&victim).unwrap(), b"outside");
    assert_eq!(
        fs::metadata(victim).unwrap().modified().unwrap(),
        SystemTime::UNIX_EPOCH
    );
}

#[test]
fn sweep_only_removes_stale_temporary_files_in_both_shard_directories() {
    let cache = Scratch::new();
    let store = DiskShardStore::with_limits(cache.0.clone(), 1, 1024);
    let held = store.store_shard(&key(1), b"first").unwrap();
    let shards = cache.0.join(SHARDS_DIR);
    let lineage = shards.join("lineage");
    fs::create_dir(&lineage).unwrap();
    for dir in [&shards, &lineage] {
        fs::write(dir.join(".tmp.fresh"), b"active").unwrap();
        File::create(dir.join(".tmp.old"))
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        File::create(dir.join("live.json"))
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        std::os::unix::fs::symlink("live.json", dir.join(".tmp.link")).unwrap();
    }
    store.store_shard(&key(2), b"second").unwrap();
    assert!(!store.live_map().contains_key(&key(1)));
    assert_eq!(bytes_of(&held), b"first");
    for dir in [shards, lineage] {
        assert!(dir.join(".tmp.fresh").is_file());
        assert!(!dir.join(".tmp.old").exists());
        assert!(dir.join("live.json").is_file());
        assert!(dir.join(".tmp.link").is_symlink());
    }
}

#[test]
fn a_checksummed_previous_version_shard_is_a_clean_miss_and_is_rebuilt() {
    use crate::workspace::code_search::WorkspaceCodeSearch;
    use crate::workspace::parse_cache::content_hash;

    let cache = Scratch::new();
    let repo = Scratch::new();
    let root = repo.0.to_str().unwrap();
    for i in 0..65 {
        fs::write(
            repo.0.join(format!("module_{i}.rs")),
            format!("pub fn cached_symbol_{i}() {{}}\n"),
        )
        .unwrap();
    }
    let store = Arc::new(DiskShardStore::with_limits(
        cache.0.clone(),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    ));
    let index = || {
        let mut search = WorkspaceCodeSearch::new(root)
            .unwrap()
            .with_shard_store(store.clone());
        let stats = search
            .index_workspace(&crate::disk::DiskFs::new(root).unwrap(), None)
            .unwrap();
        assert_eq!(stats.indexed, 65);
        assert!(!search.search("cached_symbol_42", 5).is_empty());
    };
    index();
    let files = shard_files(&cache.0);
    assert_eq!(files.len(), 1);
    let name = files[0].strip_suffix(SHARD_SUFFIX).unwrap();
    let mut stale = bytes_of(&store.load_shard(name).unwrap()).to_vec();
    let version = u32::from_le_bytes(stale[8..12].try_into().unwrap());
    stale[8..12].copy_from_slice(&(version - 1).to_le_bytes());
    let body = stale.len() - 32;
    let digest = content_hash(&stale[..body]);
    stale[body..].copy_from_slice(&digest);
    store.store_shard(name, &stale).unwrap();
    assert_eq!(bytes_of(&store.load_shard(name).unwrap()), stale);
    index();
    assert_eq!(
        &bytes_of(&store.load_shard(name).unwrap())[8..12],
        &version.to_le_bytes()
    );
}

#[test]
fn the_least_recently_used_shards_are_pruned_past_either_cap() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let shard = [7_u8; 10];
    let by_count = DiskShardStore::with_limits(root.clone(), 3, u64::MAX);
    for n in 1..=3 {
        by_count.store_shard(&key(n), &shard).expect("kept");
    }
    // Age > 1h so `load_shard` refreshes `key(1)`'s mtime past the 1h debounce window.
    set_age(&root, &key(1), 3900);
    set_age(&root, &key(2), 3800);
    set_age(&root, &key(3), 3700);
    // A load is a use: the oldest write survives the next prune.
    by_count.load_shard(&key(1)).expect("loaded");
    by_count.store_shard(&key(4), &shard).expect("kept");
    assert_eq!(names(&root), left(&[1, 3, 4]));
    // Past the byte cap, oldest first, down to the cap.
    set_age(&root, &key(1), 50);
    set_age(&root, &key(3), 100);
    set_age(&root, &key(4), 10);
    let by_bytes = DiskShardStore::with_limits(root.clone(), 8, 25);
    by_bytes.store_shard(&key(5), &shard).expect("kept");
    assert_eq!(names(&root), left(&[4, 5]));
    // The shard just written is kept even where it alone breaks the cap.
    let tiny = DiskShardStore::with_limits(root.clone(), 1, 5);
    let kept = tiny.store_shard(&key(6), &shard).expect("kept");
    assert_eq!(bytes_of(&kept), &shard);
    assert_eq!(names(&root), left(&[6]));
}

/// The keys of the live map whose mapping some reader still holds, and how many entries it has in all.
fn live_keys(store: &DiskShardStore) -> (Vec<String>, usize) {
    let live = store.live_map();
    let mut held: Vec<String> = live
        .iter()
        .filter(|(_, weak)| weak.strong_count() > 0)
        .map(|(k, _)| k.clone())
        .collect();
    held.sort();
    (held, live.len())
}

#[test]
fn every_reader_of_a_key_shares_one_mapping_while_any_holds_it() {
    let scratch = Scratch::new();
    let store = DiskShardStore::with_limits(
        scratch.0.join("cache"),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    );
    let kept = store
        .store_shard(&key(1), b"TSHCS001 shared")
        .expect("kept");
    let first = store.load_shard(&key(1)).expect("loaded");
    let second = store.load_shard(&key(1)).expect("loaded");
    assert!(Arc::ptr_eq(&kept, &first) && Arc::ptr_eq(&first, &second));
    assert_eq!(bytes_of(&kept).as_ptr(), bytes_of(&second).as_ptr());
    // Writing the same bytes again hands back the mapping already held.
    let again = store
        .store_shard(&key(1), b"TSHCS001 shared")
        .expect("kept");
    assert!(Arc::ptr_eq(&kept, &again));
    assert_eq!(live_keys(&store), (vec![key(1)], 1));
}

#[test]
fn a_key_no_reader_holds_is_mapped_afresh_and_its_dead_entries_are_dropped() {
    let scratch = Scratch::new();
    let store = DiskShardStore::with_limits(
        scratch.0.join("cache"),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    );
    drop(store.store_shard(&key(1), b"TSHCS001 one").expect("kept"));
    drop(store.store_shard(&key(2), b"TSHCS001 two").expect("kept"));
    assert_eq!(
        live_keys(&store),
        (Vec::new(), 1),
        "the second write dropped the first's dead entry"
    );
    let reloaded = store.load_shard(&key(1)).expect("mapped again from disk");
    assert_eq!(bytes_of(&reloaded), b"TSHCS001 one");
    assert_eq!(
        live_keys(&store),
        (vec![key(1)], 1),
        "mapping it again drops the other dead entry"
    );
    drop(reloaded);
    assert!(store.live_shard(&key(1)).is_none());
    assert_eq!(
        live_keys(&store),
        (Vec::new(), 0),
        "a dead entry met on lookup drops every dead one"
    );
    assert_eq!(
        bytes_of(&store.load_shard(&key(2)).expect("mapped again")),
        b"TSHCS001 two"
    );
}

#[test]
fn loading_a_held_shard_records_its_use_and_misses_once_its_file_is_gone() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store = DiskShardStore::with_limits(root.clone(), 2, u64::MAX);
    let held = store.store_shard(&key(1), b"TSHCS001 held").expect("kept");
    drop(store.store_shard(&key(2), b"TSHCS001 other").expect("kept"));
    set_age(&root, &key(1), 3900);
    set_age(&root, &key(2), 3800);
    let again = store.load_shard(&key(1)).expect("loaded");
    assert!(
        Arc::ptr_eq(&held, &again),
        "the held mapping, not a second one"
    );
    drop(store.store_shard(&key(3), b"TSHCS001 third").expect("kept"));
    assert_eq!(
        names(&root),
        left(&[1, 3]),
        "the load was a use, so the other shard went first"
    );
    fs::remove_file(shard_path(&root, &key(1))).expect("removed");
    assert!(
        store.load_shard(&key(1)).is_none(),
        "a held mapping whose file is gone is never handed out"
    );
    assert!(store.live_shard(&key(1)).is_none(), "and is forgotten");
    assert_eq!(
        bytes_of(&held),
        b"TSHCS001 held",
        "its reader keeps its bytes"
    );
}

#[test]
fn racing_writes_of_the_same_bytes_end_on_one_mapping_and_other_bytes_replace_it() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store =
        DiskShardStore::with_limits(root.clone(), DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    let first = store.store_shard(&key(1), b"TSHCS001 same").expect("kept");
    drop(store.store_shard(&key(2), b"TSHCS001 else").expect("kept"));
    let dir = store.shards_dir(false).expect("the folder");
    let map = |n: u8| map_shard(&dir, &shard_name(&key(n)).expect("a name")).expect("mapped");
    // A second write's own mapping of the same bytes, arriving after the first.
    let duplicate = map(1);
    assert_ne!(
        AsRef::<[u8]>::as_ref(&*duplicate).as_ptr(),
        bytes_of(&first).as_ptr()
    );
    assert!(
        Arc::ptr_eq(&store.share_stored(&key(1), duplicate), &first),
        "both writers share the first mapping"
    );
    let other = store.share_stored(&key(1), map(2));
    assert!(
        !Arc::ptr_eq(&other, &first),
        "other bytes replace the entry"
    );
    let live: ShardBytes = store.live_shard(&key(1)).expect("live");
    assert!(Arc::ptr_eq(&live, &other));
}

#[test]
fn different_keys_never_share_a_mapping() {
    let scratch = Scratch::new();
    let store = DiskShardStore::with_limits(
        scratch.0.join("cache"),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    );
    let one = store.store_shard(&key(1), b"TSHCS001 same").expect("kept");
    let two = store.store_shard(&key(2), b"TSHCS001 same").expect("kept");
    assert!(!Arc::ptr_eq(&one, &two));
    assert_ne!(bytes_of(&one).as_ptr(), bytes_of(&two).as_ptr());
    let (one_again, two_again) = (
        store.load_shard(&key(1)).expect("loaded"),
        store.load_shard(&key(2)).expect("loaded"),
    );
    assert!(Arc::ptr_eq(&one, &one_again) && Arc::ptr_eq(&two, &two_again));
    assert_eq!(live_keys(&store), (vec![key(1), key(2)], 2));
}

#[test]
fn fresh_home_without_dot_cache_stays_untouched_until_write_and_refuses_symlink_cache() {
    let home = Scratch::new();
    let real_home = fs::canonicalize(&home.0).unwrap();
    let store = DiskShardStore::from_env_vars(None, Some(real_home.as_os_str().to_owned()))
        .expect("fresh home resolves shard store lazily");
    assert_eq!(
        store.root.path(),
        real_home.join(".cache/toshi-agent/code-search")
    );
    assert!(
        !real_home.join(".cache").exists(),
        "from_env must not create ~/.cache eagerly"
    );
    assert!(store.load_shard(&key(1)).is_none());
    assert!(
        !real_home.join(".cache").exists(),
        "load_shard must not create ~/.cache"
    );
    assert!(store.store_shard(&key(1), b"TSHCS001 lazy").is_some());
    assert!(
        real_home
            .join(".cache/toshi-agent/code-search/shards")
            .is_dir(),
        "first write creates shards dir lazily"
    );
    let (linked_home, target) = (Scratch::new(), Scratch::new());
    let real_linked = fs::canonicalize(&linked_home.0).unwrap();
    std::os::unix::fs::symlink(&target.0, real_linked.join(".cache")).unwrap();
    assert!(
        DiskShardStore::from_env_vars(None, Some(real_linked.as_os_str().to_owned())).is_none()
    );
}

#[test]
fn advise_idle_shards_drops_dead_entries_and_keeps_live_mappings_readable() {
    let scratch = Scratch::new();
    let store = DiskShardStore::with_limits(
        scratch.0.join("cache"),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    );
    let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    let live = store.store_shard(&key(1), &payload).expect("kept");
    let ephemeral = store.store_shard(&key(2), b"TSHCS001 gone").expect("kept");
    drop(ephemeral);
    assert_eq!(
        store.advise_idle_shards(),
        1,
        "advises the one live shard and prunes the dead entry"
    );
    assert_eq!(live_keys(&store), (vec![key(1)], 1));
    assert_eq!(
        bytes_of(&live),
        payload.as_slice(),
        "pages re-fault transparently with identical bytes"
    );
    assert_eq!(
        store.advise_idle(),
        1,
        "trait method delegates to advise_idle_shards"
    );
}

#[test]
fn open_shard_debounces_mtime_within_one_hour_and_refreshes_when_older() {
    let scratch = Scratch::new();
    let root = scratch.0.join("cache");
    let store =
        DiskShardStore::with_limits(root.clone(), DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES);
    let _held = store.store_shard(&key(1), b"TSHCS001 mtime").expect("kept");
    let path = shard_path(&root, &key(1));
    // Recent (< 1h): load_shard must NOT touch mtime.
    set_age(&root, &key(1), 600);
    let before_recent = fs::metadata(&path).unwrap().modified().unwrap();
    assert!(store.load_shard(&key(1)).is_some());
    assert_eq!(
        fs::metadata(&path).unwrap().modified().unwrap(),
        before_recent,
        "mtime < 1h must not be touched"
    );
    // Stale (> 1h): load_shard MUST refresh mtime.
    set_age(&root, &key(1), 3700);
    let before_stale = fs::metadata(&path).unwrap().modified().unwrap();
    assert!(store.load_shard(&key(1)).is_some());
    assert!(
        fs::metadata(&path).unwrap().modified().unwrap() > before_stale,
        "mtime > 1h must refresh on load"
    );
}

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
            acquired_rx
                .recv_timeout(Duration::from_millis(50))
                .is_err(),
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
            acquired_rx
                .recv_timeout(Duration::from_millis(50))
                .is_err(),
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
    assert!(lock_path.is_file(), "tmp pruning must not unlink lock files");
    let referenced = crate::disk::shard_lineage::all_referenced_shards(&root);
    assert_eq!(referenced.len(), 1);
    assert!(referenced.contains(&shard_key));
}
