//! Disk walk, batched I/O and linked worktree tests.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::workspace::FsError;
use crate::workspace::code_search::WorkspaceCodeSearch;
use crate::workspace::pack::fs::{
    Contents, Fs, Stat, is_denied as fs_denied, is_not_found as fs_not_found,
};
use crate::workspace::parse_cache::{ParseBlobStore, content_hash_hex};
use crate::workspace::shard_store::IndexShardStore;

use super::*;
use crate::disk::parse_cache::DiskParseBlobStore;
use crate::disk::shard_store::{DEFAULT_MAX_SHARDS, DEFAULT_MAX_TOTAL_BYTES, DiskShardStore};

struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("toshi-disk-fs-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).expect("a temporary folder");
        Folder(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_disk_walk_names_paths_under_the_root_and_writes_nothing() {
    let folder = Folder::new();
    std::fs::create_dir_all(folder.0.join("src")).expect("a source folder");
    let body = "pub fn prewarmed_marker() {}\n";
    std::fs::write(folder.0.join("src/lib.rs"), body).expect("a source file");
    let root = folder.0.to_string_lossy().into_owned();
    let disk = DiskFs::new(&root).expect("the root exists");
    let file = format!("{root}/src/lib.rs");
    let expected_digest = format!("sha256:{}", content_hash_hex(body.as_bytes()));
    let stat = disk
        .stat(&file)
        .expect("a stat")
        .expect("the file is there");
    assert_eq!(
        (stat.path.as_str(), stat.dir, stat.digest.as_str()),
        (file.as_str(), false, expected_digest.as_str())
    );
    let read = disk.read(&file).expect("readable");
    assert_eq!(read.digest, expected_digest);
    assert!(
        disk.stat(&format!("{root}/missing.rs"))
            .expect("a stat")
            .is_none()
    );
    assert!(
        disk.list(&root)
            .expect("a listing")
            .iter()
            .any(|entry| entry.dir && entry.path.ends_with("/src"))
    );
    assert!(fs_not_found(
        &disk
            .read(&format!("{root}/missing.rs"))
            .expect_err("nothing to read")
    ));
    assert!(disk.write(&file, b"x", "").is_err() && disk.delete(&file, "").is_err());
    let mut built = WorkspaceCodeSearch::new(&root).expect("an index");
    let stats = built.index_workspace(&disk, None).expect("the walk");
    assert_eq!(stats.indexed, 1);
    assert_eq!(std::fs::read_to_string(&file).expect("still there"), body);
}

#[test]
fn cold_stat_skips_only_fallback_digest_and_read_populates_clean_oid() {
    let repo = Folder::new();
    let outside = Folder::new();
    let body = b"fn cold_stat() {}\n";
    let file = repo.0.join("lib.rs");
    std::fs::write(&file, body).unwrap();
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    std::fs::File::open(&file)
        .unwrap()
        .set_modified(past)
        .unwrap();
    for args in [["init", "-q"], ["add", "lib.rs"]] {
        assert!(
            std::process::Command::new("git")
                .current_dir(&repo.0)
                .env("HOME", &outside.0)
                .env("XDG_CONFIG_HOME", &outside.0)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let target = outside.0.join("outside.rs");
    std::fs::write(&target, body).unwrap();
    std::os::unix::fs::symlink(&target, repo.0.join("link.rs")).unwrap();
    let root = repo.0.to_str().unwrap();
    let path = file.to_str().unwrap();
    let disk = DiskFs::new(root).unwrap().with_skip_cold_stat_digest(true);
    assert!(disk.stat(root).unwrap().unwrap().dir);
    let link = disk.stat(&format!("{root}/link.rs")).unwrap().unwrap();
    assert_eq!(Path::new(&link.path), target.canonicalize().unwrap());
    assert!(link.digest.is_empty());
    assert!(disk.read(&format!("{root}/link.rs")).is_err());
    let cold = disk.stat(path).unwrap().unwrap();
    assert_eq!(cold.path, path);
    assert!(!cold.dir && cold.digest.is_empty());
    assert_eq!(cold.size, body.len() as u64);
    let expected = format!("sha256:{}", content_hash_hex(body));
    assert_eq!(disk.read(path).unwrap().digest, expected);
    assert_eq!(
        disk.stat(path).unwrap().unwrap().digest,
        expected,
        "clean oid hit"
    );
}

#[test]
fn a_pipe_is_never_stated_as_present_nor_read_and_never_blocks_the_walk() {
    let folder = Folder::new();
    std::fs::write(folder.0.join("lib.rs"), "fn needle() {}\n").expect("a source file");
    let pipe = folder.0.join("pipe.rs");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .expect("mkfifo runs");
    assert!(made.success(), "a FIFO is made");
    let root = folder.0.to_string_lossy().into_owned();
    let disk = DiskFs::new(&root).expect("the root exists");
    let at = format!("{root}/pipe.rs");
    assert!(
        disk.stat(&at).expect("a stat").is_none(),
        "a FIFO is not there for the walk"
    );
    let refused = disk.read(&at).expect_err("a FIFO is never opened");
    assert!(fs_denied(&refused), "{refused:?}");
    let mut built = WorkspaceCodeSearch::new(&root).expect("an index");
    let stats = built.index_workspace(&disk, None).expect("the walk ends");
    assert_eq!(stats.indexed, 1);
}

#[test]
fn a_read_follows_no_link_out_of_the_root() {
    let (folder, outside) = (Folder::new(), Folder::new());
    std::fs::write(outside.0.join("secret.rs"), "fn outside_secret() {}\n")
        .expect("an outside file");
    std::os::unix::fs::symlink(outside.0.join("secret.rs"), folder.0.join("leak.rs"))
        .expect("a file link");
    std::os::unix::fs::symlink(&outside.0, folder.0.join("away")).expect("a folder link");
    let root = folder.0.to_string_lossy().into_owned();
    let disk = DiskFs::new(&root).expect("the root exists");
    let outside_name = outside
        .0
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    let elsewhere = outside.0.join("secret.rs").to_string_lossy().into_owned();
    let through = [
        format!("{root}/leak.rs"),
        format!("{root}/away/secret.rs"),
        elsewhere,
    ];
    for at in through
        .iter()
        .chain([&format!("{root}/../{outside_name}/secret.rs")])
    {
        let refused = disk.read(at).expect_err("never read");
        assert!(fs_denied(&refused), "{at}: {refused:?}");
    }
    // A link's stat reports its resolved target with an empty digest (never hashed across a symlink).
    let leak_stat = disk
        .stat(&format!("{root}/leak.rs"))
        .expect("stat ok")
        .expect("link target exists");
    assert!(
        leak_stat.digest.is_empty(),
        "symlinks must never populate stat digests"
    );
    std::fs::create_dir_all(folder.0.join("src")).expect("a source folder");
    std::fs::write(folder.0.join("src/lib.rs"), "fn inside() {}\n").expect("a source file");
    std::os::unix::fs::symlink(folder.0.join("src"), folder.0.join("inner"))
        .expect("an inner link");
    assert!(disk.read(&format!("{root}/src/lib.rs")).is_ok());
    for at in [
        format!("{root}/inner/lib.rs"),
        format!("{root}/src/lib.rs/x"),
    ] {
        assert!(fs_denied(&disk.read(&at).expect_err("never read")), "{at}");
    }
    let mut built = WorkspaceCodeSearch::new(&root).expect("an index");
    built.index_workspace(&disk, None).expect("the walk");
    assert!(built.search("outside_secret", 10).is_empty());
}

#[test]
fn circular_link_is_escaped_without_interrupting_a_pinned_walk() {
    let folder = Folder::new();
    std::os::unix::fs::symlink("a", folder.0.join("a")).unwrap();
    std::fs::write(folder.0.join("lib.rs"), "fn present() {}").unwrap();
    let root = folder.0.to_str().unwrap();
    let disk = DiskFs::new(root).unwrap();
    let link = format!("{root}/a");
    let stat = disk.stat(&link).unwrap().unwrap();
    assert_ne!(stat.path, link);
    assert!(!stat.dir && stat.digest.is_empty());
    assert!(fs_denied(&disk.list(&link).unwrap_err()));
    assert!(fs_not_found(
        &disk.list(&format!("{root}/missing")).unwrap_err()
    ));
    let entries = disk.list(root).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().any(|entry| entry.path == link && !entry.dir));
    let mut built = WorkspaceCodeSearch::new(root).unwrap();
    let stats = built.index_workspace(&disk, None).unwrap();
    assert_eq!(stats.indexed, 1);
    assert!(built.is_known_escaped(&link));
    assert!(built.has_file("lib.rs"));
}

#[test]
fn par_map_reuses_threads_in_order_and_joins_before_resuming_panics() {
    use std::collections::HashSet;
    use std::sync::Barrier;
    use std::thread;

    assert!(par_map(&[], str::len).is_empty());
    assert_eq!(par_map(&["one"], str::len), [3]);
    let fg_threads = fg_pool_threads();
    let owned: Vec<String> = (0..fg_threads).map(|i| format!("item-{i}")).collect();
    let paths: Vec<&str> = owned.iter().map(String::as_str).collect();
    let batch = || {
        let barrier = Barrier::new(fg_threads);
        let mapped = par_map(&paths, |path| {
            let id = thread::current().id();
            barrier.wait();
            assert_eq!(par_map(&["x", "y"], |_| thread::current().id()), [id; 2]);
            (path.to_owned(), id)
        });
        assert!(
            mapped
                .iter()
                .map(|(path, _)| path.as_str())
                .eq(paths.iter().copied())
        );
        mapped.into_iter().map(|(_, id)| id).collect::<HashSet<_>>()
    };
    let threads = batch();
    assert_eq!(threads.len(), fg_threads);
    let finished = AtomicUsize::new(0);
    let panic = catch_unwind(|| {
        par_map(&paths, |path| {
            assert_ne!(path, "item-1");
            finished.fetch_add(1, Ordering::Relaxed);
        })
    });
    assert!(panic.is_err());
    assert_eq!(finished.load(Ordering::Relaxed), paths.len() - 1);
    assert_eq!(batch(), threads);
}

#[test]
fn batch_operations_preserve_exact_input_order() {
    let folder = Folder::new();
    let mut paths = Vec::new();
    for i in 0..12 {
        let dir = folder.0.join(format!("d{i:02}"));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(format!("f{i:02}.rs"));
        std::fs::write(&file, format!("pub fn fn_{i:02}() -> usize {{ {i} }}\n")).unwrap();
        paths.push(file.to_string_lossy().into_owned());
    }
    let root = folder.0.to_string_lossy().into_owned();
    let disk = DiskFs::new(&root).expect("the root exists");
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let stats = disk.stat_batch(&refs);
    let reads = disk.read_batch(&refs);
    assert_eq!(stats.len(), paths.len());
    assert_eq!(reads.len(), paths.len());
    for (i, ((stat, read), expected_path)) in stats.into_iter().zip(reads).zip(&paths).enumerate() {
        let stat = stat.expect("stat ok").expect("present");
        let read = read.expect("read ok");
        assert_eq!(&stat.path, expected_path);
        assert!(!stat.digest.is_empty());
        assert_eq!(stat.digest, read.digest);
        assert!(String::from_utf8_lossy(&read.bytes).contains(&format!("fn_{i:02}")));
    }
}

#[test]
fn disk_fs_prewarm_reopens_warm_shard_with_zero_file_reads() {
    struct CountingFs {
        inner: DiskFs,
        reads: AtomicUsize,
    }
    impl Fs for CountingFs {
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            self.inner.stat(path)
        }
        fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
            self.inner.stat_batch(paths)
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            self.reads.fetch_add(1, Ordering::AcqRel);
            self.inner.read(path)
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            self.reads.fetch_add(paths.len(), Ordering::AcqRel);
            self.inner.read_batch(paths)
        }
        fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
            self.inner.list(path)
        }
        fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
            self.inner.list_batch(paths)
        }
        fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(path, bytes, if_digest)
        }
        fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(path, if_digest)
        }
    }

    let repo = Folder::new();
    let cache = Folder::new();
    std::fs::create_dir_all(repo.0.join("src")).unwrap();
    for i in 0..65 {
        std::fs::write(
            repo.0.join(format!("src/item_{i:02}.rs")),
            format!("pub fn reopen_zero_read_{i:02}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }
    let root = std::fs::canonicalize(&repo.0)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let parse_store: Arc<dyn ParseBlobStore> = Arc::new(DiskParseBlobStore::new(cache.0.clone()));
    let shard_store: Arc<dyn IndexShardStore> = Arc::new(DiskShardStore::with_limits(
        cache.0.clone(),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    ));

    let cold = DiskFs::new(&root).unwrap();
    let mut first = WorkspaceCodeSearch::new(&root)
        .unwrap()
        .with_parse_cache(Arc::clone(&parse_store))
        .with_shard_store(Arc::clone(&shard_store));
    assert_eq!(first.index_workspace(&cold, None).unwrap().indexed, 65);

    let warm = CountingFs {
        inner: DiskFs::new(&root).unwrap(),
        reads: AtomicUsize::new(0),
    };
    let mut second = WorkspaceCodeSearch::new(&root)
        .unwrap()
        .with_parse_cache(Arc::clone(&parse_store))
        .with_shard_store(Arc::clone(&shard_store));
    let stats = second.index_workspace(&warm, None).unwrap();
    assert_eq!(stats.indexed, 65);
    assert_eq!(
        warm.reads.load(Ordering::Acquire),
        0,
        "warm shard reopen via DiskFs must perform 0 file reads"
    );
    assert!(!second.search("reopen_zero_read_42", 5).is_empty());
}

#[test]
fn linked_git_worktree_uses_oid_map_and_reopens_sibling_shard_reading_only_delta() {
    use std::process::Command;

    struct CountingFs {
        inner: DiskFs,
        reads: AtomicUsize,
    }
    impl Fs for CountingFs {
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            self.inner.stat(path)
        }
        fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
            self.inner.stat_batch(paths)
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            self.reads.fetch_add(1, Ordering::AcqRel);
            self.inner.read(path)
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            self.reads.fetch_add(paths.len(), Ordering::AcqRel);
            self.inner.read_batch(paths)
        }
        fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
            self.inner.list(path)
        }
        fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
            self.inner.list_batch(paths)
        }
        fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(path, bytes, if_digest)
        }
        fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(path, if_digest)
        }
    }

    let base = Folder::new();
    let cache = Folder::new();
    let main_wt = base.0.join("main");
    let side_wt = base.0.join("side");
    std::fs::create_dir_all(main_wt.join("src")).unwrap();
    for i in 0..65 {
        let body = if i == 3 {
            "pub fn xyzzydeletedthree() -> usize { 3 }\n".to_owned()
        } else {
            format!("pub fn wt_shared_{i:02}() -> usize {{ {i} }}\n")
        };
        let path = main_wt.join(format!("src/mod_{i:02}.rs"));
        std::fs::write(&path, body).unwrap();
        // Backdate mtime by 10s so lstat.mtime < index_mtime satisfies the strict racy-git fence.
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(past));
    }
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "test")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "test")
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&main_wt, &["init", "-q"]);
    git(&main_wt, &["add", "."]);
    git(&main_wt, &["commit", "-q", "-m", "init"]);
    git(
        &main_wt,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat",
            side_wt.to_str().unwrap(),
        ],
    );

    let main_root = std::fs::canonicalize(&main_wt)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let side_root = std::fs::canonicalize(&side_wt)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let repo_id = crate::disk::git_index::repo_id_for_workspace(&main_root).expect("main repo_id");
    assert_eq!(
        crate::disk::git_index::repo_id_for_workspace(&side_root).as_deref(),
        Some(repo_id.as_str())
    );
    let parse_store: Arc<dyn ParseBlobStore> = Arc::new(DiskParseBlobStore::new(cache.0.clone()));
    let shard_store: Arc<dyn IndexShardStore> = Arc::new(DiskShardStore::with_limits(
        cache.0.clone(),
        DEFAULT_MAX_SHARDS,
        DEFAULT_MAX_TOTAL_BYTES,
    ));

    // Walk main worktree: seals shard, records lineage, and flushes oid-map on drop.
    {
        let disk = DiskFs::new(&main_root)
            .unwrap()
            .with_cache_root(CacheRoot::Direct(cache.0.clone()));
        let mut idx = WorkspaceCodeSearch::new(&main_root)
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        assert_eq!(idx.index_workspace(&disk, None).unwrap().indexed, 65);
    }
    assert!(
        cache
            .0
            .join("shards/lineage")
            .join(format!("oid-map-{repo_id}.json"))
            .is_file(),
        "clean tracked files must persist (oid, size) -> sha256 map on drop"
    );

    // Mutate 2 files, delete 1, add 1 in sibling linked worktree.
    std::fs::write(
        side_wt.join("src/mod_01.rs"),
        "pub fn side_edited_one() -> usize { 111 }\n",
    )
    .unwrap();
    std::fs::write(
        side_wt.join("src/mod_02.rs"),
        "pub fn side_edited_two() -> usize { 222 }\n",
    )
    .unwrap();
    std::fs::remove_file(side_wt.join("src/mod_03.rs")).unwrap();
    std::fs::write(
        side_wt.join("src/added.rs"),
        "pub fn side_added_sym() -> usize { 333 }\n",
    )
    .unwrap();

    let side_disk = CountingFs {
        inner: DiskFs::new(&side_root)
            .unwrap()
            .with_cache_root(CacheRoot::Direct(cache.0.clone())),
        reads: AtomicUsize::new(0),
    };
    let mut side_idx = WorkspaceCodeSearch::new(&side_root)
        .unwrap()
        .with_parse_cache(Arc::clone(&parse_store))
        .with_shard_store(Arc::clone(&shard_store));
    let stats = side_idx.index_workspace(&side_disk, None).unwrap();
    assert_eq!(stats.indexed, 65);
    assert_eq!(
        side_disk.reads.load(Ordering::Acquire),
        3,
        "only the 2 edited + 1 added files are read"
    );
    assert!(!side_idx.has_file("src/mod_03.rs"));
    assert!(
        side_idx.search("xyzzydeletedthree", 5).is_empty(),
        "deleted file must return 0 hits"
    );
    assert!(!side_idx.search("side_edited_one", 5).is_empty());
    assert!(!side_idx.search("side_added_sym", 5).is_empty());
    assert!(!side_idx.search("wt_shared_42", 5).is_empty());
}

#[test]
fn verify_digests_uses_git_oid_map_without_reading_clean_tracked_files() {
    let repo = Folder::new();
    let outside = Folder::new();
    let cache = Folder::new();
    let body = b"pub fn tracked_verify_fast() -> usize { 7 }\n";
    let file = repo.0.join("lib.rs");
    std::fs::write(&file, body).unwrap();
    let past = SystemTime::now() - std::time::Duration::from_secs(10);
    std::fs::File::open(&file)
        .unwrap()
        .set_modified(past)
        .unwrap();
    for args in [["init", "-q"], ["add", "lib.rs"]] {
        assert!(
            std::process::Command::new("git")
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
    let path = format!("{root}/lib.rs");
    let expected = format!("sha256:{}", content_hash_hex(body));

    // Populate and flush oid_map via an initial read; note ctime is fresh so Tier 2 will not cache it.
    {
        let first = DiskFs::new(&root)
            .unwrap()
            .with_cache_root(CacheRoot::Direct(cache.0.clone()));
        assert_eq!(first.read(&path).unwrap().digest, expected);
    }

    // Fresh DiskFs reloads oid_map and verifies `Same` via Tier 1 with zero file reads.
    let disk = DiskFs::new(&root)
        .unwrap()
        .with_cache_root(CacheRoot::Direct(cache.0.clone()));
    assert_eq!(
        disk.verify_digests(&[(path.as_str(), expected.as_str())]),
        vec![DigestStatus::Same]
    );
    assert_eq!(disk.verify_oid_hits.load(Ordering::Relaxed), 1);
    assert_eq!(disk.verify_stat_cache_hits.load(Ordering::Relaxed), 0);
    assert_eq!(disk.verify_fallback_reads.load(Ordering::Relaxed), 0);

    // Same-length modification breaks `.git/index` stat-clean match and reports Drifted.
    std::fs::write(&file, b"pub fn tracked_verify_fast() -> usize { 8 }\n").unwrap();
    assert_eq!(
        disk.verify_digests(&[(path.as_str(), expected.as_str())]),
        vec![DigestStatus::Drifted]
    );
    assert_eq!(disk.verify_oid_hits.load(Ordering::Relaxed), 1);
    assert_eq!(disk.verify_fallback_reads.load(Ordering::Relaxed), 1);
}

mod digest_tests;
