//! The daemon's on-disk [`ParseBlobStore`] for `code_search`: parses kept by content in immutable
//! packed binary CAS segments under `<root>/packs/pack-<gen>-<pid>-<seq>.tshcas`, shared by every
//! worktree, with read-only fallback to legacy loose `<root>/blobs/<shard>/<key>.json` files, and
//! each workspace's last manifest under `<root>/manifests/<workspace id>.json`.
//!
//! The cache is the daemon's own and never trusted. Every folder is opened as a handle, down from
//! the root one part at a time and never through a link, and every read, write, rename and removal
//! is made relative to the handle of the folder it is in, so a part swapped for a link meanwhile
//! reaches nothing. Every failure (I/O, a link, a corrupt or foreign file) is a miss or a dropped
//! write, never an error.

#[path = "parse_cache_codec.rs"]
mod codec;
#[path = "parse_cache_pack.rs"]
mod pack;
#[path = "parse_cache_prune.rs"]
mod prune;

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::workspace::code_search::AstFileAnalysis;
use crate::workspace::parse_cache::{
    BlobKey, MerkleManifest, PARSE_SCHEMA_VERSION, ParseBlobStore, ParsedFileBlob, content_hash,
    is_valid_hex64,
};

use crate::disk::safe_fs::{
    FILE_MODE, TMP_PREFIX, is_regular, list_dir, mtime_of, size_of, stat_at, sub_dir,
    write_atomic_capped,
};
use crate::disk::{OPEN_FILE, OPEN_FOLDER, open_at};

/// How many bytes of packed parses the store keeps before generational GC drops the oldest packs.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
/// How many `.tshcas` pack segments the store keeps before generational GC drops the oldest packs.
pub const DEFAULT_MAX_PACKS: usize = 32;
/// The largest individual blob or manifest file the store reads or writes.
pub const MAX_BLOB_BYTES: u64 = 4 * 1024 * 1024;

/// How a cache root folder is opened on disk: directly, or lazily beneath a verified `$HOME`.
#[derive(Debug, Clone)]
pub(crate) enum CacheRoot {
    Direct(PathBuf),
    HomeFallback(PathBuf),
}

impl CacheRoot {
    /// Open (and when `create`, lazily create `0700` without following links) the cache root directory.
    pub(crate) fn open(&self, create: bool) -> Option<OwnedFd> {
        match self {
            CacheRoot::Direct(dir) => {
                if create
                    && matches!(std::fs::symlink_metadata(dir), Err(e) if e.kind() == io::ErrorKind::NotFound)
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let _ = std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(dir);
                }
                toshi_dirfd::open_nofollow(dir).ok().map(OwnedFd::from)
            }
            CacheRoot::HomeFallback(home) => {
                let mut dir = crate::disk::code_search_prewarm::open_dir_nofollow(home).ok()?;
                if create && !is_owned_writable_fd(&dir) {
                    return None;
                }
                for part in [".cache", "toshi-agent", "code-search"] {
                    dir = sub_dir(&dir, part, create)?;
                }
                Some(dir)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn path(&self) -> PathBuf {
        match self {
            CacheRoot::Direct(dir) => dir.clone(),
            CacheRoot::HomeFallback(home) => {
                home.join(".cache").join("toshi-agent").join("code-search")
            }
        }
    }
}

const UNKNOWN: u8 = 0;
const ABSENT: u8 = 1;
const PRESENT: u8 = 2;

/// A [`ParseBlobStore`] backed by immutable packed `.tshcas` CAS segments under `<root>/packs/`,
/// with generational pack GC and read-only fallback to legacy loose `<root>/blobs/` files.
#[derive(Debug)]
pub struct DiskParseBlobStore {
    root: CacheRoot,
    packs: pack::PackStore,
    legacy_blobs: AtomicU8,
    legacy_probe: Once,
}

impl DiskParseBlobStore {
    /// The store in `<XDG_CACHE_HOME>/toshi-agent/code-search` or `<HOME>/.cache/toshi-agent/code-search`.
    /// Validates the parent without creating any directories on disk; missing folders are created lazily on first write.
    pub fn from_env() -> Option<Self> {
        Self::from_env_vars(std::env::var_os("XDG_CACHE_HOME"), std::env::var_os("HOME"))
    }

    pub(crate) fn from_env_vars(
        xdg_cache_home: Option<OsString>,
        home: Option<OsString>,
    ) -> Option<Self> {
        let root = resolve_cache_root_from(xdg_cache_home, home)?;
        Some(Self::with_config(root, pack::PackConfig::default()))
    }

    fn with_config(root: CacheRoot, config: pack::PackConfig) -> Self {
        Self {
            root,
            packs: pack::PackStore::new(config),
            legacy_blobs: AtomicU8::new(UNKNOWN),
            legacy_probe: Once::new(),
        }
    }

    /// Flush any staged blobs into one immutable `.tshcas` pack segment on disk.
    /// Does nothing (and never creates directories) when no blobs are staged.
    pub fn flush(&self) {
        if self.packs.flush(&self.root) {
            self.maintain();
        }
    }

    /// The store in `dir`, with the default caps.
    #[cfg(test)]
    pub fn new(dir: PathBuf) -> Self {
        Self::with_config(CacheRoot::Direct(dir), pack::PackConfig::default())
    }

    /// The store in `dir`, keeping at most `max_packs` packs and `max_total_bytes` total pack bytes.
    #[cfg(test)]
    pub fn with_limits(dir: PathBuf, max_packs: usize, max_total_bytes: u64) -> Self {
        Self::with_config(
            CacheRoot::Direct(dir),
            pack::PackConfig {
                max_packs,
                max_total_bytes,
                ..pack::PackConfig::default()
            },
        )
    }

    /// The handle of the folder `parts` below the root, each opened in the one before and never through a link,
    /// made private where `create` asks and it is missing.
    fn open_dir(&self, parts: &[&str], create: bool) -> Option<OwnedFd> {
        let mut dir = self.root.open(create)?;
        for part in parts {
            dir = sub_dir(&dir, part, create)?;
        }
        Some(dir)
    }

    /// Read-only fallback for pre-I6 loose `<root>/blobs/<shard>/<key>.json` files.
    fn get_legacy_loose_blob(
        &self,
        key: &BlobKey,
        canonical_name: &str,
    ) -> Option<AstFileAnalysis> {
        // Only old writers created blobs/. Coordinate the first probe across cold walk threads.
        let mut probed = None;
        match self.legacy_blobs.load(Ordering::Relaxed) {
            ABSENT => return None,
            UNKNOWN => {
                self.legacy_probe.call_once(|| {
                    probed = self.open_dir(&["blobs"], false);
                    self.legacy_blobs.store(
                        if probed.is_some() { PRESENT } else { ABSENT },
                        Ordering::Relaxed,
                    );
                });
                if self.legacy_blobs.load(Ordering::Relaxed) == ABSENT {
                    return None;
                }
            }
            _ => {}
        }
        let blobs = probed.or_else(|| self.open_dir(&["blobs"], false))?;
        let dir = sub_dir(&blobs, key.shard()?, false)?;
        let (_, bytes) = read_capped(&dir, canonical_name)?;
        let blob: ParsedFileBlob = serde_json::from_slice(&bytes).ok()?;
        (blob.schema_version == PARSE_SCHEMA_VERSION).then_some(blob.analysis)
    }
}

impl Drop for DiskParseBlobStore {
    fn drop(&mut self) {
        self.flush();
    }
}

fn key_hash_of(key: &BlobKey) -> Option<(String, [u8; 32])> {
    if key.parser_version != PARSE_SCHEMA_VERSION {
        return None;
    }
    let canonical = key.disk_filename()?;
    let hash = content_hash(canonical.as_bytes());
    Some((canonical, hash))
}

impl ParseBlobStore for DiskParseBlobStore {
    fn get_blob(&self, key: &BlobKey) -> Option<AstFileAnalysis> {
        let (canonical, hash) = key_hash_of(key)?;
        if let Some(bytes) = self.packs.get(&self.root, hash) {
            let blob = ParsedFileBlob::decode_any(&bytes)?;
            return (blob.schema_version == PARSE_SCHEMA_VERSION).then_some(blob.analysis);
        }
        self.get_legacy_loose_blob(key, &canonical)
    }

    fn get_compact_blob(
        &self,
        key: &BlobKey,
    ) -> Option<crate::workspace::code_search::CompactAstAnalysis> {
        let (canonical, hash) = key_hash_of(key)?;
        if let Some(bytes) = self.packs.get(&self.root, hash) {
            let (version, analysis) = ParsedFileBlob::decode_any_compact(&bytes)?;
            return (version == PARSE_SCHEMA_VERSION).then_some(analysis);
        }
        self.get_legacy_loose_blob(key, &canonical)
            .map(|a| crate::workspace::code_search::CompactAstAnalysis::from_analysis(&a))
    }

    fn put_blob(&self, key: &BlobKey, analysis: &AstFileAnalysis) {
        let Some((_, hash)) = key_hash_of(key) else {
            return;
        };
        let blob = ParsedFileBlob {
            schema_version: PARSE_SCHEMA_VERSION,
            analysis: analysis.clone(),
        };
        let bytes = blob.encode_binary();
        if bytes.len() as u64 > MAX_BLOB_BYTES {
            return;
        }
        if self.packs.put(&self.root, hash, bytes) {
            self.maintain();
        }
    }

    fn load_manifest(&self, workspace_id: &str) -> Option<MerkleManifest> {
        if !is_valid_hex64(workspace_id) {
            return None;
        }
        let dir = self.open_dir(&["manifests"], false)?;
        let (file, bytes) = read_capped(&dir, &format!("{workspace_id}.json"))?;
        let manifest: MerkleManifest = serde_json::from_slice(&bytes).ok()?;
        if manifest.schema_version != PARSE_SCHEMA_VERSION || !manifest.verify_root_hash() {
            return None;
        }
        prune::refresh_manifest_mtime(&file);
        Some(manifest)
    }

    fn save_manifest(&self, workspace_id: &str, manifest: &MerkleManifest) {
        if !is_valid_hex64(workspace_id) {
            return;
        }
        // Flush staged parse blobs into one `.tshcas` pack before publishing the manifest.
        self.flush();
        let Ok(name) = CString::new(format!("{workspace_id}.json")) else {
            return;
        };
        let Ok(bytes) = serde_json::to_vec(manifest) else {
            return;
        };
        let Some(dir) = self.open_dir(&["manifests"], true) else {
            return;
        };
        let _ = write_atomic(&dir, &name, &bytes);
    }

    fn clear_memory(&self) {
        self.flush();
        self.packs.clear_reader_cache();
    }
}

fn fstat_fd(fd: &OwnedFd) -> Option<libc::stat> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is an open descriptor and `stat` is valid out memory.
    (unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) } == 0)
        .then(|| unsafe { stat.assume_init() })
}

struct PackLock(File);

impl Drop for PackLock {
    fn drop(&mut self) {
        // A concurrent fork can retain a copy until exec, even with O_CLOEXEC.
        // Release the lock now rather than waiting for the last descriptor to close.
        let _ = self.0.unlock();
    }
}

/// Acquire a non-blocking exclusive `flock` on `lock_name` inside `dir`, returning `None` immediately when
/// another thread/process already holds it or when `lock_name` is not a regular file.
fn try_lock_file(dir: &OwnedFd, lock_name: &CStr) -> Option<PackLock> {
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir` is an open folder and `lock_name` is a NUL-terminated static string.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), lock_name.as_ptr(), flags, FILE_MODE) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` was just opened, and nothing else owns it.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    if !toshi_dirfd::fstat(&owned).ok()?.is_regular() {
        return None;
    }
    let file = File::from(owned);
    file.try_lock().ok()?;
    Some(PackLock(file))
}

/// Resolve the cache root from env vars without creating any directories on disk.
/// For the `$HOME` fallback, validates `HOME` via a no-follow walk and refuses symlinked `.cache` if already present.
pub(crate) fn resolve_cache_root_from(
    xdg_cache_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<CacheRoot> {
    let dir = cache_dir_from(xdg_cache_home.clone(), home.clone())?;
    if xdg_cache_home.is_some_and(|v| !v.is_empty() && Path::new(&v).is_absolute()) {
        return Some(CacheRoot::Direct(dir));
    }
    let home_path = PathBuf::from(home?);
    home_path.parent()?;
    let home_fd = crate::disk::code_search_prewarm::open_dir_nofollow(&home_path).ok()?;
    if !is_owned_writable_fd(&home_fd) {
        return None;
    }
    match open_at(home_fd.as_raw_fd(), OsStr::new(".cache"), OPEN_FOLDER) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    Some(CacheRoot::HomeFallback(home_path))
}

fn is_owned_writable_fd(dir: &OwnedFd) -> bool {
    let Some(stat) = fstat_fd(dir) else {
        return false;
    };
    // SAFETY: `geteuid` has no preconditions; `dir` is an open directory fd and `c"."` is static NUL-terminated.
    unsafe {
        stat.st_uid == libc::geteuid()
            && libc::faccessat(dir.as_raw_fd(), c".".as_ptr(), libc::W_OK | libc::X_OK, 0) == 0
    }
}

/// The cache folder named by `xdg_cache_home` or else `home`, each taken only where it is a non-empty absolute path.
fn cache_dir_from(xdg_cache_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let absolute =
        |value: Option<OsString>| value.filter(|v| !v.is_empty() && Path::new(v).is_absolute());
    if let Some(xdg) = absolute(xdg_cache_home) {
        return Some(PathBuf::from(xdg).join("toshi-agent").join("code-search"));
    }
    absolute(home).map(|home| {
        PathBuf::from(home)
            .join(".cache")
            .join("toshi-agent")
            .join("code-search")
    })
}

/// The regular file `name` in `dir`, opened without following a link, and its bytes, at most [`MAX_BLOB_BYTES`].
fn read_capped(dir: &OwnedFd, name: &str) -> Option<(File, Vec<u8>)> {
    let file = File::from(open_at(dir.as_raw_fd(), OsStr::new(name), OPEN_FILE).ok()?);
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_BLOB_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_BLOB_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_BLOB_BYTES).then_some((file, bytes))
}

/// `bytes` written to `name` in `dir` by rename from a fresh private file in `dir`, capped at [`MAX_BLOB_BYTES`].
fn write_atomic(dir: &OwnedFd, name: &CStr, bytes: &[u8]) -> Option<()> {
    write_atomic_capped(dir, name, bytes, MAX_BLOB_BYTES)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::workspace::code_search::{AstLang, WorkspaceCodeSearch};
    use crate::workspace::parse_cache::content_hash_hex;

    use super::*;
    use crate::disk::DiskFs;

    const LIB: &str = "pub fn cached_needle() -> u32 { helper_needle() }\n";
    const UTIL: &str = "pub fn helper_needle() -> u32 { 7 }\n";

    /// One case's folder under the temp folder, removed when the case ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Scratch {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "toshi-agent-parse-cache-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("a temporary folder");
            Scratch(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A workspace of two Rust files.
    fn workspace() -> (Scratch, String) {
        let ws = Scratch::new();
        fs::create_dir_all(ws.0.join("src")).expect("a source folder");
        fs::write(ws.0.join("src/lib.rs"), LIB).expect("a source file");
        fs::write(ws.0.join("src/util.rs"), UTIL).expect("a source file");
        let root = ws.0.to_string_lossy().into_owned();
        (ws, root)
    }

    /// `root` indexed afresh over a fresh store in `cache`: the index and its `(hits, misses)`.
    fn indexed(root: &str, cache: &Path) -> (WorkspaceCodeSearch, (usize, usize)) {
        let store: Arc<dyn ParseBlobStore> = Arc::new(DiskParseBlobStore::new(cache.to_path_buf()));
        let mut search = WorkspaceCodeSearch::new(root)
            .expect("an index")
            .with_parse_cache(store);
        let stats = search
            .index_workspace(&DiskFs::new(root).expect("the root"), None)
            .expect("the walk");
        (search, (stats.cache_hits, stats.cache_misses))
    }

    fn key_of(text: &str) -> BlobKey {
        BlobKey::new(AstLang::Rust, content_hash_hex(text.as_bytes()))
    }

    fn key_for(path: &str, text: &str) -> BlobKey {
        BlobKey::for_path(path, AstLang::Rust, content_hash_hex(text.as_bytes()))
    }

    fn legacy_blob_path(cache: &Path, key: &BlobKey) -> PathBuf {
        cache
            .join("blobs")
            .join(key.shard().expect("a shard"))
            .join(key.disk_filename().expect("a name"))
    }

    fn loose_blob_count(cache: &Path) -> usize {
        let Ok(shards) = fs::read_dir(cache.join("blobs")) else {
            return 0;
        };
        shards
            .flatten()
            .filter_map(|shard| fs::read_dir(shard.path()).ok())
            .map(Iterator::count)
            .sum()
    }

    fn pack_paths(cache: &Path) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(cache.join(pack::PACKS_DIR)) else {
            return Vec::new();
        };
        let mut out: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(pack::is_pack_filename)
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn parses_and_the_manifest_outlive_the_index_that_made_them() {
        let (_ws, root) = workspace();
        let cache = Scratch::new();
        let (first, stats) = indexed(&root, &cache.0);
        assert_eq!(stats, (0, 2), "a cold cache parses every file");
        assert_eq!(
            pack_paths(&cache.0).len(),
            1,
            "walk flushes into one .tshcas pack"
        );
        assert_eq!(
            loose_blob_count(&cache.0),
            0,
            "zero loose .json blob files written"
        );
        let store = DiskParseBlobStore::new(cache.0.clone());
        let id = content_hash_hex(first.workspace_root().as_bytes());
        let manifest = store.load_manifest(&id).expect("the manifest was saved");
        assert!(manifest.verify_root_hash());
        assert_eq!(manifest.files.len(), 2);
        assert_eq!(Some(&manifest), first.last_manifest());
        let (second, stats) = indexed(&root, &cache.0);
        assert_eq!(
            stats,
            (2, 0),
            "a fresh index over the same folder parses nothing"
        );
        let hits = first.search("helper_needle", 10);
        assert!(!hits.is_empty());
        assert_eq!(hits, second.search("helper_needle", 10));
    }

    #[test]
    fn round_trip_550_blobs_into_single_pack_and_read_from_fresh_instance_via_pread() {
        let (_ws, root) = workspace();
        let seed_cache = Scratch::new();
        indexed(&root, &seed_cache.0);
        let template = DiskParseBlobStore::new(seed_cache.0.clone())
            .get_blob(&key_for("src/lib.rs", LIB))
            .expect("seed parsed analysis");
        assert!(
            !template.symbols.is_empty(),
            "seed analysis has real symbols"
        );
        let cache = Scratch::new();
        let writer = DiskParseBlobStore::new(cache.0.clone());
        let mut pairs = Vec::with_capacity(550);
        for i in 0..550 {
            let src = format!("pub fn packed_fn_{i:04}() -> usize {{ {i} }}\n");
            let key = key_of(&src);
            let mut analysis = template.clone();
            analysis.symbols[0].def.name = format!("packed_fn_{i:04}");
            analysis.symbols[0].def.start_line = i + 1;
            writer.put_blob(&key, &analysis);
            pairs.push((key, analysis));
        }
        let ws_id = content_hash_hex(b"/workspace/550-blobs");
        writer.save_manifest(&ws_id, &MerkleManifest::from_entries(Vec::new()));
        assert_eq!(
            pack_paths(&cache.0).len(),
            1,
            "550 blobs flush into exactly one .tshcas pack"
        );
        assert_eq!(
            loose_blob_count(&cache.0),
            0,
            "zero loose .json blob files on disk"
        );
        let fresh = DiskParseBlobStore::with_limits(
            cache.0.clone(),
            DEFAULT_MAX_PACKS,
            DEFAULT_MAX_TOTAL_BYTES,
        );
        for (key, expected) in &pairs {
            assert_eq!(
                fresh.get_blob(key).as_ref(),
                Some(expected),
                "100% cache hit via pread"
            );
        }
        fresh.clear_memory();
        assert_eq!(
            fresh.get_blob(&pairs[0].0).as_ref(),
            Some(&pairs[0].1),
            "reloads cleanly after clear_memory"
        );
    }

    #[test]
    fn cross_instance_visibility_loads_newly_published_packs_lazily() {
        let cache = Scratch::new();
        let instance_a = DiskParseBlobStore::new(cache.0.clone());
        let instance_b = DiskParseBlobStore::new(cache.0.clone());
        let k1 = key_of("fn cross_one() {}\n");
        let k2 = key_of("fn cross_two() {}\n");
        assert!(instance_b.get_blob(&k1).is_none());
        instance_a.put_blob(&k1, &AstFileAnalysis::default());
        instance_a.flush();
        assert!(
            instance_b.get_blob(&k1).is_some(),
            "instance B sees A's first pack"
        );
        // Publish a second pack while B already has packs loaded and dir_sig cached.
        instance_a.put_blob(&k2, &AstFileAnalysis::default());
        instance_a.flush();
        assert!(
            instance_b.get_blob(&k2).is_some(),
            "instance B lazily refreshes and sees A's second pack"
        );
    }

    #[test]
    fn missing_legacy_directory_is_probed_only_once_per_store() {
        let cache = Scratch::new();
        let store = DiskParseBlobStore::new(cache.0.clone());
        let key = key_of(LIB);
        assert_eq!(store.legacy_blobs.load(Ordering::Relaxed), UNKNOWN);
        assert!(store.get_blob(&key).is_none());
        assert_eq!(store.legacy_blobs.load(Ordering::Relaxed), ABSENT);

        let path = legacy_blob_path(&cache.0, &key);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let blob = ParsedFileBlob {
            schema_version: PARSE_SCHEMA_VERSION,
            analysis: AstFileAnalysis::default(),
        };
        fs::write(path, serde_json::to_vec(&blob).unwrap()).unwrap();
        assert!(store.get_blob(&key).is_none(), "a negative probe is sticky");
        let fresh = DiskParseBlobStore::new(cache.0.clone());
        assert_eq!(fresh.get_blob(&key), Some(blob.analysis));
        assert_eq!(fresh.legacy_blobs.load(Ordering::Relaxed), PRESENT);
    }

    #[test]
    fn corrupt_pack_and_legacy_loose_blobs_behave_safely() {
        let (_ws, root) = workspace();
        let cache = Scratch::new();
        let (lib, util) = (key_for("src/lib.rs", LIB), key_for("src/util.rs", UTIL));
        // 1. Legacy loose blob fallback works for valid files, misses for corrupt/foreign ones.
        let valid_blob = ParsedFileBlob {
            schema_version: PARSE_SCHEMA_VERSION,
            analysis: AstFileAnalysis::default(),
        };
        let foreign_blob = ParsedFileBlob {
            schema_version: PARSE_SCHEMA_VERSION + 1,
            analysis: AstFileAnalysis::default(),
        };
        let lib_legacy = legacy_blob_path(&cache.0, &lib);
        let util_legacy = legacy_blob_path(&cache.0, &util);
        fs::create_dir_all(lib_legacy.parent().unwrap()).unwrap();
        fs::create_dir_all(util_legacy.parent().unwrap()).unwrap();
        fs::write(&lib_legacy, serde_json::to_vec(&valid_blob).unwrap()).unwrap();
        fs::write(&util_legacy, serde_json::to_vec(&foreign_blob).unwrap()).unwrap();
        let store = DiskParseBlobStore::new(cache.0.clone());
        assert!(
            store.get_blob(&lib).is_some(),
            "valid legacy loose blob still reads"
        );
        assert!(
            store.get_blob(&util).is_none(),
            "foreign legacy loose blob misses"
        );
        fs::write(&lib_legacy, "{not valid json").unwrap();
        assert!(
            store.get_blob(&lib).is_none(),
            "corrupt legacy loose blob misses"
        );
        // 2. Corrupt .tshcas pack is ignored as miss and fresh indexing writes a clean pack.
        fs::create_dir_all(cache.0.join(pack::PACKS_DIR)).unwrap();
        fs::write(
            cache
                .0
                .join(pack::PACKS_DIR)
                .join("pack-0000000000000001-1-0.tshcas"),
            b"corrupt!",
        )
        .unwrap();
        let (search, stats) = indexed(&root, &cache.0);
        assert_eq!(stats, (0, 2));
        assert!(!search.search("cached_needle", 10).is_empty());
        assert_eq!(indexed(&root, &cache.0).1, (2, 0));
    }

    #[test]
    fn no_link_is_followed_into_or_out_of_the_cache() {
        let (_ws, root) = workspace();
        let (cache, outside) = (Scratch::new(), Scratch::new());
        let (search, _) = indexed(&root, &cache.0);
        let store = DiskParseBlobStore::new(cache.0.clone());
        let analysis = store
            .get_blob(&key_for("src/lib.rs", LIB))
            .expect("a stored parse");
        // 1. A symlinked .tshcas pack file is never read.
        let pack_file = pack_paths(&cache.0).into_iter().next().expect("one pack");
        let decoy_pack = outside.0.join("decoy.tshcas");
        fs::rename(&pack_file, &decoy_pack).expect("move pack out");
        std::os::unix::fs::symlink(&decoy_pack, &pack_file).expect("symlink pack");
        let fresh = DiskParseBlobStore::new(cache.0.clone());
        assert!(
            fresh.get_blob(&key_for("src/lib.rs", LIB)).is_none(),
            "symlinked pack is never read"
        );
        // 2. A manifest that is a link to a valid manifest elsewhere.
        let id = content_hash_hex(search.workspace_root().as_bytes());
        let manifest_path = cache.0.join("manifests").join(format!("{id}.json"));
        let decoy_manifest = outside.0.join("manifest.json");
        fs::rename(&manifest_path, &decoy_manifest).expect("the manifest moves out");
        let manifest_bytes = fs::read(&decoy_manifest).expect("the decoy");
        std::os::unix::fs::symlink(&decoy_manifest, &manifest_path).expect("a manifest link");
        assert!(
            store.load_manifest(&id).is_none(),
            "a linked manifest is never read"
        );
        store.save_manifest(&id, &MerkleManifest::from_entries(Vec::new()));
        assert!(
            fs::symlink_metadata(&manifest_path)
                .expect("still there")
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read(&decoy_manifest).expect("the decoy"),
            manifest_bytes
        );
        // 3. A symlinked packs folder is never read from or written into.
        let linked_packs_root = Scratch::new();
        let away = outside.0.join("packs_away");
        fs::create_dir_all(&away).unwrap();
        fs::copy(&decoy_pack, away.join("pack-0000000000000001-1-0.tshcas")).unwrap();
        std::os::unix::fs::symlink(&away, linked_packs_root.0.join(pack::PACKS_DIR)).unwrap();
        let linked_packs_store = DiskParseBlobStore::new(linked_packs_root.0.clone());
        assert!(
            linked_packs_store
                .get_blob(&key_for("src/lib.rs", LIB))
                .is_none()
        );
        let before = fs::read_dir(&away).unwrap().count();
        linked_packs_store.put_blob(&key_of("fn no_escape() {}\n"), &analysis);
        linked_packs_store.flush();
        assert_eq!(
            fs::read_dir(&away).unwrap().count(),
            before,
            "nothing written through linked packs/"
        );
        // 4. A root that is itself a link.
        let linked_root = outside.0.join("root");
        std::os::unix::fs::symlink(&cache.0, &linked_root).expect("a root link");
        let through = DiskParseBlobStore::new(linked_root);
        let other = key_of("fn other() {}\n");
        assert!(through.get_blob(&other).is_none() && through.load_manifest(&id).is_none());
        through.put_blob(&other, &analysis);
        through.flush();
        assert!(
            fresh.get_blob(&other).is_none(),
            "nothing is written through a linked root"
        );
    }

    #[test]
    fn a_key_or_workspace_id_that_names_a_path_is_refused() {
        let base = Scratch::new();
        let cache = base.0.join("cache");
        let store = DiskParseBlobStore::new(cache.clone());
        let analysis = AstFileAnalysis::default();
        let valid = content_hash_hex(b"x");
        let manifest = MerkleManifest::from_entries(Vec::new());
        fs::write(
            base.0.join("escape.json"),
            serde_json::to_vec(&manifest).expect("json"),
        )
        .expect("a decoy");
        for hash in [
            "../etc/passwd".to_owned(),
            format!("../{}", &valid[3..]),
            valid.to_uppercase(),
            String::new(),
        ] {
            let key = BlobKey::new(AstLang::Rust, hash);
            store.put_blob(&key, &analysis);
            assert!(store.get_blob(&key).is_none());
        }
        let stale = BlobKey {
            parser_version: PARSE_SCHEMA_VERSION + 1,
            ..BlobKey::new(AstLang::Rust, valid.clone())
        };
        store.put_blob(&stale, &analysis);
        assert!(store.get_blob(&stale).is_none());
        store.flush();
        let ids = [
            "../escape".to_owned(),
            "a/b".to_owned(),
            "..".to_owned(),
            valid.to_uppercase(),
            format!("{}/x", &valid[..62]),
        ];
        for id in &ids {
            store.save_manifest(id, &manifest);
            assert!(store.load_manifest(id).is_none(), "{id}");
        }
        assert!(pack_paths(&cache).is_empty());
        assert!(!cache.join("manifests").exists(), "no manifest was written");
        let names: Vec<_> = fs::read_dir(&base.0)
            .expect("a listing")
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(
            names
                .iter()
                .all(|name| name == "cache" || name == "escape.json"),
            "{names:?}"
        );
        store.save_manifest(&valid, &manifest);
        assert_eq!(
            store.load_manifest(&valid),
            Some(manifest),
            "a valid id still works"
        );
    }

    #[test]
    fn the_default_folder_comes_from_an_absolute_xdg_cache_home_or_home() {
        let some = |v: &str| Some(OsString::from(v));
        let home = Some(PathBuf::from("/h/.cache/toshi-agent/code-search"));
        assert_eq!(
            cache_dir_from(some("/x"), some("/h")),
            Some(PathBuf::from("/x/toshi-agent/code-search"))
        );
        assert_eq!(cache_dir_from(some(""), some("/h")), home);
        assert_eq!(cache_dir_from(some("rel"), some("/h")), home);
        assert_eq!(cache_dir_from(None, some("rel")), None);
        assert_eq!(cache_dir_from(None, None), None);
    }

    #[test]
    fn fresh_home_without_dot_cache_stays_untouched_until_write_and_refuses_symlinks() {
        let home = Scratch::new();
        let real_home = fs::canonicalize(&home.0).unwrap();
        let store = DiskParseBlobStore::from_env_vars(None, Some(real_home.as_os_str().to_owned()))
            .expect("fresh home resolves store lazily");
        assert_eq!(
            store.root.path(),
            real_home.join(".cache/toshi-agent/code-search")
        );
        assert!(
            !real_home.join(".cache").exists(),
            "from_env must not create ~/.cache eagerly"
        );
        let k = key_of("fn lazy_cache_dir() {}\n");
        assert!(store.get_blob(&k).is_none());
        assert!(
            !real_home.join(".cache").exists(),
            "reads must not create ~/.cache"
        );
        // Dropping an unused store must also never touch ~/.cache.
        drop(
            DiskParseBlobStore::from_env_vars(None, Some(real_home.as_os_str().to_owned()))
                .unwrap(),
        );
        assert!(
            !real_home.join(".cache").exists(),
            "dropping unused store must not create ~/.cache"
        );
        store.put_blob(&k, &AstFileAnalysis::default());
        store.flush();
        let cache_dir = real_home.join(".cache/toshi-agent/code-search");
        let packs_dir = cache_dir.join(pack::PACKS_DIR);
        assert!(
            packs_dir.is_dir(),
            "first put_blob + flush creates cache dirs lazily"
        );
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&real_home.join(".cache")), 0o700);
        assert_eq!(mode(&cache_dir), 0o700);
        assert_eq!(mode(&packs_dir), 0o700);
        let packs = pack_paths(&cache_dir);
        assert_eq!(packs.len(), 1);
        assert_eq!(mode(&packs[0]), 0o600);
        assert!(store.get_blob(&k).is_some());
        assert!(DiskParseBlobStore::from_env_vars(None, Some(OsString::from("/"))).is_none());
        assert!(
            DiskParseBlobStore::from_env_vars(
                None,
                Some(real_home.join("missing").into_os_string())
            )
            .is_none()
        );
        let (linked_home, target) = (Scratch::new(), Scratch::new());
        let real_linked = fs::canonicalize(&linked_home.0).unwrap();
        std::os::unix::fs::symlink(&target.0, real_linked.join(".cache")).unwrap();
        assert!(
            DiskParseBlobStore::from_env_vars(None, Some(real_linked.as_os_str().to_owned()))
                .is_none()
        );
        let (symlink_base, symlink_target) = (Scratch::new(), Scratch::new());
        let home_link = fs::canonicalize(&symlink_base.0).unwrap().join("home_link");
        std::os::unix::fs::symlink(&symlink_target.0, &home_link).unwrap();
        assert!(
            DiskParseBlobStore::from_env_vars(None, Some(home_link.into_os_string())).is_none()
        );
        assert!(
            !symlink_target.0.join(".cache").exists(),
            "must never create .cache through symlinked HOME"
        );
    }
}
