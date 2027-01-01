//! Unit tests for cold-start Lazy-AST search.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use super::*;
use crate::code_search::{CodeSearchCache, PrewarmCoordinator};
use crate::pack::code_search::{CodeSearchServices, Failure, run_code_search_with_cancel};
use crate::pack::fs::test_fs::MemFs;
use crate::parse_cache::{BlobKey, InMemoryParseBlobStore, ParseBlobStore};

struct SpyPrewarmCoordinator {
    bg_calls: Mutex<Vec<(String, Option<ReadPolicy>)>>,
    waits: AtomicUsize,
}

impl SpyPrewarmCoordinator {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            bg_calls: Mutex::default(),
            waits: AtomicUsize::new(0),
        })
    }

    fn bg_calls(&self) -> Vec<(String, Option<ReadPolicy>)> {
        self.bg_calls.lock().unwrap().clone()
    }
}

impl PrewarmCoordinator for SpyPrewarmCoordinator {
    fn lookup_ready(
        &self,
        _canonical_root: &str,
        _policy: Option<&ReadPolicy>,
    ) -> Option<Arc<RwLock<WorkspaceCodeSearch>>> {
        None
    }

    fn wait_or_cancel_in_flight(
        &self,
        _canonical_root: &str,
        _policy: Option<&ReadPolicy>,
        _cancel: &dyn Fn() -> bool,
    ) -> Option<Arc<RwLock<WorkspaceCodeSearch>>> {
        self.waits.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn start_background_prewarm(&self, canonical_root: &str, policy: Option<&ReadPolicy>) {
        self.bg_calls
            .lock()
            .unwrap()
            .push((canonical_root.to_owned(), policy.cloned()));
    }
}

struct CountingParseStore {
    inner: InMemoryParseBlobStore,
    parsed_blobs: AtomicUsize,
}

impl CountingParseStore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryParseBlobStore::new(),
            parsed_blobs: AtomicUsize::new(0),
        })
    }

    fn parsed_count(&self) -> usize {
        self.parsed_blobs.load(Ordering::Relaxed)
    }
}

impl ParseBlobStore for CountingParseStore {
    fn get_blob(&self, key: &BlobKey) -> Option<crate::code_search::AstFileAnalysis> {
        self.inner.get_blob(key)
    }

    fn put_blob(&self, key: &BlobKey, analysis: &crate::code_search::AstFileAnalysis) {
        self.parsed_blobs.fetch_add(1, Ordering::Relaxed);
        self.inner.put_blob(key, analysis);
    }

    fn load_manifest(&self, workspace_id: &str) -> Option<crate::parse_cache::MerkleManifest> {
        self.inner.load_manifest(workspace_id)
    }

    fn save_manifest(&self, workspace_id: &str, manifest: &crate::parse_cache::MerkleManifest) {
        self.inner.save_manifest(workspace_id, manifest);
    }
}

fn sample_repo(extra_noise: usize) -> MemFs {
    let mut files: Vec<(String, String)> = vec![
        (
            "/w/src/auth.rs".into(),
            "pub fn verify_session_token(raw: &str) -> bool {\n    !raw.is_empty()\n}\n".into(),
        ),
        (
            "/w/src/router.rs".into(),
            "pub fn dispatch_http_route(path: &str) -> usize {\n    path.len()\n}\n".into(),
        ),
        (
            "/w/src/metrics.rs".into(),
            "pub fn record_latency_sample_42(ms: u64) -> u64 {\n    ms\n}\n".into(),
        ),
    ];
    for i in 0..extra_noise {
        files.push((
            format!("/w/src/noise_{i:02}.rs"),
            format!("pub fn unrelated_helper_{i:02}(v: usize) -> usize {{ v + {i} }}\n"),
        ));
    }
    MemFs::from_owned(&files)
}

#[test]
fn cold_auto_and_search_parse_only_matching_files_and_never_claim_complete_caller_check() {
    let _guard = LazyMinFilesGuard::set(4);
    let fs = sample_repo(12);
    for mode in [None, Some("search".to_owned())] {
        let parse_store = CountingParseStore::new();
        let coord = SpyPrewarmCoordinator::new();
        let cache = CodeSearchCache::default()
            .with_parse_cache(Arc::clone(&parse_store) as Arc<dyn ParseBlobStore>)
            .with_prewarm_coordinator(Arc::clone(&coord) as Arc<dyn PrewarmCoordinator>);
        let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
        let policy = ReadPolicy::default();
        let args = CodeSearchArgs {
            query: "verify_session_token".into(),
            mode: mode.clone(),
            ..Default::default()
        };
        let out = run_code_search_with_cancel(
            CodeSearchServices::indexes(&search, &cache),
            &args,
            &fs,
            "s1",
            Some(&policy),
            Some("/w"),
            &|| false,
        )
        .expect("lazy search succeeds");

        assert!(out.text.contains("src/auth.rs"), "{mode:?}: {}", out.text);
        assert!(
            out.text.contains("verify_session_token"),
            "{mode:?}: {}",
            out.text
        );
        assert!(
            !out.text.contains("caller_check: complete"),
            "partial lazy subset must never emit caller_check: complete: {}",
            out.text
        );
        assert_eq!(
            parse_store.parsed_count(),
            1,
            "only the 1 matching file should be AST-parsed out of 15 ({mode:?})"
        );
        assert_eq!(
            coord.waits.load(Ordering::Relaxed),
            0,
            "lazy search must not block on wait_or_cancel_in_flight"
        );
        assert!(
            !search.read().unwrap().is_workspace_indexed(),
            "lazy ephemeral index must not mark full workspace indexed"
        );
    }
}

#[test]
fn background_prewarm_starts_only_when_policy_is_present() {
    let _guard = LazyMinFilesGuard::set(4);
    let fs = sample_repo(6);
    let args = CodeSearchArgs {
        query: "verify_session_token".into(),
        ..Default::default()
    };

    // policy = None -> must NOT start background prewarm.
    let coord_none = SpyPrewarmCoordinator::new();
    let cache_none = CodeSearchCache::default()
        .with_prewarm_coordinator(Arc::clone(&coord_none) as Arc<dyn PrewarmCoordinator>);
    let search_none = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search_none, &cache_none),
        &args,
        &fs,
        "s1",
        None,
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(out.text.contains("src/auth.rs"), "{}", out.text);
    assert!(
        coord_none.bg_calls().is_empty(),
        "background prewarm must not fire without a policy"
    );

    // policy = Some(...) -> MUST trigger background prewarm asynchronously.
    let coord_some = SpyPrewarmCoordinator::new();
    let cache_some = CodeSearchCache::default()
        .with_prewarm_coordinator(Arc::clone(&coord_some) as Arc<dyn PrewarmCoordinator>);
    let search_some = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let policy = ReadPolicy {
        read_denies: vec!["/w/secrets/**".into()],
        ..Default::default()
    };
    let out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search_some, &cache_some),
        &args,
        &fs,
        "s1",
        Some(&policy),
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(out.text.contains("src/auth.rs"), "{}", out.text);
    assert_eq!(coord_some.bg_calls(), vec![("/w".to_owned(), Some(policy))]);
}

#[test]
fn denied_secret_policy_and_gitignored_files_are_never_read_or_leaked() {
    let _guard = LazyMinFilesGuard::set(4);
    let mut files: Vec<(String, String)> = vec![
        ("/w/.gitignore".into(), "ignored/**\n*.gen.rs\n".into()),
        (
            "/w/src/public.rs".into(),
            "pub fn secret_probe_target() -> usize { 1 }\n".into(),
        ),
        ("/w/.env".into(), "secret_probe_target=HUNTER2_ENV\n".into()),
        (
            "/w/private/hidden.rs".into(),
            "pub fn secret_probe_target() { /* HUNTER2_POLICY */ }\n".into(),
        ),
        (
            "/w/ignored/skip.rs".into(),
            "pub fn secret_probe_target() { /* HUNTER2_IGNORE */ }\n".into(),
        ),
        (
            "/w/src/out.gen.rs".into(),
            "pub fn secret_probe_target() { /* HUNTER2_GEN */ }\n".into(),
        ),
    ];
    for i in 0..6 {
        files.push((
            format!("/w/src/pad_{i}.rs"),
            format!("pub fn pad_{i}() {{}}\n"),
        ));
    }
    let fs = MemFs::from_owned(&files).with_links(&[("/w/src/link.rs", "/outside/escape.rs")]);
    fs.put(
        "/w/src/link.rs",
        "pub fn secret_probe_target() { /* HUNTER2_LINK */ }\n",
    );
    let policy = ReadPolicy {
        read_denies: vec!["/w/private/**".into()],
        ..Default::default()
    };
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let cache = CodeSearchCache::default();
    let args = CodeSearchArgs {
        query: "secret_probe_target".into(),
        ..Default::default()
    };
    let out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, &cache),
        &args,
        &fs,
        "s1",
        Some(&policy),
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(out.text.contains("src/public.rs"), "{}", out.text);
    for forbidden in [
        ".env",
        "HUNTER2_ENV",
        "private/hidden.rs",
        "HUNTER2_POLICY",
        "ignored/skip.rs",
        "HUNTER2_IGNORE",
        "out.gen.rs",
        "HUNTER2_GEN",
        "src/link.rs",
        "HUNTER2_LINK",
    ] {
        assert!(
            !out.text.contains(forbidden),
            "leaked {forbidden}: {}",
            out.text
        );
    }
    for untouched in [
        "/w/.env",
        "/w/private/hidden.rs",
        "/w/ignored/skip.rs",
        "/w/src/out.gen.rs",
    ] {
        assert!(
            !fs.touched(untouched),
            "must never touch {untouched}: {:?}",
            fs.calls()
        );
    }
}

#[test]
fn regex_multi_token_glob_and_max_bytes_work_in_lazy_mode() {
    let _guard = LazyMinFilesGuard::set(4);
    let mut files: Vec<(String, String)> = vec![
        (
            "/w/src/alpha.rs".into(),
            "pub fn record_latency_sample_42(ms: u64) -> u64 {\n    // multi token latency sample\n    ms + 42\n}\n".into(),
        ),
        (
            "/w/src/beta.rs".into(),
            "pub fn record_latency_other(ms: u64) -> u64 {\n    ms\n}\n".into(),
        ),
        (
            "/w/docs/guide.md".into(),
            "# record_latency_sample_42 guide\nmulti token latency sample\n".into(),
        ),
    ];
    for i in 0..6 {
        files.push((
            format!("/w/src/filler_{i}.rs"),
            format!("pub fn filler_{i}() {{}}\n"),
        ));
    }
    let fs = MemFs::from_owned(&files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let cache = CodeSearchCache::default();

    // Regex-like query selects the regex-matching file first.
    let regex_args = CodeSearchArgs {
        query: "record_latency_sample_[0-9]+".into(),
        ..Default::default()
    };
    let regex_out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, &cache),
        &regex_args,
        &fs,
        "s1",
        None,
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(
        regex_out.text.contains("src/alpha.rs"),
        "{}",
        regex_out.text
    );

    // Multi-token + glob filtering excludes docs/guide.md.
    let glob_args = CodeSearchArgs {
        query: "latency sample 42".into(),
        glob: Some(super::super::GlobFilter::One("src/**/*.rs".into())),
        ..Default::default()
    };
    let glob_out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, &cache),
        &glob_args,
        &fs,
        "s1",
        None,
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(glob_out.text.contains("src/alpha.rs"), "{}", glob_out.text);
    assert!(
        !glob_out.text.contains("docs/guide.md"),
        "{}",
        glob_out.text
    );

    // max_bytes cap is strictly enforced.
    let cap_args = CodeSearchArgs {
        query: "record_latency_sample_42".into(),
        max_bytes: Some(256),
        ..Default::default()
    };
    let cap_out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, &cache),
        &cap_args,
        &fs,
        "s1",
        None,
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(
        cap_out.text.len() <= 256,
        "len={} > 256: {}",
        cap_out.text.len(),
        cap_out.text
    );
}

#[test]
fn cancellation_mid_walk_aborts_cleanly_without_background_prewarm() {
    let _guard = LazyMinFilesGuard::set(4);
    struct CancelOnReadBatch {
        inner: MemFs,
        cancelled: AtomicBool,
    }
    impl Fs for CancelOnReadBatch {
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            self.inner.stat(path)
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            self.inner.read(path)
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            self.cancelled.store(true, Ordering::SeqCst);
            self.inner.read_batch(paths)
        }
        fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
            self.inner.list(path)
        }
        fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(path, bytes, if_digest)
        }
        fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(path, if_digest)
        }
    }

    let fs = CancelOnReadBatch {
        inner: sample_repo(8),
        cancelled: AtomicBool::new(false),
    };
    let coord = SpyPrewarmCoordinator::new();
    let cache = CodeSearchCache::default()
        .with_prewarm_coordinator(Arc::clone(&coord) as Arc<dyn PrewarmCoordinator>);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let policy = ReadPolicy::default();
    let args = CodeSearchArgs {
        query: "verify_session_token".into(),
        ..Default::default()
    };
    let outcome = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, &cache),
        &args,
        &fs,
        "s1",
        Some(&policy),
        Some("/w"),
        &|| fs.cancelled.load(Ordering::SeqCst),
    );
    assert_eq!(outcome, Err(Failure::Host(FsError::cancelled())));
    assert!(
        coord.bg_calls().is_empty(),
        "cancelled search must not trigger background prewarm"
    );
}

#[test]
fn below_threshold_falls_through_to_normal_full_indexing_without_double_listing() {
    let _guard = LazyMinFilesGuard::set(10);
    let fs = sample_repo(2); // 5 files total < 10
    let coord = SpyPrewarmCoordinator::new();
    let cache = CodeSearchCache::default()
        .with_prewarm_coordinator(Arc::clone(&coord) as Arc<dyn PrewarmCoordinator>);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let args = CodeSearchArgs {
        query: "verify_session_token".into(),
        ..Default::default()
    };
    let out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, &cache),
        &args,
        &fs,
        "s1",
        None,
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(out.text.contains("src/auth.rs"), "{}", out.text);
    assert!(
        search.read().unwrap().is_workspace_indexed(),
        "below threshold must fall through and populate full workspace index"
    );
    assert_eq!(
        fs.count("list /w"),
        1,
        "fallback walk must reuse cached directory listing"
    );
    assert!(coord.bg_calls().is_empty());
}

#[test]
fn lazy_search_honors_active_index_max_file_bytes() {
    let _guard = LazyMinFilesGuard::set(4);
    let mut files: Vec<(String, String)> = vec![
        (
            "/w/src/small.rs".into(),
            "pub fn max_bytes_needle() -> usize { 1 }\n".into(),
        ),
        (
            "/w/src/oversized.rs".into(),
            format!(
                "pub fn max_bytes_needle() -> usize {{ /* {} */ 2 }}\n",
                "x".repeat(200)
            ),
        ),
    ];
    for i in 0..5 {
        files.push((
            format!("/w/src/pad_{i}.rs"),
            format!("pub fn pad_{i}() {{}}\n"),
        ));
    }
    let fs = MemFs::from_owned(&files);
    let search = RwLock::new(WorkspaceCodeSearch::with_max_file_bytes("/w", 128).unwrap());
    let cache = CodeSearchCache::default();
    let args = CodeSearchArgs {
        query: "max_bytes_needle".into(),
        ..Default::default()
    };
    let out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, &cache),
        &args,
        &fs,
        "s1",
        None,
        Some("/w"),
        &|| false,
    )
    .unwrap();
    assert!(out.text.contains("src/small.rs"), "{}", out.text);
    assert!(
        !out.text.contains("src/oversized.rs"),
        "oversized file exceeding active max_file_bytes must be skipped: {}",
        out.text
    );
}

#[test]
fn lazy_search_uses_scan_raw_batch_skips_binary_and_matches_path_only_hits() {
    let _guard = LazyMinFilesGuard::set(4);

    struct SpyScanFs {
        inner: MemFs,
        scan_calls: AtomicUsize,
        read_batch_calls: AtomicUsize,
        returned_files: AtomicUsize,
    }

    impl Fs for SpyScanFs {
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            self.inner.stat(path)
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            self.inner.read(path)
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            self.read_batch_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.read_batch(paths)
        }
        fn scan_raw_batch(
            &self,
            paths: &[&str],
            max_bytes: usize,
            predicate: &(dyn Fn(usize, &[u8]) -> bool + Sync),
        ) -> Vec<Result<Option<Vec<u8>>, FsError>> {
            self.scan_calls.fetch_add(1, Ordering::Relaxed);
            paths
                .iter()
                .enumerate()
                .map(|(idx, &path)| {
                    let contents = self.inner.read(path)?;
                    if contents.bytes.len() > max_bytes {
                        return Ok(None);
                    }
                    if predicate(idx, &contents.bytes) {
                        self.returned_files.fetch_add(1, Ordering::Relaxed);
                        Ok(Some(contents.bytes))
                    } else {
                        Ok(None)
                    }
                })
                .collect()
        }
        fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
            self.inner.list(path)
        }
        fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(path, bytes, if_digest)
        }
        fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(path, if_digest)
        }
    }

    let inner = sample_repo(10);
    // File whose path matches the query even though its body does not contain the identifier.
    inner.put("/w/src/quartz_beacon.rs", "pub fn unrelated_body() {}\n");
    // Binary file containing a NUL byte plus the query text must be skipped by the raw predicate.
    inner.insert("/w/src/binary_blob.rs", b"quartz_beacon\0binary_payload");

    let fs = SpyScanFs {
        inner,
        scan_calls: AtomicUsize::new(0),
        read_batch_calls: AtomicUsize::new(0),
        returned_files: AtomicUsize::new(0),
    };
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let cache = CodeSearchCache::default();
    let args = CodeSearchArgs {
        query: "quartz_beacon".into(),
        ..Default::default()
    };
    let out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&search, &cache),
        &args,
        &fs,
        "s1",
        None,
        Some("/w"),
        &|| false,
    )
    .expect("lazy scan succeeds");

    assert_eq!(
        fs.scan_calls.load(Ordering::Relaxed),
        1,
        "whole candidate set (< 1024) should run in one scan_raw_batch wave"
    );
    assert_eq!(
        fs.read_batch_calls.load(Ordering::Relaxed),
        0,
        "lazy prefilter must not fall back to read_batch"
    );
    assert_eq!(
        fs.returned_files.load(Ordering::Relaxed),
        1,
        "only the non-binary matching file should be materialized"
    );
    assert!(out.text.contains("src/quartz_beacon.rs"), "{}", out.text);
    assert!(!out.text.contains("binary_blob.rs"), "{}", out.text);

    // Compare against a warm full index to verify identical file selection.
    let warm_fs = sample_repo(10);
    warm_fs.put("/w/src/quartz_beacon.rs", "pub fn unrelated_body() {}\n");
    warm_fs.insert("/w/src/binary_blob.rs", b"quartz_beacon\0binary_payload");
    let warm = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    warm.write()
        .unwrap()
        .index_workspace(&warm_fs, None)
        .unwrap();
    let warm_out = run_code_search_with_cancel(
        CodeSearchServices::indexes(&warm, &CodeSearchCache::default()),
        &args,
        &warm_fs,
        "s1",
        None,
        Some("/w"),
        &|| false,
    )
    .expect("warm search succeeds");
    assert!(warm_out.text.contains("src/quartz_beacon.rs"));
    assert_eq!(out.blocks.len(), warm_out.blocks.len());
}

#[test]
fn cancellable_fs_scan_raw_batch_preserves_indices_and_stops_when_cancelled() {
    use crate::pack::code_search::CancellableFs;

    let mut files: Vec<(String, String)> = Vec::with_capacity(1100);
    for i in 0..1100 {
        files.push((format!("/w/f{i:04}.rs"), format!("fn item_{i:04}() {{}}\n")));
    }
    let mem = MemFs::from_owned(&files);
    let refs: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();

    // Multi-chunk scan (> 1024) maps chunk-local indices back to exact global indices.
    let cancelled = AtomicBool::new(false);
    let is_cancelled = || cancelled.load(Ordering::SeqCst);
    let wrapped = CancellableFs::new(&mem, &is_cancelled);
    let results = wrapped.scan_raw_batch(&refs, 1024, &|idx, bytes| {
        assert!(
            bytes.starts_with(format!("fn item_{idx:04}").as_bytes()),
            "global index mismatch at {idx}"
        );
        idx == 5 || idx == 1050
    });
    assert_eq!(results.len(), 1100);
    assert!(results[5].as_ref().unwrap().is_some());
    assert!(results[1050].as_ref().unwrap().is_some());
    assert!(results[0].as_ref().unwrap().is_none());
    assert!(results[1099].as_ref().unwrap().is_none());

    // Cancelling before scanning short-circuits immediately with Cancelled errors.
    cancelled.store(true, Ordering::SeqCst);
    let aborted = wrapped.scan_raw_batch(&refs[..4], 1024, &|_, _| true);
    assert_eq!(aborted.len(), 4);
    assert!(
        aborted
            .iter()
            .all(|res| matches!(res, Err(err) if err.kind == FsErrorKind::Cancelled))
    );
}

#[test]
fn cold_discovery_cache_reuses_candidates_and_invalidates_on_policy_clear_and_ttl() {
    struct ListCountingFs {
        inner: MemFs,
        list_calls: std::sync::atomic::AtomicUsize,
    }

    impl Fs for ListCountingFs {
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            self.inner.stat(path)
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            self.inner.read(path)
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            self.inner.read_batch(paths)
        }
        fn scan_raw_batch(
            &self,
            paths: &[&str],
            max_bytes: usize,
            predicate: &(dyn Fn(usize, &[u8]) -> bool + Sync),
        ) -> Vec<Result<Option<Vec<u8>>, FsError>> {
            self.inner.scan_raw_batch(paths, max_bytes, predicate)
        }
        fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
            self.inner.stat_batch(paths)
        }
        fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
            self.list_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.list(path)
        }
        fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
            self.list_calls.fetch_add(paths.len(), Ordering::Relaxed);
            self.inner.list_batch(paths)
        }
        fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
            self.inner.verify_digests(checks)
        }
        fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(path, bytes, if_digest)
        }
        fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(path, if_digest)
        }
    }

    let _guard = LazyMinFilesGuard::set(4);
    let fs = ListCountingFs {
        inner: sample_repo(12),
        list_calls: std::sync::atomic::AtomicUsize::new(0),
    };
    let cache = CodeSearchCache::default();
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let policy = ReadPolicy::default();

    let run = |query: &str, pol: &ReadPolicy| {
        let args = CodeSearchArgs {
            query: query.into(),
            mode: Some("search".into()),
            ..Default::default()
        };
        run_code_search_with_cancel(
            CodeSearchServices::indexes(&search, &cache),
            &args,
            &fs,
            "s1",
            Some(pol),
            Some("/w"),
            &|| false,
        )
        .expect("lazy query succeeds")
        .text
    };

    // Query 1 discovers directories and populates the cold-discovery cache.
    assert!(run("verify_session_token", &policy).contains("auth.rs"));
    let after_q1 = fs.list_calls.load(Ordering::Relaxed);
    assert!(after_q1 > 0);
    assert_eq!(cache.cold_discovery_len(), 1);

    // Query 2 reuses the cached candidate list with zero additional list calls.
    assert!(run("dispatch_http_route", &policy).contains("router.rs"));
    assert_eq!(fs.list_calls.load(Ordering::Relaxed), after_q1);

    // A different policy misses the cache and re-discovers.
    let mut stricter = ReadPolicy::default();
    stricter.read_denies.push("/w/src/metrics.rs".into());
    assert!(!run("record_latency_sample_42", &stricter).contains("metrics.rs"));
    let after_policy = fs.list_calls.load(Ordering::Relaxed);
    assert!(after_policy > after_q1);
    assert_eq!(cache.cold_discovery_len(), 2);

    // Invalidating the root drops entries for /w so the next query re-discovers.
    cache.invalidate_cold_discovery("/w/");
    assert_eq!(cache.cold_discovery_len(), 0);
    assert!(run("verify_session_token", &policy).contains("auth.rs"));
    let after_inval = fs.list_calls.load(Ordering::Relaxed);
    assert!(after_inval > after_policy);

    // TTL expiration drops stale entries cleanly.
    cache.backdate_cold_discovery(std::time::Duration::from_secs(20));
    assert!(run("dispatch_http_route", &policy).contains("router.rs"));
    let after_ttl = fs.list_calls.load(Ordering::Relaxed);
    assert!(after_ttl > after_inval);

    // clear_cold_discovery empties the cache immediately.
    cache.clear_cold_discovery();
    assert_eq!(cache.cold_discovery_len(), 0);
}

#[test]
fn query_prefilter_ascii_fast_path_matches_case_insensitively_and_falls_back_for_unicode() {
    let prefilter = QueryPrefilter::compile("verify_session_token");
    assert_eq!(
        prefilter.matches_ascii_bytes(b"fn VERIFY_SESSION_TOKEN() {}"),
        Some(true)
    );
    assert_eq!(
        prefilter.matches_ascii_bytes(b"fn unrelated_helper() {}"),
        Some(false)
    );
    // Non-ASCII bytes return None so the caller falls back to full UTF-8 matching.
    assert_eq!(
        prefilter.matches_ascii_bytes("fn café() {}".as_bytes()),
        None
    );

    // Regex queries still work cleanly in the ASCII byte fast path.
    let re_prefilter = QueryPrefilter::compile(r"fns+alpha_[0-9]+");
    assert_eq!(re_prefilter.matches_ascii_bytes(b"pub fn alpha_42() {}"), Some(true));
    assert_eq!(re_prefilter.matches_ascii_bytes(b"pub fn beta() {}"), Some(false));

    // Simple regex without escapes/classes uses case-sensitive lowercase SIMD path identically.
    let simple_re = QueryPrefilter::compile("Alpha|Beta");
    assert!(simple_re.ascii_lower_regex.is_some());
    assert_eq!(simple_re.matches_ascii_bytes(b"fn call_ALPHA() {}"), Some(true));
    assert_eq!(simple_re.matches_ascii_bytes(b"fn call_beta() {}"), Some(true));
    assert_eq!(simple_re.matches_ascii_bytes(b"fn call_gamma() {}"), Some(false));
    assert_eq!(simple_re.matches_ascii_bytes("fn café_Alpha() {}".as_bytes()), None);
    assert!(simple_re.matches_text("fn café_Alpha() {}"));

    // Mixed-case ASCII and Unicode parity against UTF-8 matches_text.
    let mixed = QueryPrefilter::compile("VerifySessionToken");
    for sample in [
        "fn verify_session_token() {}",
        "fn VERIFY_SESSION_TOKEN() {}",
        "fn VerifySessionToken() {}",
        "fn unrelated() {}",
        "fn résumé_VerifySessionToken() {}",
        "fn résumé_only() {}",
    ] {
        let fast = mixed.matches_ascii_bytes(sample.as_bytes());
        let exact = mixed.matches_text(sample);
        if sample.is_ascii() {
            assert_eq!(fast, Some(exact), "mismatch for {sample:?}");
        } else {
            assert_eq!(fast, None, "expected fallback for non-ASCII {sample:?}");
        }
    }

    // Oversized ASCII input drops the thread-local scratch buffer after scanning.
    let mut big = vec![b'x'; LAZY_SCRATCH_MAX_BYTES + 64];
    big.extend_from_slice(b" VERIFY_SESSION_TOKEN");
    assert_eq!(mixed.matches_ascii_bytes(&big), Some(true));
    ASCII_LOWER_SCRATCH.with(|cell| {
        assert_eq!(cell.borrow().capacity(), 0);
    });
}

#[test]
fn match_rank_prefers_distinct_conceptual_path_and_term_coverage() {
    let prefilter = QueryPrefilter::compile("watcher compact storage");
    let noisy = prefilter
        .score_file(
            "src/unrelated.rs",
            r#"pub fn run() { let _ = ("watcher watcher watcher watcher"); }"#,
            false,
        )
        .expect("single term matches");
    let conceptual = prefilter
        .score_file(
            "src/compact/watcher_map.rs",
            "pub fn store_compact() { /* storage */ }",
            false,
        )
        .expect("multi term + path matches");
    assert!(
        conceptual.sort_key() < noisy.sort_key(),
        "conceptual path+term match must outrank noisy single-term repetition: {conceptual:?} vs {noisy:?}"
    );
    assert_eq!(LAZY_MAX_MATCHED_FILES, 32);

    // Positive test globs opt into test files; negated or unrelated globs do not.
    assert!(glob_wants_tests(Some(&super::super::GlobFilter::One("**/tests.rs".into()))));
    assert!(glob_wants_tests(Some(&super::super::GlobFilter::Many(vec![
        "src/**/*.rs".into(),
        "**/spec/*.ts".into(),
    ]))));
    assert!(!glob_wants_tests(Some(&super::super::GlobFilter::One("!**/tests/**".into()))));
    assert!(!glob_wants_tests(Some(&super::super::GlobFilter::One("src/contest.rs".into()))));
    assert!(!glob_wants_tests(None));
}
