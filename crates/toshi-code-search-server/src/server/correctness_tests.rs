//! Regression tests for scoped/sandboxed git diffs, truncation metadata,
//! reliable invalidation, and incremental disk freshness sync.

use super::*;
use crate::protocol::SandboxReadPolicyWire;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

pub(super) struct TempRepo(PathBuf);

impl TempRepo {
    pub(super) fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "toshi-cs-fix-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir.canonicalize().expect("canonicalize temp dir"))
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }

    pub(super) fn write(&self, rel: &str, contents: &str) {
        let target = self.0.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(target, contents).expect("write file");
    }

    pub(super) fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.0)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub(super) fn init_git(&self) {
        self.git(&["init", "-q"]);
        self.git(&["config", "user.email", "test@example.invalid"]);
        self.git(&["config", "user.name", "test"]);
        self.git(&["add", "."]);
        self.git(&["commit", "-q", "-m", "initial"]);
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn run_search(
    cache: &CodeSearchCache,
    freshness: &disk::freshness::DiskFreshnessStore,
    cwd: &Path,
    args: Value,
    sandbox: Option<SandboxReadPolicyWire>,
) -> SearchResult {
    let params = SearchParams {
        args,
        cwd: Some(cwd.to_str().unwrap().to_owned()),
        session_id: "test-session".into(),
        sandbox,
    };
    let reply = search(cache, freshness, 1, params, &AtomicBool::new(false));
    assert!(reply.error.is_none(), "unexpected RPC error: {reply:?}");
    serde_json::from_value(reply.result).expect("decode SearchResult")
}

#[test]
fn scoped_and_sandboxed_working_diffs_use_git_history() {
    let repo = TempRepo::new("diff");
    repo.write("sub/alpha.rs", "pub fn alpha() -> i32 { 1 }\n");
    repo.write("secret/beta.rs", "pub fn beta() -> i32 { 1 }\n");
    repo.init_git();

    repo.write("sub/alpha.rs", "pub fn alpha() -> i32 { 42 }\n");
    repo.write("secret/beta.rs", "pub fn beta() -> i32 { 99 }\n");

    let cache = new_server_cache();
    let freshness = disk::freshness::DiskFreshnessStore::default();

    // 1. Scoped diff with path_prefix.
    let scoped = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "", "diff": "working", "path_prefix": "sub"}),
        None,
    );
    assert!(!scoped.is_error, "{scoped:?}");
    assert!(
        !scoped
            .text
            .to_ascii_lowercase()
            .contains("git diff is unavailable"),
        "scoped diff must have git_history wired: {}",
        scoped.text
    );
    assert!(scoped.text.contains("sub/alpha.rs"), "{}", scoped.text);
    assert!(!scoped.text.contains("secret/beta.rs"), "{}", scoped.text);

    // 2. Sandboxed diff with ReadPolicy excluding secret/.
    let denied = repo.path().join("secret").to_str().unwrap().to_owned();
    let sandboxed = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "", "diff": "working"}),
        Some(SandboxReadPolicyWire {
            read_denies: vec![denied],
            ..Default::default()
        }),
    );
    assert!(!sandboxed.is_error, "{sandboxed:?}");
    assert!(
        !sandboxed
            .text
            .to_ascii_lowercase()
            .contains("git diff is unavailable"),
        "sandboxed diff must have git_history wired: {}",
        sandboxed.text
    );
    assert!(
        sandboxed.text.contains("sub/alpha.rs"),
        "{}",
        sandboxed.text
    );
    assert!(
        !sandboxed.text.contains("secret/beta.rs"),
        "{}",
        sandboxed.text
    );
}

#[test]
fn search_result_reports_truncated_flag_accurately() {
    let _pool_lock = disk::shared_pool_test_lock();
    let repo = TempRepo::new("trunc");
    let mut body = String::from("pub fn server_trunc_target() -> usize {\n");
    for i in 0..30 {
        body.push_str(&format!("    let val_{i} = {i}; // padding line for cap\n"));
    }
    body.push_str("    val_0\n}\n");
    repo.write("lib.rs", &body);

    let cache = new_server_cache();
    let freshness = disk::freshness::DiskFreshnessStore::default();

    let capped = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "server_trunc_target", "max_bytes": 256}),
        None,
    );
    assert!(!capped.is_error, "{capped:?}");
    assert!(capped.truncated, "expected truncated=true: {capped:?}");
    assert!(capped.text.contains("... (capped at 256 bytes)"));

    let fits = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "server_trunc_target", "max_bytes": 16_384}),
        None,
    );
    assert!(!fits.is_error, "{fits:?}");
    assert!(!fits.truncated, "expected truncated=false: {fits:?}");
}

#[test]
fn warm_index_detects_external_create_edit_and_delete_without_invalidate() {
    let _pool_lock = disk::shared_pool_test_lock();
    let repo = TempRepo::new("fresh");
    repo.write("existing.rs", "pub fn alpha_one() -> i32 { 1 }\n");

    let cache = new_server_cache();
    let freshness = disk::freshness::DiskFreshnessStore::default();

    // Warm the index and verify the new symbol is initially absent (0 hits).
    let miss = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "brand_new_symbol"}),
        None,
    );
    assert!(!miss.is_error);
    assert!(miss.text.contains("No indexed file matches"), "{miss:?}");

    // 1. External file creation (no invalidate RPC).
    repo.write("created.rs", "pub fn brand_new_symbol() -> i32 { 7 }\n");
    let found_new = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "brand_new_symbol"}),
        None,
    );
    assert!(!found_new.is_error);
    assert!(found_new.text.contains("created.rs"), "{found_new:?}");

    // 2. External same-length rapid in-place edit (racy-clean window).
    repo.write("existing.rs", "pub fn omega_two() -> i32 { 2 }\n");
    let found_edit = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "omega_two"}),
        None,
    );
    assert!(!found_edit.is_error);
    assert!(found_edit.text.contains("existing.rs"), "{found_edit:?}");

    let gone_old = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "alpha_one"}),
        None,
    );
    assert!(!gone_old.is_error);
    assert!(
        gone_old.text.contains("No indexed file matches"),
        "old symbol should be gone after edit: {gone_old:?}"
    );

    // 3. External file deletion removes stale hits immediately.
    fs::remove_file(repo.path().join("created.rs")).expect("remove created.rs");
    let gone_deleted = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "brand_new_symbol"}),
        None,
    );
    assert!(!gone_deleted.is_error);
    assert!(
        gone_deleted.text.contains("No indexed file matches"),
        "deleted file should not match: {gone_deleted:?}"
    );

    // 4. External .gitignore update drops newly ignored files.
    repo.write(".gitignore", "existing.rs\n");
    let after_ignore = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "omega_two"}),
        None,
    );
    assert!(!after_ignore.is_error);
    assert!(
        after_ignore.text.contains("No indexed file matches"),
        "ignored file should be dropped: {after_ignore:?}"
    );
}

#[test]
fn invalidate_empty_paths_resets_and_waits_for_concurrent_read_lock() {
    let _pool_lock = disk::shared_pool_test_lock();
    let repo = TempRepo::new("inv");
    repo.write("a.rs", "pub fn initial_sym() {}\n");

    let cache = new_server_cache();
    let freshness = disk::freshness::DiskFreshnessStore::default();

    let warm = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "initial_sym"}),
        Some(SandboxReadPolicyWire::default()),
    );
    assert!(warm.text.contains("a.rs"), "{warm:?}");

    // Hold a read lock on the shared index while calling invalidate() on another thread.
    let shared = disk::existing_shared_code_searches(repo.path())
        .pop()
        .expect("shared index");
    let read_guard = shared.read().unwrap();
    let root_str = repo.path().to_str().unwrap().to_owned();
    let (done_tx, done_rx) = mpsc::channel();
    let inv_handle = thread::spawn(move || {
        invalidate(
            &new_server_cache(),
            &disk::freshness::DiskFreshnessStore::default(),
            InvalidateParams {
                root: root_str,
                paths: vec![],
            },
        );
        done_tx.send(()).unwrap();
    });
    // Invalidation MUST block rather than silently skipping via try_write().
    assert!(
        done_rx.recv_timeout(Duration::from_millis(80)).is_err(),
        "invalidate must wait for the active read lock instead of skipping"
    );
    drop(read_guard);
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("invalidate completes after read lock drops");
    inv_handle.join().unwrap();
    assert!(
        !shared.read().unwrap().is_workspace_indexed(),
        "empty-paths invalidate resets the whole shared index"
    );

    // Re-warm and verify explicit single-path invalidate + edit re-indexes the edited file.
    let rewarm = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "initial_sym"}),
        Some(SandboxReadPolicyWire::default()),
    );
    assert!(rewarm.text.contains("a.rs"), "{rewarm:?}");

    repo.write("a.rs", "pub fn invalidated_replacement_sym() {}\n");
    invalidate(
        &cache,
        &freshness,
        InvalidateParams {
            root: repo.path().to_str().unwrap().to_owned(),
            paths: vec![repo.path().join("a.rs").to_str().unwrap().to_owned()],
        },
    );
    let after = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "invalidated_replacement_sym"}),
        Some(SandboxReadPolicyWire::default()),
    );
    assert!(!after.is_error);
    assert!(after.text.contains("a.rs"), "{after:?}");
}

#[test]
fn invalidate_empty_paths_preserves_warm_index_and_syncs_same_second_same_length_edit() {
    let _pool_lock = disk::shared_pool_test_lock();
    let repo = TempRepo::new("inv-inc");
    repo.write("a.rs", "pub fn alpha_one() -> i32 { 1 }\n");
    repo.write("b.rs", "pub fn untouched_sym() -> i32 { 2 }\n");

    let cache = new_server_cache();
    let freshness = disk::freshness::DiskFreshnessStore::default();
    let sandbox = Some(SandboxReadPolicyWire::default());

    let warm = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "alpha_one"}),
        sandbox.clone(),
    );
    assert!(!warm.is_error);
    assert!(warm.text.contains("a.rs"), "{warm:?}");

    let shared_before = disk::existing_shared_code_searches(repo.path())
        .pop()
        .expect("shared index");
    let gen_before = shared_before.read().unwrap().generation();
    assert!(shared_before.read().unwrap().is_workspace_indexed());

    // Same-length in-place overwrite within the same second (racy window), followed by empty-paths invalidate.
    let replacement = "pub fn omega_two() -> i32 { 2 }\n";
    assert_eq!(replacement.len(), "pub fn alpha_one() -> i32 { 1 }\n".len());
    repo.write("a.rs", replacement);
    invalidate(
        &cache,
        &freshness,
        InvalidateParams {
            root: repo.path().to_str().unwrap().to_owned(),
            paths: vec![],
        },
    );

    // The warm shared index MUST stay pooled and indexed (no full cold reset!).
    let shared_after = disk::existing_shared_code_searches(repo.path())
        .pop()
        .expect("shared index remains in pool");
    assert!(
        Arc::ptr_eq(&shared_before, &shared_after),
        "empty-paths invalidate must preserve the warm shared index entry"
    );
    assert!(
        shared_after.read().unwrap().is_workspace_indexed(),
        "empty-paths invalidate with active snapshot must not wipe the warm index"
    );
    assert_eq!(
        shared_after.read().unwrap().generation(),
        gen_before,
        "invalidate only marks force_sync without resetting"
    );

    // Next search must immediately reflect the same-second same-length edit via incremental freshness sync.
    let found_new = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "omega_two"}),
        sandbox.clone(),
    );
    assert!(!found_new.is_error);
    assert!(found_new.text.contains("a.rs"), "{found_new:?}");

    let gone_old = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "alpha_one"}),
        sandbox.clone(),
    );
    assert!(!gone_old.is_error);
    assert!(
        gone_old.text.contains("No indexed file matches"),
        "old symbol must not remain after incremental sync: {gone_old:?}"
    );
    assert!(
        shared_after.read().unwrap().is_workspace_indexed(),
        "index stayed warm across incremental sync"
    );

    // Verify a no-op empty-paths invalidate leaves the warm index intact without resetting or changing generation.
    let gen_after_edit = shared_after.read().unwrap().generation();
    invalidate(
        &cache,
        &freshness,
        InvalidateParams {
            root: repo.path().to_str().unwrap().to_owned(),
            paths: vec![],
        },
    );
    let unchanged = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "untouched_sym"}),
        sandbox.clone(),
    );
    assert!(!unchanged.is_error);
    assert!(unchanged.text.contains("b.rs"), "{unchanged:?}");
    assert_eq!(shared_after.read().unwrap().generation(), gen_after_edit);

    // Verify .gitignore change after empty-paths invalidate still resets cleanly and drops newly ignored files.
    repo.write(".gitignore", "a.rs\n");
    invalidate(
        &cache,
        &freshness,
        InvalidateParams {
            root: repo.path().to_str().unwrap().to_owned(),
            paths: vec![],
        },
    );
    let ignored = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "omega_two"}),
        sandbox,
    );
    assert!(!ignored.is_error);
    assert!(
        ignored.text.contains("No indexed file matches"),
        ".gitignore change must trigger reset and drop ignored file: {ignored:?}"
    );
}

#[test]
fn invalidate_empty_paths_detects_creation_inside_previously_empty_nested_directory() {
    let _pool_lock = disk::shared_pool_test_lock();
    let repo = TempRepo::new("inv-empty-dir");
    repo.write("src/a.rs", "pub fn existing_src_sym() {}\n");
    fs::create_dir_all(repo.path().join("src/empty")).expect("create nested empty dir");

    let cache = new_server_cache();
    let freshness = disk::freshness::DiskFreshnessStore::default();
    let sandbox = Some(SandboxReadPolicyWire::default());

    let warm = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "existing_src_sym"}),
        sandbox.clone(),
    );
    assert!(!warm.is_error);
    assert!(warm.text.contains("src/a.rs"), "{warm:?}");

    let shared_before = disk::existing_shared_code_searches(repo.path())
        .pop()
        .expect("shared index");

    // Create a new file inside the previously empty nested directory, then invalidate([]).
    repo.write("src/empty/new.rs", "pub fn born_in_empty_dir() {}\n");
    invalidate(
        &cache,
        &freshness,
        InvalidateParams {
            root: repo.path().to_str().unwrap().to_owned(),
            paths: vec![],
        },
    );

    assert!(
        shared_before.read().unwrap().is_workspace_indexed(),
        "empty-paths invalidate preserves the warm shared index"
    );

    let found = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "born_in_empty_dir"}),
        sandbox,
    );
    assert!(!found.is_error, "{found:?}");
    assert!(
        found.text.contains("src/empty/new.rs"),
        "creation inside previously empty nested directory must be discovered: {found:?}"
    );
}

#[test]
fn warm_server_search_uses_watch_fast_path_and_detects_nested_and_gitignore_changes() {
    let _pool_lock = disk::shared_pool_test_lock();
    let repo = TempRepo::new("watch-e2e");
    repo.write("src/lib.rs", "pub fn watch_alpha() -> i32 { 1 }\n");
    fs::create_dir_all(repo.path().join("src/empty")).expect("create empty subdir");

    let cache = new_server_cache();
    let freshness = disk::freshness::DiskFreshnessStore::with_isolated_watch_budget(
        disk::freshness_watch::MAX_WATCHED_WORKSPACES,
        disk::freshness_watch::MAX_WATCH_DIRS,
    );

    // Cold trace indexes the workspace and captures the initial snapshot + watcher.
    let first = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "watch_alpha", "mode": "trace"}),
        None,
    );
    assert!(!first.is_error, "{first:?}");
    assert!(first.text.contains("src/lib.rs"), "{first:?}");

    // First warm search verifies the initial capture baseline once; the next warm search with
    // zero disk edits takes the O(1) watch clean fast path on Linux.
    let second = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "watch_alpha", "mode": "trace"}),
        None,
    );
    assert!(!second.is_error, "{second:?}");
    let third = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "watch_alpha", "mode": "trace"}),
        None,
    );
    assert!(!third.is_error, "{third:?}");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(freshness.full_scans(), 1);
        assert_eq!(freshness.watch_clean_hits(), 1);
    }

    // Creating a file inside a previously empty nested dir is caught immediately.
    repo.write("src/empty/added.rs", "pub fn birch_nested_born() {}\n");
    let nested = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "birch_nested_born"}),
        None,
    );
    assert!(!nested.is_error, "{nested:?}");
    assert!(nested.text.contains("src/empty/added.rs"), "{nested:?}");

    // Editing `.gitignore` resets and drops newly ignored files immediately.
    repo.write(".gitignore", "src/empty/\n");
    let ignored = run_search(
        &cache,
        &freshness,
        repo.path(),
        json!({"query": "birch_nested_born"}),
        None,
    );
    assert!(!ignored.is_error, "{ignored:?}");
    assert!(
        ignored.text.contains("No indexed file matches"),
        "ignored nested file must disappear after .gitignore update: {ignored:?}"
    );
}

#[test]
fn cold_full_index_classification_never_blocks_lazy_or_skeleton_fast_paths() {
    let parse = |raw: Value| {
        let call = ToolCall {
            name: CODE_SEARCH.into(),
            arguments: raw.to_string(),
        };
        code_search_args(Some(&call)).expect("valid args").1
    };

    // Cold fast paths MUST NOT engage the full-index cold-seed gate.
    assert!(!needs_cold_full_index(&parse(json!({"query": "needle"}))));
    assert!(!needs_cold_full_index(&parse(
        json!({"query": "needle", "mode": "search"})
    )));
    assert!(!needs_cold_full_index(&parse(
        json!({"query": "needle", "mode": "skeleton"})
    )));

    // Full-index modes and diffs DO engage the cold-seed gate.
    assert!(needs_cold_full_index(&parse(
        json!({"query": "needle", "mode": "trace"})
    )));
    assert!(needs_cold_full_index(&parse(
        json!({"query": "", "diff": "working"})
    )));
    assert!(needs_cold_full_index(&parse(
        json!({"query": "a", "to": "b"})
    )));
    assert!(needs_cold_full_index(&parse(
        json!({"query": "", "mode": "atlas"})
    )));
    assert!(needs_cold_full_index(&parse(
        json!({"query": "needle", "mode": "slice"})
    )));
    assert!(needs_cold_full_index(&parse(
        json!({"query": "", "mode": "skeleton", "diff": "working"})
    )));
}

#[test]
fn concurrent_cold_trace_across_linked_worktrees_seeds_and_shares_repo_shard() {
    use crate::workspace::shard_store::IndexShardStore;

    let repo = TempRepo::new("seed-wt-main");
    for i in 0..70 {
        repo.write(
            &format!("src/mod_{i:02}.rs"),
            &format!("pub fn shared_seed_fn_{i:02}() -> usize {{ shared_seed_root() + {i} }}\n"),
        );
    }
    repo.write("src/root.rs", "pub fn shared_seed_root() -> usize { 42 }\n");
    repo.init_git();

    let wt_holder = TempRepo::new("seed-wt-linked");
    let wt_path = wt_holder.path().join("wt2");
    repo.git(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt2-branch",
        wt_path.to_str().unwrap(),
    ]);
    let wt_real = wt_path
        .canonicalize()
        .expect("canonicalize linked worktree");

    let shard_dir = TempRepo::new("seed-shards");
    let store: Arc<dyn IndexShardStore> = Arc::new(disk::shard_store::DiskShardStore::with_limits(
        shard_dir.path().to_path_buf(),
        8,
        64 * 1024 * 1024,
    ));
    let main_repo_id =
        disk::git_index::repo_id_for_workspace(repo.path().to_str().unwrap()).expect("repo_id");
    assert_eq!(
        disk::git_index::repo_id_for_workspace(wt_real.to_str().unwrap()).as_deref(),
        Some(main_repo_id.as_str())
    );
    assert!(store.repo_shards(&main_repo_id).is_empty());

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let handles: Vec<_> = [("s1", repo.path().to_path_buf()), ("s2", wt_real.clone())]
        .into_iter()
        .map(|(session_id, cwd)| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let cache = new_server_cache().with_shard_store(store);
                let freshness = disk::freshness::DiskFreshnessStore::with_isolated_watch_budget(
                    disk::freshness_watch::MAX_WATCHED_WORKSPACES,
                    disk::freshness_watch::MAX_WATCH_DIRS,
                );
                barrier.wait();
                let params = SearchParams {
                    args: json!({"query": "shared_seed_root", "mode": "trace"}),
                    cwd: Some(cwd.to_str().unwrap().to_owned()),
                    session_id: session_id.into(),
                    sandbox: None,
                };
                let reply = search(&cache, &freshness, 1, params, &AtomicBool::new(false));
                assert!(reply.error.is_none(), "unexpected RPC error: {reply:?}");
                serde_json::from_value::<SearchResult>(reply.result).expect("decode SearchResult")
            })
        })
        .collect();

    for handle in handles {
        let res = handle.join().unwrap();
        assert!(!res.is_error, "{res:?}");
        assert!(res.text.contains("src/root.rs"), "{res:?}");
    }
    assert!(
        !store.repo_shards(&main_repo_id).is_empty(),
        "cold-seed leader must seal a shared repository shard for peer worktrees"
    );
}
