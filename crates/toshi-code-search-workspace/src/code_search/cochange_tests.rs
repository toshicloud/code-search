//! Co-change and commit-intent tests: Jaccard floors and ranking, bulk-commit exclusion, the HEAD-watermark
//! cache, multi-file aggregation, BM25 intent matching, scope/index denial, and the `also changed with:` line
//! on trace answers. All history is in-memory; no filesystem or process is reached.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, RwLock};
use std::thread;
use std::time::Duration;

use crate::ReadPolicy;

use super::*;
use crate::code_search::{CodeSearchCache, WorkspaceCodeSearch};
use crate::git_history::{CommitRecord, GitHistoryProvider, InMemoryGitHistory};
use crate::pack::code_search::{CodeSearchArgs, run_code_search};
use crate::pack::fs::test_fs::MemFs;

fn commit(hash: &str, subject: &str, body: &str, files: &[&str]) -> CommitRecord {
    CommitRecord {
        oid: hash.to_owned(),
        subject: subject.to_owned(),
        body: body.to_owned(),
        files: files.iter().map(|f| (*f).to_owned()).collect(),
    }
}

fn plain(hash: &str, files: &[&str]) -> CommitRecord {
    commit(hash, "routine change", "", files)
}

/// A search over the indexed `files` with `commits` as its (newest-first) history, and the provider behind it.
fn search_with(
    files: &[&str],
    commits: Vec<CommitRecord>,
) -> (WorkspaceCodeSearch, Arc<InMemoryGitHistory>) {
    let provider = Arc::new(InMemoryGitHistory::new());
    provider.set_repo("/w", "head-1", commits);
    let mut search = WorkspaceCodeSearch::new("/w")
        .expect("a root")
        .with_git_history(provider.clone());
    for file in files {
        assert_eq!(
            search.upsert_on_edit(file, "fn x() {}\n", None),
            Ok(true),
            "{file} indexed"
        );
    }
    (search, provider)
}

fn paths(peers: &[CochangePeer]) -> Vec<&str> {
    peers.iter().map(|p| p.path.as_str()).collect()
}

fn near(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

#[test]
fn cochange_jaccard_exact_values_and_floors() {
    // src/s.rs in 8 commits: x in 3 of them and nowhere else (Jaccard 3/8), y in 2 plus one alone
    // (2/9 < 0.35, excluded), z in 3 and nowhere else (3/8).
    let mut commits = Vec::new();
    for k in 0..3 {
        commits.push(plain(&format!("x{k}"), &["src/s.rs", "src/x.rs"]));
    }
    for k in 0..2 {
        commits.push(plain(&format!("y{k}"), &["src/s.rs", "src/y.rs"]));
    }
    commits.push(plain("y-alone", &["src/y.rs"]));
    for k in 0..3 {
        commits.push(plain(&format!("z{k}"), &["src/s.rs", "src/z.rs"]));
    }
    let (search, _) = search_with(&["src/s.rs", "src/x.rs", "src/y.rs", "src/z.rs"], commits);
    let peers = search.also_changed_with("src/s.rs", 5, |_| true);
    assert_eq!(paths(&peers), ["src/x.rs", "src/z.rs"], "{peers:?}");
    assert!(
        near(peers[0].jaccard, 0.375) && peers[0].co_count == 3,
        "{peers:?}"
    );
    assert!(
        near(peers[1].jaccard, 0.375) && peers[1].co_count == 3,
        "{peers:?}"
    );

    // One shared commit is Jaccard 1.0 but below the count floor: no peer.
    let (search, _) = search_with(
        &["src/d.rs", "src/e.rs"],
        vec![plain("only", &["src/d.rs", "src/e.rs"])],
    );
    assert!(search.also_changed_with("src/d.rs", 5, |_| true).is_empty());
}

#[test]
fn cochange_ranking_ties_break_by_co_count_then_path() {
    // Equal Jaccard and count: path ascending.
    let mut commits = Vec::new();
    for k in 0..2 {
        commits.push(plain(&format!("a{k}"), &["src/t.rs", "src/aaa.rs"]));
    }
    for k in 0..2 {
        commits.push(plain(&format!("b{k}"), &["src/t.rs", "src/bbb.rs"]));
    }
    let (search, _) = search_with(&["src/t.rs", "src/aaa.rs", "src/bbb.rs"], commits);
    let peers = search.also_changed_with("src/t.rs", 5, |_| true);
    assert_eq!(paths(&peers), ["src/aaa.rs", "src/bbb.rs"], "{peers:?}");
    assert!(
        peers
            .iter()
            .all(|p| near(p.jaccard, 0.5) && p.co_count == 2),
        "{peers:?}"
    );

    // Equal Jaccard (0.4), different counts: the wider peer first, though its path sorts later. The seed is in
    // 20 commits: 8 with subset.rs (its only commits), 10 with wide.rs (plus 5 alone), 2 alone.
    let mut commits = Vec::new();
    for k in 0..8 {
        commits.push(plain(&format!("s{k}"), &["src/seed.rs", "src/subset.rs"]));
    }
    for k in 0..10 {
        commits.push(plain(&format!("w{k}"), &["src/seed.rs", "src/wide.rs"]));
    }
    for k in 0..5 {
        commits.push(plain(&format!("wa{k}"), &["src/wide.rs"]));
    }
    for k in 0..2 {
        commits.push(plain(&format!("seed{k}"), &["src/seed.rs"]));
    }
    let (search, _) = search_with(&["src/seed.rs", "src/subset.rs", "src/wide.rs"], commits);
    let peers = search.also_changed_with("src/seed.rs", 5, |_| true);
    assert_eq!(paths(&peers), ["src/wide.rs", "src/subset.rs"], "{peers:?}");
    assert!(peers.iter().all(|p| near(p.jaccard, 0.4)), "{peers:?}");
    assert_eq!((peers[0].co_count, peers[1].co_count), (10, 8), "{peers:?}");
}

#[test]
fn cochange_bulk_commits_are_skipped_for_peers_and_intent() {
    // A 41-file commit is bulk: its pairs and its message count for nothing, however often repeated.
    let mut bulk: Vec<String> = (0..39).map(|k| format!("src/filler{k}.rs")).collect();
    bulk.push("src/seed.rs".to_owned());
    bulk.push("src/bulkpeer.rs".to_owned());
    let bulk_files: Vec<&str> = bulk.iter().map(String::as_str).collect();
    let mut commits: Vec<CommitRecord> = (0..3)
        .map(|k| commit(&format!("bulk{k}"), "bulkunique rewrite", "", &bulk_files))
        .collect();
    for k in 0..2 {
        commits.push(commit(
            &format!("n{k}"),
            "normalchange tweak",
            "",
            &["src/seed.rs", "src/normal.rs"],
        ));
    }
    let (search, _) = search_with(
        &["src/seed.rs", "src/bulkpeer.rs", "src/normal.rs"],
        commits,
    );
    assert_eq!(
        paths(&search.also_changed_with("src/seed.rs", 5, |_| true)),
        ["src/normal.rs"]
    );
    assert!(
        search
            .commit_intent_matches("bulkunique", 5, |_| true)
            .is_empty()
    );
    let hits = search.commit_intent_matches("normalchange", 5, |_| true);
    assert!(hits.iter().any(|h| h.path == "src/normal.rs"), "{hits:?}");
}

#[test]
fn cochange_head_watermark_caches_until_head_changes() {
    let commits = vec![
        plain("c1", &["src/a.rs", "src/b.rs"]),
        plain("c2", &["src/a.rs", "src/b.rs"]),
    ];
    let (search, provider) = search_with(&["src/a.rs", "src/b.rs", "src/c.rs"], commits);
    assert_eq!(
        paths(&search.also_changed_with("src/a.rs", 5, |_| true)),
        ["src/b.rs"]
    );
    assert_eq!(provider.commits_calls(), 1);
    // Unchanged HEAD: the snapshot is reused across every query kind.
    let _ = search.also_changed_with("src/a.rs", 5, |_| true);
    let _ = search.commit_intent_matches("routine", 5, |_| true);
    let _ = search.also_changed_for_files(&["src/a.rs"], 5, |_| true);
    assert_eq!(provider.commits_calls(), 1);
    let _ = GitHistoryProvider::head_fingerprint(provider.as_ref(), "/w");

    // A new HEAD rebuilds: history is fetched again and the new peer shows.
    let mut commits = vec![
        plain("c1", &["src/a.rs", "src/b.rs"]),
        plain("c2", &["src/a.rs", "src/b.rs"]),
    ];
    for k in 0..2 {
        commits.push(plain(&format!("d{k}"), &["src/a.rs", "src/c.rs"]));
    }
    provider.set_repo("/w", "head-2", commits);
    let peers = search.also_changed_with("src/a.rs", 5, |_| true);
    assert_eq!(provider.commits_calls(), 2);
    assert!(paths(&peers).contains(&"src/c.rs"), "{peers:?}");
}

#[test]
fn shared_history_respects_repo_head_subtree_and_visibility() {
    // Use a distinct lineage prefix so concurrent tests cannot collide on keys.
    let provider = Arc::new(InMemoryGitHistory::new());
    let store = Arc::new(crate::shard_store::InMemoryShardStore::new());
    let commits = vec![plain("1", &["a.rs", "b.rs"]), plain("2", &["a.rs", "b.rs"])];
    let workspace = |root: &str, repo: &str| {
        provider.set_repo(root, "first", commits.clone());
        store.set_repo_lineage(root, repo);
        WorkspaceCodeSearch::new(root).unwrap()
            .with_shard_store(store.clone())
            .with_git_history(provider.clone())
    };
    let a = workspace("/one", "shared-distinct");
    let b = workspace("/two", "shared-distinct");
    let shell = a.cochange_prewarm_shell().unwrap();
    shell.prewarm_cochange();
    let first = a.cochange_index(None).unwrap();
    assert!(Arc::ptr_eq(&first, &b.cochange_index(None).unwrap()));
    assert_eq!(provider.commits_calls(), 1);
    let sibling_history = Arc::new(InMemoryGitHistory::new());
    sibling_history.set_repo("/two", "first", commits.clone());
    let sibling = workspace("/two", "shared-distinct").with_git_history(sibling_history.clone());
    assert!(Arc::ptr_eq(&first, &sibling.cochange_index(None).unwrap()));
    assert_eq!(sibling_history.commits_calls(), 0);
    for other in [workspace("/three", "other-distinct"), workspace("/two/sub", "shared-distinct")] {
        assert!(!Arc::ptr_eq(&first, &other.cochange_index(None).unwrap()));
    }
    let policy = ReadPolicy { read_denies: vec!["/one/b.rs".into()], read_exceptions: vec![] };
    let hidden = a.cochange_index(Some(&policy)).unwrap();
    assert!(hidden.also_changed("a.rs", 1, |_| true).is_empty());
    assert_eq!(b.cochange_index(Some(&policy)).unwrap().also_changed("a.rs", 1, |_| true).len(), 1);
    provider.set_repo("/two", "second", vec![]);
    assert!(!Arc::ptr_eq(&first, &b.cochange_index(None).unwrap()));
    assert!(Arc::ptr_eq(&first, &a.cochange_index(None).unwrap()));
}

#[test]
fn cochange_singleflight_coalesces_concurrent_cold_loads() {
    struct SingleflightProvider {
        threads: usize,
        head_barrier: Barrier,
        head_calls: AtomicUsize,
        commits_calls: AtomicUsize,
        in_flight: AtomicUsize,
        commits: Vec<CommitRecord>,
    }

    impl GitHistoryProvider for SingleflightProvider {
        fn head_fingerprint(&self, _workspace_root: &str) -> Option<String> {
            // Release all concurrent callers out of head_fingerprint together so they
            // contend on the cold cache simultaneously; later re-checks under build_lock
            // bypass the barrier.
            if self.head_calls.fetch_add(1, Ordering::SeqCst) < self.threads {
                self.head_barrier.wait();
            }
            Some("head-cold".to_owned())
        }

        fn recent_commits(
            &self,
            _workspace_root: &str,
            max_commits: usize,
        ) -> Option<Vec<CommitRecord>> {
            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            assert_eq!(active, 1, "concurrent recent_commits loads must serialize");
            self.commits_calls.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(20));
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Some(self.commits.iter().take(max_commits).cloned().collect())
        }
    }

    const THREADS: usize = 6;
    let provider = Arc::new(SingleflightProvider {
        threads: THREADS,
        head_barrier: Barrier::new(THREADS),
        head_calls: AtomicUsize::new(0),
        commits_calls: AtomicUsize::new(0),
        in_flight: AtomicUsize::new(0),
        commits: vec![
            plain("c1", &["src/a.rs", "src/b.rs"]),
            plain("c2", &["src/a.rs", "src/b.rs"]),
        ],
    });
    let mut search = WorkspaceCodeSearch::new("/w")
        .expect("a root")
        .with_git_history(provider.clone());
    for file in ["src/a.rs", "src/b.rs"] {
        assert_eq!(
            search.upsert_on_edit(file, "fn x() {}\n", None),
            Ok(true),
            "{file} indexed"
        );
    }

    let results: Vec<Vec<CochangePeer>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| scope.spawn(|| search.also_changed_with("src/a.rs", 5, |_| true)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    assert_eq!(provider.commits_calls.load(Ordering::SeqCst), 1);
    for peers in &results {
        assert_eq!(paths(peers), ["src/b.rs"], "{peers:?}");
    }
}

#[test]
fn cochange_for_files_excludes_seeds_and_keeps_the_best_edge() {
    // p with a x3 (Jaccard 3/5 via a), p with b x2 (2/7 via b), q with b x2 (2/4 via b).
    let mut commits = Vec::new();
    for k in 0..3 {
        commits.push(plain(&format!("a{k}"), &["src/a.rs", "src/p.rs"]));
    }
    for k in 0..2 {
        commits.push(plain(&format!("bp{k}"), &["src/b.rs", "src/p.rs"]));
    }
    for k in 0..2 {
        commits.push(plain(&format!("bq{k}"), &["src/b.rs", "src/q.rs"]));
    }
    let (search, _) = search_with(&["src/a.rs", "src/b.rs", "src/p.rs", "src/q.rs"], commits);
    // From b alone p is below the floor; the multi-file query keeps p's stronger a-edge.
    assert_eq!(
        paths(&search.also_changed_with("src/b.rs", 5, |_| true)),
        ["src/q.rs"]
    );
    let peers = search.also_changed_for_files(&["src/a.rs", "src/b.rs"], 5, |_| true);
    assert_eq!(paths(&peers), ["src/p.rs", "src/q.rs"], "{peers:?}");
    assert!(
        near(peers[0].jaccard, 0.6) && peers[0].co_count == 3,
        "{peers:?}"
    );
    assert!(
        near(peers[1].jaccard, 0.5) && peers[1].co_count == 2,
        "{peers:?}"
    );
}

#[test]
fn cochange_commit_intent_ranks_by_message_and_matches_body() {
    let commits = vec![
        commit(
            "c1",
            "fix parser crash",
            "lexer null deref",
            &["src/parser.rs"],
        ),
        commit("c2", "parser speedup", "lexer fast path", &["src/lexer.rs"]),
    ];
    let (search, _) = search_with(&["src/parser.rs", "src/lexer.rs"], commits);
    // Both subject terms hit c1, so its file ranks first with the higher score.
    let hits = search.commit_intent_matches("parser crash", 5, |_| true);
    assert_eq!(hits.len(), 2, "{hits:?}");
    assert_eq!(hits[0].path, "src/parser.rs");
    assert!(hits[0].score > hits[1].score, "{hits:?}");
    assert_eq!(hits[0].matching_commits, 1);
    assert_eq!(hits[0].top_subject, "fix parser crash");
    assert_eq!(hits[1].path, "src/lexer.rs");
    // A body-only term matches the commit that carries it.
    let hits = search.commit_intent_matches("deref", 5, |_| true);
    assert_eq!(
        hits.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(),
        ["src/parser.rs"],
        "{hits:?}"
    );
    // A term in both bodies reaches both commits' files.
    let hits = search.commit_intent_matches("lexer", 5, |_| true);
    let mut got: Vec<&str> = hits.iter().map(|h| h.path.as_str()).collect();
    got.sort_unstable();
    assert_eq!(got, ["src/lexer.rs", "src/parser.rs"], "{hits:?}");
    assert!(
        search
            .commit_intent_matches("nonexistenttoken", 5, |_| true)
            .is_empty()
    );
}

#[test]
fn cochange_denied_and_unindexed_files_never_leak() {
    // a with secrets/key.rs x3 and with b x3: both Jaccard 0.5. A policy denying /w/secrets hides the secret
    // peer from every query kind; an allow_path closure denying b hides b instead.
    let mut commits = Vec::new();
    for k in 0..3 {
        commits.push(commit(
            &format!("s{k}"),
            "sharedtoken secretfix",
            "",
            &["src/a.rs", "secrets/key.rs"],
        ));
    }
    for k in 0..3 {
        commits.push(commit(
            &format!("b{k}"),
            "sharedtoken tweak",
            "",
            &["src/a.rs", "src/b.rs"],
        ));
    }
    let (search, _) = search_with(&["src/a.rs", "src/b.rs", "secrets/key.rs"], commits);
    assert_eq!(
        paths(&search.also_changed_with("src/a.rs", 5, |_| true)),
        ["secrets/key.rs", "src/b.rs"]
    );
    let policy = ReadPolicy {
        read_denies: vec!["/w/secrets".to_owned()],
        ..Default::default()
    };
    let allowed = |p: &str| search.validate_path(p, Some(&policy)).is_ok();
    assert_eq!(
        paths(&search.also_changed_with("src/a.rs", 5, allowed)),
        ["src/b.rs"]
    );
    assert!(
        !search
            .also_changed_for_files(&["src/a.rs"], 5, allowed)
            .iter()
            .any(|p| p.path == "secrets/key.rs")
    );
    assert!(
        !search
            .commit_intent_matches("sharedtoken", 5, allowed)
            .iter()
            .any(|h| h.path == "secrets/key.rs")
    );
    assert_eq!(
        paths(&search.also_changed_with("src/a.rs", 5, |p| p != "src/b.rs")),
        ["secrets/key.rs"]
    );

    // A peer in history but not in the index (has_file == false) never shows, however strong the edge.
    let mut commits = Vec::new();
    for k in 0..2 {
        commits.push(plain(&format!("g{k}"), &["src/a.rs", "src/ghost.rs"]));
    }
    for k in 0..2 {
        commits.push(plain(&format!("b{k}"), &["src/a.rs", "src/b.rs"]));
    }
    let (search, _) = search_with(&["src/a.rs", "src/b.rs"], commits);
    assert_eq!(
        paths(&search.also_changed_with("src/a.rs", 5, |_| true)),
        ["src/b.rs"]
    );
    assert!(
        search
            .also_changed_for_files(&["src/a.rs"], 5, |_| true)
            .iter()
            .all(|p| p.path != "src/ghost.rs")
    );
    assert!(
        search
            .commit_intent_matches("routine", 5, |_| true)
            .iter()
            .all(|h| h.path != "src/ghost.rs")
    );

    // No provider attached: every query is empty.
    let mut bare = WorkspaceCodeSearch::new("/w").expect("a root");
    assert_eq!(
        bare.upsert_on_edit("src/a.rs", "fn x() {}\n", None),
        Ok(true)
    );
    assert!(bare.also_changed_with("src/a.rs", 5, |_| true).is_empty());
    assert!(
        bare.also_changed_for_files(&["src/a.rs"], 5, |_| true)
            .is_empty()
    );
    assert!(
        bare.commit_intent_matches("routine", 5, |_| true)
            .is_empty()
    );
}

// --- trace answers ------------------------------------------------------------------

fn trace_search(
    files: &[(&str, &str)],
    commits: Vec<CommitRecord>,
    with_history: bool,
) -> (RwLock<WorkspaceCodeSearch>, MemFs) {
    let fs = MemFs::at_root("/w", files);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    if with_history {
        let provider = Arc::new(InMemoryGitHistory::new());
        provider.set_repo("/w", "head-1", commits);
        search = search.with_git_history(provider);
    }
    search.index_workspace(&fs, None).expect("indexed");
    (RwLock::new(search), fs)
}

fn trace_answer(
    search: &RwLock<WorkspaceCodeSearch>,
    fs: &MemFs,
    query: &str,
    policy: Option<&ReadPolicy>,
) -> String {
    let cache = CodeSearchCache::default();
    let args = CodeSearchArgs {
        query: query.to_owned(),
        mode: Some("trace".to_owned()),
        ..Default::default()
    };
    run_code_search(search, &cache, &args, fs, "s", policy, Some("/w"))
        .expect("answered")
        .text
}

#[test]
fn trace_file_impact_shows_also_changed_and_hides_denied_and_unreadable_peers() {
    // a with b, c and secrets/key.rs together x3, then a with b x2 more: Jaccard b 1.0 (5x), c and the secret
    // 0.6 (3x). The secret is policy-denied; c is indexed but absent from the answering backend, so it never
    // reads back.
    let files: &[(&str, &str)] = &[
        ("src/a.rs", "fn alpha() {}\n"),
        ("src/b.rs", "fn beta() {}\n"),
        ("src/c.rs", "fn gamma() {}\n"),
        ("secrets/key.rs", "fn hidden() {}\n"),
    ];
    let mut commits = Vec::new();
    for k in 0..3 {
        commits.push(plain(
            &format!("all{k}"),
            &["src/a.rs", "src/b.rs", "src/c.rs", "secrets/key.rs"],
        ));
    }
    for k in 0..2 {
        commits.push(plain(&format!("b{k}"), &["src/a.rs", "src/b.rs"]));
    }
    let (search, fs) = trace_search(files, commits, true);
    let policy = ReadPolicy {
        read_denies: vec!["/w/secrets".to_owned()],
        ..Default::default()
    };
    let fs_without_c = MemFs::at_root("/w", &files[..2]);
    let text = trace_answer(&search, &fs_without_c, "src/a.rs", Some(&policy));
    assert!(text.contains("[file blast radius:"), "{text}");
    assert!(
        text.contains("also changed with: src/b.rs (1.00, 5x)"),
        "{text}"
    );
    assert!(
        !text.contains("also changed with: secrets/key.rs"),
        "{text}"
    );
    assert!(!text.contains("also changed with: src/c.rs"), "{text}");
    let _ = &fs;
}

#[test]
fn trace_symbol_block_shows_also_changed() {
    let files: &[(&str, &str)] = &[
        ("src/a.rs", "fn alpha() {}\n"),
        ("src/b.rs", "fn beta() {}\n"),
    ];
    let commits: Vec<CommitRecord> = (0..3)
        .map(|k| plain(&format!("c{k}"), &["src/a.rs", "src/b.rs"]))
        .collect();
    let (search, fs) = trace_search(files, commits, true);
    let text = trace_answer(&search, &fs, "alpha", None);
    assert!(
        text.contains("also changed with: src/b.rs (1.00, 3x)"),
        "{text}"
    );
}

#[test]
fn trace_removed_symbols_diff_shows_also_changed() {
    let files: &[(&str, &str)] = &[
        (
            "src/a.py",
            "def alpha():\n    pass\n\n\ndef keeper():\n    pass\n",
        ),
        ("src/b.py", "def beta():\n    pass\n"),
    ];
    let commits: Vec<CommitRecord> = (0..3)
        .map(|k| plain(&format!("c{k}"), &["src/a.py", "src/b.py"]))
        .collect();
    let (search, fs) = trace_search(files, commits, true);
    let diff = "--- a/src/a.py\n+++ b/src/a.py\n@@ -1,6 +1,2 @@\n-def alpha():\n-    pass\n-\n-\n def keeper():\n     pass\n";
    let text = trace_answer(&search, &fs, diff, None);
    assert!(text.contains("removed_symbols:"), "{text}");
    assert!(
        text.contains("also changed with: src/b.py (1.00, 3x)"),
        "{text}"
    );
}

#[test]
fn trace_without_a_history_provider_emits_no_also_changed_line() {
    let files: &[(&str, &str)] = &[
        ("src/a.rs", "fn alpha() {}\n"),
        ("src/b.rs", "fn beta() {}\n"),
    ];
    let (search, fs) = trace_search(files, Vec::new(), false);
    for query in ["src/a.rs", "alpha"] {
        let text = trace_answer(&search, &fs, query, None);
        assert!(!text.contains("also changed with:"), "{query}: {text}");
    }
}

#[test]
fn time_budgeted_cochange_builds_in_background_and_serves_next_call() {
    use std::sync::{Condvar, Mutex};
    use std::time::{Duration, Instant};

    struct SlowProvider {
        commits: Vec<CommitRecord>,
        release: Arc<(Mutex<bool>, Condvar)>,
        calls: AtomicUsize,
        max_seen: AtomicUsize,
    }
    impl GitHistoryProvider for SlowProvider {
        fn head_fingerprint(&self, _root: &str) -> Option<String> {
            Some("deadbeef".into())
        }
        fn recent_commits(&self, _root: &str, max_commits: usize) -> Option<Vec<CommitRecord>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.max_seen.store(max_commits, Ordering::Release);
            let (lock, cv) = &*self.release;
            let mut ready = lock.lock().unwrap();
            while !*ready {
                ready = cv.wait(ready).unwrap();
            }
            Some(self.commits.clone())
        }
        fn cochange_wait_budget(&self) -> Option<Duration> {
            Some(Duration::from_millis(25))
        }
        fn cochange_max_commits(&self) -> usize {
            42
        }
    }

    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let commits: Vec<CommitRecord> = (0..3)
        .map(|k| plain(&format!("c{k}"), &["src/a.rs", "src/b.rs"]))
        .collect();
    let provider = Arc::new(SlowProvider {
        commits,
        release: Arc::clone(&release),
        calls: AtomicUsize::new(0),
        max_seen: AtomicUsize::new(0),
    });
    let files = [
        ("/w/src/a.rs", "fn alpha() {}\n"),
        ("/w/src/b.rs", "fn beta() {}\n"),
    ];
    let mut search = WorkspaceCodeSearch::new("/w")
        .unwrap()
        .with_git_history(provider.clone());
    search.index_workspace(&MemFs::new(&files), None).unwrap();

    // First call returns promptly within budget while the single background build continues.
    let start = Instant::now();
    let first = search.also_changed_with("src/a.rs", 5, |_| true);
    assert!(first.is_empty());
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "first call stalled for {:?}",
        start.elapsed()
    );

    // Concurrent second call while still building does not spawn a duplicate git log.
    let second = search.also_changed_with("src/a.rs", 5, |_| true);
    assert!(second.is_empty());

    // Release background builder and confirm the next call hits the completed cache immediately.
    {
        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut peers = Vec::new();
    while Instant::now() < deadline {
        peers = search.also_changed_with("src/a.rs", 5, |_| true);
        if !peers.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(paths(&peers), vec!["src/b.rs"]);
    assert_eq!(provider.calls.load(Ordering::Acquire), 1);
    assert_eq!(provider.max_seen.load(Ordering::Acquire), 42);
}
