//! Structured git diff selection, scoped impact and bounded rendering through code_search.

use std::sync::{Arc, RwLock};

use crate::FsError;
use serde_json::{Value, json};

use super::diff::diff_changed_paths;
use super::trace::TRACE_MAX_BYTES;
use super::{
    CODE_SEARCH, CodeSearchArgs, CodeSearchCache, ReadPolicy, Scope, ToolCall, WorkspaceCodeSearch,
    code_search_args, run_code_search,
};
use crate::git_history::{
    CommitRecord, DiffSpec, GitHistoryProvider, InMemoryGitHistory, MAX_DIFF_SPEC_BYTES,
};
use crate::pack::fs::test_fs::MemFs;

fn parse(arguments: Value) -> Result<CodeSearchArgs, FsError> {
    let call = ToolCall {
        name: CODE_SEARCH.into(),
        arguments: arguments.to_string(),
    };
    code_search_args(Some(&call)).map(|(_, args)| args)
}

fn indexed(fs: &MemFs, history: Arc<InMemoryGitHistory>) -> RwLock<WorkspaceCodeSearch> {
    let mut search = WorkspaceCodeSearch::new("/w")
        .unwrap()
        .with_git_history(history);
    search.index_workspace(fs, None).unwrap();
    RwLock::new(search)
}

fn answer(
    search: &RwLock<WorkspaceCodeSearch>,
    fs: &MemFs,
    arguments: Value,
    policy: Option<&ReadPolicy>,
) -> String {
    let args = parse(arguments).unwrap();
    run_code_search(
        search,
        &CodeSearchCache::default(),
        &args,
        fs,
        "s",
        policy,
        Some("/w"),
    )
    .expect("diff requests return text")
    .text
}

const WORKING: &str = "--- a/billing.py\n+++ b/billing.py\n@@ -1,2 +1,2 @@\n-def obsolete():\n+def tally_invoice():\n     return 1\n";

const LIB_CHANGE: &str =
    "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-fn old_name() {}\n+fn new_name() {}\n";

#[test]
fn cold_shared_subfolder_uses_the_session_root_for_its_diff() {
    let fs = MemFs::new(&[("/w/pkg/src/lib.rs", "fn new_name() {}\n")]);
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_working_diff("/w", LIB_CHANGE.replace("src/lib.rs", "pkg/src/lib.rs"));
    history.set_working_diff("/w/pkg", LIB_CHANGE);
    let search = RwLock::new(
        WorkspaceCodeSearch::new("/w")
            .unwrap()
            .with_git_history(history),
    );
    let text = run_code_search(
        &search,
        &CodeSearchCache::default(),
        &parse(json!({"diff":"working"})).unwrap(),
        &fs,
        "s",
        None,
        Some("/w/pkg"),
    )
    .unwrap()
    .text;
    assert!(text.contains("src/lib.rs [file blast radius:"), "{text}");
    assert!(text.contains("symbols: new_name"), "{text}");
}

#[test]
fn diff_counts_only_changes_the_backend_confirms() {
    let fs = MemFs::new(&[
        ("/w/billing.py", "def tally_invoice():\n    return 1\n"),
        ("/w/src/lib.rs", "fn new_name() {}\n"),
    ]);
    let history = Arc::new(InMemoryGitHistory::new());
    let search = indexed(&fs, history.clone());
    let fs = fs.refusing("/w/billing.py");
    history.set_working_diff("/w", format!("{WORKING}{LIB_CHANGE}"));
    let text = answer(&search, &fs, json!({"diff":"working","limit":1}), None);
    assert!(
        text.starts_with("diff (working): 1 changed file(s)\n"),
        "{text}"
    );
    assert!(text.contains("src/lib.rs [file blast radius:"), "{text}");
    assert!(
        !text.contains("omitted") && !text.contains("billing.py"),
        "{text}"
    );
    history.set_working_diff("/w", WORKING);
    assert_eq!(
        answer(&search, &fs, json!({"diff":"working"}), None),
        "No in-scope working changes found."
    );
}

#[test]
fn skeleton_and_diff_refresh_external_edits_before_rendering() {
    for args in [
        json!({"mode":"skeleton","diff":"working"}),
        json!({"mode":"skeleton","query":"src/lib.rs"}),
        json!({"diff":"working"}),
    ] {
        // Start each view with its own stale index so it must trigger the refresh itself.
        let fs = MemFs::new(&[("/w/src/lib.rs", "fn old_name() {}\n")]);
        let history = Arc::new(InMemoryGitHistory::new());
        history.set_working_diff("/w", LIB_CHANGE);
        let search = indexed(&fs, history);
        fs.put("/w/src/lib.rs", "fn new_name() {}\n");
        let skeleton = args["mode"] == "skeleton";
        let text = answer(&search, &fs, args, None);
        assert!(text.contains("src/lib.rs"), "{text}");
        if skeleton {
            assert!(text.contains("L1 fn new_name:"), "{text}");
        } else {
            assert!(text.contains("symbols: new_name"), "{text}");
            assert!(text.contains("removed_symbols: 1 removed"), "{text}");
        }
    }
}

#[test]
fn working_in_auto_and_trace_combines_removals_with_the_current_file_impact() {
    let fs = MemFs::new(&[
        ("/w/billing.py", "def tally_invoice():\n    return 1\n"),
        (
            "/w/customer.py",
            "from billing import obsolete\n\ndef total():\n    return obsolete()\n",
        ),
        (
            "/w/tests/test_bill.py",
            "from billing import tally_invoice\n\ndef test_total():\n    assert tally_invoice() == 1\n",
        ),
    ]);
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_working_diff("/w", WORKING);
    let search = indexed(&fs, history);
    for args in [
        json!({"diff":"working"}),
        json!({"diff":"working","mode":"trace"}),
    ] {
        let text = answer(&search, &fs, args, None);
        assert!(text.starts_with("diff (working): 1 changed file(s)\nremoved_symbols: 1 removed (1 still referenced)\n"), "{text}");
        for expected in [
            "obsolete",
            "customer.py:",
            "billing.py [file blast radius:",
            "symbols: tally_invoice",
            "dependents: ",
            "tests: tests/test_bill.py",
        ] {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
    }
}

#[test]
fn a_staged_request_uses_the_index_not_the_working_tree() {
    let fs = MemFs::new(&[
        ("/w/billing.py", "def tally_invoice():\n    return 1\n"),
        ("/w/queued.py", "def queued():\n    pass\n"),
    ]);
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_working_diff("/w", WORKING);
    history.set_staged_diff(
        "/w",
        "--- /dev/null\n+++ b/queued.py\n@@ -0,0 +1,2 @@\n+def queued():\n+    pass\n",
    );
    let search = indexed(&fs, history);
    let staged = answer(&search, &fs, json!({"diff":"staged"}), None);
    assert!(
        staged.starts_with("diff (staged): 1 changed file(s)\n"),
        "{staged}"
    );
    assert!(
        staged.contains("queued.py [file blast radius:") && !staged.contains("billing.py"),
        "{staged}"
    );
    let working = answer(&search, &fs, json!({"diff":"working"}), None);
    assert!(
        working.contains("billing.py [file blast radius:") && !working.contains("queued.py"),
        "{working}"
    );
}

#[test]
fn empty_diffs_and_unavailable_history_are_distinct_non_errors() {
    let fs = MemFs::new(&[("/w/lib.py", "def util():\n    pass\n")]);
    let history = Arc::new(InMemoryGitHistory::new());
    let search = indexed(&fs, history.clone());
    let unavailable =
        "git diff is unavailable in this workspace (pass a unified diff in query instead)";
    assert_eq!(
        answer(&search, &fs, json!({"diff":"working"}), None),
        unavailable
    );
    let no_provider = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    assert_eq!(
        answer(&no_provider, &fs, json!({"diff":"staged"}), None),
        unavailable
    );
    history.set_working_diff("/w", "");
    history.set_staged_diff("/w", "  \n");
    for kind in ["working", "staged"] {
        assert_eq!(
            answer(&search, &fs, json!({"diff":kind}), None),
            format!("No {kind} changes found.")
        );
    }
}

#[test]
fn unavailable_range_identifies_the_selector_and_suggests_verifying_it() {
    let fs = MemFs::new(&[("/w/lib.rs", "")]);
    let search = indexed(&fs, Arc::new(InMemoryGitHistory::new()));
    let text = answer(&search, &fs, json!({"diff":"main..typo-branch"}), None);
    assert!(
        text.starts_with("git diff is unavailable for 'main..typo-branch'"),
        "{text}"
    );
    assert!(
        text.contains("verify the ref/range exists in git"),
        "{text}"
    );
}

#[test]
fn range_reports_missing_worktree_files_but_not_denied_paths() {
    let files = [("/w/src/lib.rs", "fn existing() {}\n")];
    let fs = MemFs::new(&files);
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_ref_diff(
        "/w",
        "main..topic",
        concat!(
            "diff --git a/src/feature.rs b/src/feature.rs\n",
            "--- /dev/null\n+++ b/src/feature.rs\n@@ -0,0 +1 @@\n+fn feature() {}\n",
            "diff --git a/src/private.rs b/src/private.rs\n",
            "--- /dev/null\n+++ b/src/private.rs\n@@ -0,0 +1 @@\n+fn secret() {}\n",
        ),
    );
    let search = indexed(&fs, history);
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/private.rs".into()],
        ..Default::default()
    };
    let refused = MemFs::new(&files).refusing_paths(&["/w/src/private.rs"]);
    for (backend, policy) in [(&fs, Some(&policy)), (&refused, None)] {
        assert_eq!(
            answer(&search, backend, json!({"diff":"main..topic"}), policy),
            "diff (main..topic): 1 changed file(s)\nsrc/feature.rs (not in current worktree)\n"
        );
    }
}

#[test]
fn diff_selectors_accept_refs_ancestry_and_ranges() {
    assert_eq!(DiffSpec::parse("working"), Ok(DiffSpec::Working));
    assert_eq!(DiffSpec::parse("unstaged"), Ok(DiffSpec::Working));
    assert_eq!(DiffSpec::parse("staged"), Ok(DiffSpec::Staged));
    for raw in [
        "HEAD",
        "head",
        "HEAD~2",
        "HEAD^",
        "HEAD~1^2",
        "origin/main",
        "abc1234",
        "0123456789abcdef0123456789abcdef01234567",
        "v1.2.3-rc.1",
        &"a".repeat(MAX_DIFF_SPEC_BYTES),
    ] {
        assert_eq!(DiffSpec::parse(raw), Ok(DiffSpec::Ref(raw.into())));
    }
    for raw in ["origin/main..HEAD", "main...feat/foo", "HEAD~2..HEAD^"] {
        assert_eq!(DiffSpec::parse(raw), Ok(DiffSpec::Range(raw.into())));
    }
}

#[test]
fn diff_selectors_reject_options_malformed_ranges_and_unsupported_git_syntax() {
    for raw in [
        "--output=/tmp/pwn",
        "-p",
        "HEAD --evil",
        "main..-p",
        "main..^HEAD",
        "a..b..c",
        "a...b..c",
        "a....b",
        "..HEAD",
        "HEAD..",
        "...HEAD",
        "HEAD...",
        "HEAD:foo",
        ":!src",
        "HEAD@{0}",
        "@{u}",
        "HEAD^{tree}",
        "",
        "   ",
        " working",
        "HEAD\0",
        "HEAD\n",
        &"x".repeat(MAX_DIFF_SPEC_BYTES + 1),
        "foo/.bar",
        "foo//bar",
        "foo.lock",
        "foo.lock/bar",
        "foo./bar",
        "/foo",
        "foo/",
        "HEAD~x",
        "main...-p",
        "café",
        "foo*",
    ] {
        assert!(DiffSpec::parse(raw).is_err(), "{raw:?}");
    }
}

#[test]
fn range_diff_selects_the_same_files_in_auto_trace_and_skeleton() {
    let fs = MemFs::new(&[("/w/src/lib.rs", "fn new_name() {}\n")]);
    let history = Arc::new(InMemoryGitHistory::new());
    let range = "origin/main..HEAD";
    history.set_ref_diff("/w", range, LIB_CHANGE);
    history.set_working_diff("/w", "");
    let search = indexed(&fs, history.clone());
    for args in [json!({"diff":range}), json!({"diff":range,"mode":"trace"})] {
        let text = answer(&search, &fs, args, None);
        assert!(
            text.starts_with("diff (origin/main..HEAD): 1 changed file(s)\n"),
            "{text}"
        );
        assert!(text.contains("symbols: new_name"), "{text}");
    }
    let text = answer(&search, &fs, json!({"diff":range,"mode":"skeleton"}), None);
    assert!(
        text.contains("src/lib.rs") && text.contains("L1 fn new_name:"),
        "{text}"
    );
    assert_eq!(history.diff_calls(), 3);
    assert_eq!(
        answer(&search, &fs, json!({"diff":"unstaged"}), None),
        "No working changes found."
    );
}

#[test]
fn ref_diff_is_fetched_once_outside_the_index_lock() {
    struct History(
        std::sync::Weak<RwLock<WorkspaceCodeSearch>>,
        InMemoryGitHistory,
    );
    impl GitHistoryProvider for History {
        fn head_fingerprint(&self, _: &str) -> Option<String> {
            None
        }

        fn recent_commits(&self, _: &str, _: usize) -> Option<Vec<CommitRecord>> {
            None
        }

        fn unified_diff_spec(&self, root: &str, spec: &DiffSpec) -> Option<String> {
            assert!(self.0.upgrade().unwrap().try_write().is_ok());
            assert_eq!(self.1.diff_calls(), 0);
            self.1.unified_diff_spec(root, spec)
        }
    }

    let fs = MemFs::new(&[("/w/src/lib.rs", "fn new_name() {}\n")]);
    let search = Arc::new_cyclic(|weak| {
        let history = History(weak.clone(), InMemoryGitHistory::new());
        history.1.set_ref_diff("/w", "HEAD~1", LIB_CHANGE);
        let mut index = WorkspaceCodeSearch::new("/w")
            .unwrap()
            .with_git_history(Arc::new(history));
        index.index_workspace(&fs, None).unwrap();
        RwLock::new(index)
    });
    let text = answer(&search, &fs, json!({"diff":"HEAD~1"}), None);
    assert!(
        text.starts_with("diff (HEAD~1): 1 changed file(s)\n"),
        "{text}"
    );
}

#[test]
fn invalid_diff_requests_are_attributed_to_the_diff_field() {
    for args in [
        json!({"diff":"main..-p"}),
        json!({"diff":"--evil"}),
        json!({"diff":"working","mode":"search"}),
        json!({"diff":"staged","mode":"atlas"}),
        json!({"diff":"working","mode":"slice"}),
        json!({"diff":"working","mode":"trace","to":"target"}),
    ] {
        let error = parse(args).unwrap_err();
        assert_eq!(
            error,
            FsError::invalid_argument("diff", error.message.clone())
        );
    }
}

#[test]
fn glob_and_prefix_intersect_for_both_audit_and_impact() {
    let fs = MemFs::new(&[
        ("/w/src/keep.py", "def kept():\n    pass\n"),
        ("/w/src/skip.rs", "fn skipped() {}\n"),
        ("/w/other/outside.py", "def outside():\n    pass\n"),
    ]);
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_working_diff("/w", concat!(
        "diff --git a/src/keep.py b/src/keep.py\n--- a/src/keep.py\n+++ b/src/keep.py\n",
        "@@ -1,2 +1,2 @@\n-def old_keep():\n+def kept():\n     pass\n",
        "diff --git a/src/skip.rs b/src/skip.rs\n--- a/src/skip.rs\n+++ b/src/skip.rs\n",
        "@@ -1 +1 @@\n-fn old_skip() {}\n+fn skipped() {}\n",
        "diff --git a/other/outside.py b/other/outside.py\n--- a/other/outside.py\n+++ b/other/outside.py\n",
        "@@ -1,2 +1,2 @@\n-def old_outside():\n+def outside():\n     pass\n",
    ));
    let search = indexed(&fs, history);
    let text = answer(
        &search,
        &fs,
        json!({"diff":"working","path_prefix":"src","glob":"*.py"}),
        None,
    );
    assert!(
        text.starts_with("diff (working): 1 changed file(s)\n"),
        "{text}"
    );
    assert!(
        text.contains("old_keep") && text.contains("keep.py [file blast radius:"),
        "{text}"
    );
    assert!(
        !text.contains("skip") && !text.contains("outside"),
        "{text}"
    );
    assert_eq!(
        answer(&search, &fs, json!({"diff":"working","glob":"*.ts"}), None),
        "No in-scope working changes found."
    );
}

#[test]
fn a_denied_change_never_names_its_path_or_symbols_even_in_a_warm_index() {
    let files = [
        ("/w/billing.py", "def tally_invoice():\n    return 1\n"),
        ("/w/private.py", "def secret_now():\n    pass\n"),
    ];
    let fs = MemFs::new(&files);
    let history = Arc::new(InMemoryGitHistory::new());
    let private = "diff --git a/private.py b/private.py\n--- a/private.py\n+++ b/private.py\n@@ -1,2 +1,2 @@\n-def secret_before():\n+def secret_now():\n     pass\n";
    history.set_working_diff("/w", format!("{WORKING}{private}"));
    let search = indexed(&fs, history.clone());
    let policy = ReadPolicy {
        read_denies: vec!["/w/private.py".into()],
        ..Default::default()
    };
    let refused = MemFs::new(&files).refusing_paths(&["/w/private.py"]);
    for (backend, policy) in [(&fs, Some(&policy)), (&refused, None)] {
        let text = answer(&search, backend, json!({"diff":"working"}), policy);
        assert!(text.contains("billing.py [file blast radius:"), "{text}");
        assert!(
            !text.contains("private") && !text.contains("secret"),
            "{text}"
        );
    }
    history.set_working_diff("/w", private);
    assert_eq!(
        answer(&search, &refused, json!({"diff":"working"}), None),
        "No in-scope working changes found."
    );
}

#[test]
fn changed_paths_preserve_order_across_deletions_renames_and_header_only_records() {
    let fs = MemFs::new(&[("/w/new.py", "def new():\n    pass\n")]);
    let search = WorkspaceCodeSearch::new("/w").unwrap();
    let scope = Scope::new(None, &[], None, &fs);
    let diff = concat!(
        "--- a/deleted.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-def gone(): pass\n",
        "diff --git a/old.py b/new.py\nsimilarity index 100%\nrename from old.py\nrename to new.py\n",
        "diff --git a/new.py b/new.py\n--- a/new.py\n+++ b/new.py\n",
        "diff --git a/other.py b/moved.py\n--- a/other.py\n+++ b/moved.py\n@@ -1 +1 @@\n-old\n+new\n",
        "diff --git a/empty.py b/empty.py\n--- /dev/null\n+++ b/empty.py\n",
    );
    assert_eq!(
        diff_changed_paths(&search, diff, &scope),
        [
            "deleted.py",
            "old.py",
            "new.py",
            "other.py",
            "moved.py",
            "empty.py"
        ]
    );
}

#[test]
fn a_confirmed_deletion_still_reports_removed_symbols_without_a_current_file() {
    let fs = MemFs::new(&[("/w/other.py", "def other():\n    pass\n")]);
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_working_diff(
        "/w",
        "--- a/deleted.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-def retired():\n-    pass\n",
    );
    let search = indexed(&fs, history);
    let reply = run_code_search(
        &search,
        &CodeSearchCache::default(),
        &parse(json!({"diff":"working"})).unwrap(),
        &fs,
        "s",
        None,
        Some("/w"),
    )
    .unwrap();
    let text = &reply.text;
    assert!(
        text.contains("cleanly removed: retired") && !text.contains("file blast radius"),
        "{text}"
    );
    let line = reply
        .blocks
        .iter()
        .find(|block| block.text.contains("cleanly removed: "))
        .unwrap();
    assert!(
        line.provenance.paths().any(|path| path == "deleted.py"),
        "the file it was removed from is named nowhere else: {reply:?}"
    );
}

#[test]
fn the_display_limit_keeps_diff_order_and_large_answers_end_on_whole_lines() {
    let mut files = Vec::new();
    let mut diff = String::new();
    for i in (0..25).rev() {
        let path = format!("module_{i}.py");
        let body = (0..15)
            .map(|j| format!("def func_{i}_{j}_{}():\n    pass\n", "a".repeat(45)))
            .collect::<String>();
        files.push((format!("/w/{path}"), body));
        diff.push_str(&format!(
            "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
        ));
    }
    let fs = MemFs::from_owned(&files);
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_working_diff("/w", diff);
    let search = indexed(&fs, history);
    let limited = answer(&search, &fs, json!({"diff":"working","limit":1}), None);
    assert!(
        limited.starts_with(
            "diff (working): 25 changed file(s)\n24 file(s) omitted by limit\nmodule_24.py "
        ),
        "{limited}"
    );
    assert_eq!(limited.matches("file blast radius").count(), 1);
    let large = answer(&search, &fs, json!({"diff":"working","limit":25}), None);
    assert!(large.len() <= TRACE_MAX_BYTES);
    assert!(large.ends_with(&format!("\n... (truncated at {TRACE_MAX_BYTES} bytes)\n")));
}
