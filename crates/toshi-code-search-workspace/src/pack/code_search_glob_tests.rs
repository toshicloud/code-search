//! Ordered glob semantics and the intersection with the leased, readable search scope.

use serde_json::{Value, json};

use super::glob::CompiledGlobFilter;
use super::*;
use crate::git_history::{CommitRecord, GitHistoryProvider, InMemoryGitHistory};
use crate::pack::fs::test_fs::MemFs;

fn compile(patterns: Value) -> CompiledGlobFilter {
    CompiledGlobFilter::compile(&serde_json::from_value(patterns).unwrap()).unwrap()
}

fn parse(arguments: Value) -> Result<CodeSearchArgs, FsError> {
    let call = ToolCall {
        name: CODE_SEARCH.into(),
        arguments: arguments.to_string(),
    };
    code_search_args(Some(&call)).map(|(_, args)| args)
}

#[test]
fn basename_patterns_match_at_any_depth_but_paths_are_anchored() {
    let any_ts = compile(json!("*.ts"));
    assert!(any_ts.matches("a.ts"));
    assert!(any_ts.matches("packages/core/src/a.ts"));
    assert!(!any_ts.matches("a.rs"));

    for glob in ["packages/core/src/*.ts", "  ././packages/core/src/*.ts  "] {
        let anchored = compile(json!(glob));
        assert!(anchored.matches("packages/core/src/a.ts"));
        assert!(!anchored.matches("packages/core/src/sub/a.ts"));
        assert!(!anchored.matches("other/packages/core/src/a.ts"));
    }
}

#[test]
fn positive_rules_require_a_match_and_the_last_matching_rule_wins() {
    let core = compile(json!(["packages/core/**", "!**/tests/**"]));
    assert!(core.matches("packages/core/src/a.ts"));
    assert!(!core.matches("packages/web/src/a.ts"));
    assert!(!core.matches("packages/core/tests/a.ts"));
    assert!(!core.matches("packages/core/src/tests/a.ts"));

    let generated = compile(json!(["src/**", "!src/gen/**", "src/gen/keep.rs"]));
    assert!(generated.matches("src/lib.rs"));
    assert!(!generated.matches("src/gen/drop.rs"));
    assert!(generated.matches("src/gen/keep.rs"));
}

#[test]
fn exclusion_only_starts_with_all_paths_and_excludes_root_and_nested_tests() {
    let glob = compile(json!(["!**/tests/**"]));
    assert!(glob.matches("src/lib.rs"));
    assert!(!glob.matches("tests/a.rs"));
    assert!(!glob.matches("pkg/tests/b.rs"));
}

#[test]
fn invalid_rules_are_rejected_before_planning_a_search() {
    for glob in json!([
        "",
        "   ",
        "!",
        "!   ",
        "./",
        "! ./",
        [],
        ["src/**", "  "],
        "["
    ])
    .as_array()
    .unwrap()
    {
        let err = parse(json!({"query": "needle", "glob": glob})).unwrap_err();
        assert_eq!(
            err,
            FsError::invalid_argument("glob", err.message.clone()),
            "{glob}"
        );
    }
}

#[test]
fn glob_intersects_prefix_and_sandbox_on_cold_subtrees_and_warm_indexes() {
    let fs = MemFs::new(&[
        ("/w/src/main.rs", "pub fn scope_marker() {}\n"),
        ("/w/src/excluded.rs", "pub fn scope_marker() {}\n"),
        ("/w/src/denied.rs", "pub fn scope_marker() {}\n"),
        ("/w/outside.rs", "pub fn scope_marker() {}\n"),
    ]);
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/denied.rs".into()],
        ..Default::default()
    };
    for mode in ["search", "trace", "atlas"] {
        let args = parse(json!({
            "mode": mode,
            "query": if mode == "atlas" { "" } else { "scope_marker" },
            "path_prefix": "src",
            "glob": ["*.rs", "!src/excluded.rs", "outside.rs", "src/denied.rs"]
        }))
        .unwrap();
        let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
        let cache = CodeSearchCache::default();
        for warm in [false, true] {
            if warm {
                // Include every path in the shared index, even the one the asking session cannot read.
                search.write().unwrap().index_workspace(&fs, None).unwrap();
            }
            let text = run_code_search(&search, &cache, &args, &fs, "s", Some(&policy), Some("/w"))
                .unwrap()
                .text;
            assert!(text.contains("src/main.rs"), "{mode} warm={warm}: {text}");
            for other in ["excluded.rs", "denied.rs", "outside.rs"] {
                assert!(!text.contains(other), "{mode} warm={warm}: {text}");
            }
            if mode == "atlas" {
                assert!(text.contains("1 admitted file"), "{text}");
            }
        }
    }
}

#[test]
fn skeleton_selectors_and_diff_modes_validate_before_execution() {
    for arguments in [
        json!({"mode":"skeleton","glob":"*.ts"}),
        json!({"mode":"skeleton","path_prefix":"src"}),
        json!({"mode":"skeleton","query":"lib.rs"}),
        json!({"mode":"skeleton","diff":"working"}),
        json!({"mode":"trace","diff":"staged"}),
        json!({"diff":"working"}),
    ] {
        parse(arguments).unwrap();
    }
    for (field, arguments) in [
        ("query", json!({"mode":"skeleton","path_prefix":" "})),
        ("query", json!({"glob":"*.ts"})),
        (
            "to",
            json!({"mode":"skeleton","query":"lib.rs","to":"name"}),
        ),
        ("diff", json!({"diff":"--evil"})),
        ("diff", json!({"diff":"working","to":"name"})),
        ("diff", json!({"diff":"working","mode":"search"})),
        ("diff", json!({"diff":"staged","mode":"atlas"})),
        ("diff", json!({"diff":"working","mode":"slice"})),
    ] {
        let err = parse(arguments).unwrap_err();
        assert_eq!(err, FsError::invalid_argument(field, err.message.clone()));
    }
}

#[test]
fn scoped_diff_is_fetched_once_outside_the_lock_even_on_shared_to_session_fallback() {
    struct Provider {
        index: std::sync::Weak<RwLock<WorkspaceCodeSearch>>,
        history: InMemoryGitHistory,
    }

    impl GitHistoryProvider for Provider {
        fn head_fingerprint(&self, _: &str) -> Option<String> {
            None
        }

        fn recent_commits(&self, _: &str, _: usize) -> Option<Vec<CommitRecord>> {
            None
        }

        fn unified_diff(&self, root: &str, staged: bool) -> Option<String> {
            assert!(
                self.index.upgrade().unwrap().try_write().is_ok(),
                "index lock held during git diff"
            );
            assert_eq!(root, "/w");
            assert!(staged);
            self.history.unified_diff(root, staged)
        }
    }

    let history = InMemoryGitHistory::default();
    history.set_staged_diff("/w", "--- a/src/other.rs\n+++ b/src/other.rs\n");
    history.set_repo("/w", "head", vec![]);
    history.set_working_diff("/w", "");
    let search = Arc::new(RwLock::new(WorkspaceCodeSearch::new("/w").unwrap()));
    let provider = Arc::new(Provider {
        index: Arc::downgrade(&search),
        history,
    });
    *search.write().unwrap() = WorkspaceCodeSearch::new("/w")
        .unwrap()
        .with_git_history(provider.clone());
    let fs = MemFs::new(&[("/w/src/other.rs", "fn other() {}\n")]);
    let args = parse(json!({"diff":"staged","path_prefix":"src","glob":"src/main.rs"})).unwrap();
    let text = run_code_search(
        &search,
        &CodeSearchCache::default(),
        &args,
        &fs,
        "s",
        None,
        Some("/w"),
    )
    .unwrap()
    .text;
    assert_eq!(text, "No in-scope staged changes found.");
    assert_eq!(provider.history.diff_calls(), 1);
}
