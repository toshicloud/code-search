//! Nearest indexed paths are suggestions, never an exception to session read checks.
use super::super::super::{ReadPolicy, trace::format_trace};
use super::*;
use crate::pack::fs::test_fs::MemFs;

fn indexed(paths: &[&str]) -> (MemFs, WorkspaceCodeSearch) {
    let files: Vec<_> = paths.iter().map(|&path| (path, "fn item() {}\n")).collect();
    let fs = MemFs::at_root("/ws", &files);
    let mut search = WorkspaceCodeSearch::new("/ws").unwrap();
    search.index_workspace(&fs, None).unwrap();
    (fs, search)
}

#[test]
fn parent_suffix_beats_shorter_exact_basename_and_a_wrong_parent_still_matches() {
    let (fs, search) = indexed(&[
        "agent/kernel/policy/src/gate/eval.rs",
        "other/eval.rs",
        "src/policy/gate.rs",
    ]);
    let scope = Scope::new(None, &[], None, &fs);
    for (query, expected) in [
        (
            "eval.rs",
            "other/eval.rs, agent/kernel/policy/src/gate/eval.rs",
        ),
        (
            "src/gate/eval.rs",
            "agent/kernel/policy/src/gate/eval.rs, other/eval.rs",
        ),
        ("src/wrong/gate.rs", "src/policy/gate.rs"),
    ] {
        assert_eq!(
            trace_no_match(&search, query, "", &scope),
            Some(format!(
                "No indexed file matches {query:?}.\nnearest indexed paths: {expected}"
            ))
        );
    }
    assert!(scope.read_back.borrow().is_empty());
}

#[test]
fn trace_only_appends_hints_for_file_like_misses() {
    let (fs, search) = indexed(&["src/code_search.rs", "absent_symbol.rs", "Nope/alpha.rs"]);
    let scope = Scope::new(None, &[], None, &fs);
    assert_eq!(
        trace_no_match(&search, "code_seach.rs", "", &scope).unwrap(),
        "No indexed file matches \"code_seach.rs\".\nnearest indexed paths: src/code_search.rs"
    );
    assert_eq!(
        format_trace(&search, &[], "wrong/alphx", "", &scope),
        "No indexed file matches \"wrong/alphx\".\nnearest indexed paths: Nope/alpha.rs"
    );
    // A nonempty lexical fallback still takes precedence over path hints.
    let fallback = format_trace(&search, &[], "code_seach.rs", "", &scope);
    assert!(
        fallback.contains("ranked lexical matches") && !fallback.contains("nearest indexed paths:")
    );
    for query in [
        "Nope::alpha",
        "absent_symbol",
        "fn foo.rs",
        "https://x/code_search.rs",
        "src/*.rs",
        "a..rs",
        ".rs",
        "x.22",
        "src/foo()",
        "x.abcdefghijkl",
    ] {
        assert!(!looks_like_path(query), "{query}");
        assert_eq!(trace_no_match(&search, query, "", &scope), None);
    }
    assert!(looks_like_path("file.mp3"));
    assert!(looks_like_path(r"src\code_search"));
}

#[test]
fn no_extension_only_or_short_stem_false_matches() {
    let (fs, search) = indexed(&["ok.rs", "src/policy/gate.rs", "src/policy/code_search.rs"]);
    let scope = Scope::new(None, &[], None, &fs);
    for query in [
        "zzzz_no_match_999.rs",
        "src/policy/zzzz_no_match_999.rs",
        "ox.rs",
    ] {
        let args = CodeSearchArgs {
            query: query.into(),
            ..Default::default()
        };
        assert_eq!(
            skeleton_no_match(&search, &args, "", &scope),
            "No matching readable files found for skeleton."
        );
        assert_eq!(trace_no_match(&search, query, "", &scope), None);
    }
}

#[test]
fn denied_gone_refused_drifted_missing_and_already_failed_files_never_surface() {
    let (_, search) = indexed(&[
        "secrets/gate.rs",
        "gone/gate.rs",
        "refused/gate.rs",
        "changed/gate.rs",
        "missing/gate.rs",
        "cached/gate.rs",
        "src/policy/gate.rs",
    ]);
    let fs = MemFs::at_root(
        "/ws",
        &[
            ("secrets/gate.rs", "fn item() {}\n"),
            ("gone/gate.rs", "fn item() {}\n"),
            ("refused/gate.rs", "fn item() {}\n"),
            ("changed/gate.rs", "fn updated() {}\n"),
            ("cached/gate.rs", "fn item() {}\n"),
            ("src/policy/gate.rs", "fn item() {}\n"),
        ],
    )
    .refusing("/ws/refused/gate.rs");
    let policy = ReadPolicy {
        read_denies: vec!["/ws/secrets".into()],
        ..Default::default()
    };
    let gone = ["gone/gate.rs".to_owned()];
    let scope = Scope::new(None, &gone, Some(&policy), &fs);
    scope
        .read_back
        .borrow_mut()
        .insert("cached/gate.rs".into(), false);
    assert_eq!(
        trace_no_match(&search, "gate.rs", "", &scope).unwrap(),
        "No indexed file matches \"gate.rs\".\nnearest indexed paths: src/policy/gate.rs"
    );
    assert_eq!(scope.read_back.borrow().len(), 1);
    let calls = fs.calls().join("\n");
    for excluded in ["secrets", "gone", "cached"] {
        assert!(!calls.contains(excluded), "{calls}");
    }
}

#[test]
fn display_is_under_the_subtree_and_capped_in_deterministic_order() {
    let (fs, search) = indexed(&[
        "f/eval.rs",
        "b/eval.rs",
        "a/eval.rs",
        "c/eval.rs",
        "d/eval.rs",
        "e/eval.rs",
    ]);
    let scope = Scope::new(None, &[], None, &fs);
    let args = CodeSearchArgs {
        query: "unknown, ./EVAL.RS".into(),
        ..Default::default()
    };
    assert_eq!(
        skeleton_no_match(&search, &args, "src/", &scope),
        concat!(
            "No matching readable files found for skeleton.\n",
            "nearest indexed paths: src/a/eval.rs, src/b/eval.rs, src/c/eval.rs, src/d/eval.rs, src/e/eval.rs"
        )
    );
}

#[test]
fn edit_budget_and_scoring_boundaries() {
    assert_eq!(bounded_levenshtein("kitten", "sitting", 2), None);
    assert_eq!(bounded_levenshtein("kitten", "sitting", 3), Some(3));
    assert_eq!(bounded_levenshtein("seach", "search", 1), Some(1));
    for (query, candidate, score) in [
        ("gate.r", "gate.rs", 560),
        ("gate.cpp", "gate.rs", 450),
        ("./src/polcy/", "src/policy/gate.rs", 460),
        ("wrong/policy", "src/policy/gate.rs", 550),
        ("codeSearch.rs", "code_search.rs", 580),
        ("search", "veryLongSearchModule.rs", 430),
        (
            r".\SRC\gate\EVAL.rs",
            "agent/kernel/policy/src/gate/eval.rs",
            1200,
        ),
    ] {
        assert_eq!(
            Parts::new(query).score(&Parts::new(candidate)),
            score,
            "{query}"
        );
    }
}
