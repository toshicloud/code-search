//! Behavioral tests for confidence-shaped disambiguation: upfront namesake signature tables in search and trace,
//! broad-result (`>5`) directory rollups with concrete `glob=` narrowing hints, trace namesake overflow notes, and
//! no false namesake header on multi-symbol trace queries.

use std::sync::RwLock;

use crate::ReadPolicy;

use crate::code_search::{CodeSearchCache, WorkspaceCodeSearch};
use crate::pack::code_search::{CodeSearchArgs, run_code_search};
use crate::pack::fs::test_fs::MemFs;

fn answer(
    files: &[(&str, &str)],
    query: &str,
    mode: Option<&str>,
    limit: Option<u64>,
    policy: Option<&ReadPolicy>,
) -> String {
    let fs = MemFs::new(files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let args = CodeSearchArgs {
        query: query.to_owned(),
        mode: mode.map(str::to_owned),
        limit,
        ..CodeSearchArgs::default()
    };
    run_code_search(
        &search,
        &CodeSearchCache::default(),
        &args,
        &fs,
        "s",
        policy,
        Some("/w"),
    )
    .expect("answered")
    .text
}

fn search(files: &[(&str, &str)], query: &str, limit: Option<u64>) -> String {
    answer(files, query, None, limit, None)
}

fn trace(files: &[(&str, &str)], query: &str, policy: Option<&ReadPolicy>) -> String {
    answer(files, query, Some("trace"), None, policy)
}

#[test]
fn unique_match_keeps_its_body_callers_and_tests_with_no_namesake_header() {
    let files = [
        (
            "/w/src/def.rs",
            "pub fn unique_target() -> u32 {\n    1\n}\n",
        ),
        (
            "/w/src/user.rs",
            "pub fn user() -> u32 {\n    unique_target()\n}\n",
        ),
        (
            "/w/tests/def_test.rs",
            "#[test]\nfn unique_target_check() {\n    assert_eq!(unique_target(), 1);\n}\n",
        ),
    ];
    let text = answer(&files, "unique_target", Some("search"), None, None);
    assert!(!text.contains("definitions of"), "{text}");
    assert!(!text.contains("comparable defs"), "{text}");
    assert!(
        text.starts_with("Hits:\n  1. src/def.rs:1-3 [unique_target]\n  2. tests/def_test.rs:1-4 [unique_target_check]\n  3. src/user.rs:1-3\n\n\nsrc/def.rs:1-3 (score "),
        "{text}"
    );
    assert!(
        text.contains("1: pub fn unique_target() -> u32 {"),
        "{text}"
    );
    assert!(text.contains("callers: src/user.rs:2 user"), "{text}");
    assert!(
        text.contains("tests: tests/def_test.rs:3 unique_target_check"),
        "{text}"
    );
}

#[test]
fn same_file_namesakes_show_both_definitions_up_front_in_search() {
    let source = "pub struct Alpha;\nimpl Alpha {\n    pub fn default_for_call(&self) -> Self {\n        Self\n    }\n}\npub struct Beta;\nimpl Beta {\n    pub fn default_for_call(&self) -> Self {\n        Self\n    }\n}\n";
    let files = [("/w/src/pair.rs", source)];
    let text = search(&files, "default_for_call", Some(1));
    assert!(text.contains("2 comparable defs:"), "{text}");
    let first = text.find("src/pair.rs:3").expect("first namesake row");
    let second = text.find("src/pair.rs:9").expect("second namesake row");
    let hit = text.find(" (score ").expect("a hit header");
    assert!(
        first < hit && second < hit,
        "namesake rows must be up front:\n{text}"
    );
    assert!(text.contains("Alpha::default_for_call"), "{text}");
    assert!(text.contains("Beta::default_for_call"), "{text}");
    assert!(
        text.contains("3:     pub fn default_for_call(&self) -> Self {"),
        "{text}"
    );
}

#[test]
fn cross_file_snake_case_namesakes_show_both_definitions_up_front_in_search_and_trace() {
    let files = [
        (
            "/w/src/approval.rs",
            "pub struct Approval;\nimpl Approval {\n    pub fn default_for_call(&self) -> Self {\n        Self\n    }\n}\n",
        ),
        (
            "/w/src/policy.rs",
            "pub enum PolicyMode {\n    Auto,\n}\nimpl PolicyMode {\n    pub fn default_for_call(&self) -> Self {\n        Self::Auto\n    }\n}\n",
        ),
    ];
    let searched = search(&files, "default_for_call", Some(1));
    assert!(searched.contains("2 comparable defs:"), "{searched}");
    assert!(searched.contains("src/approval.rs:3"), "{searched}");
    assert!(searched.contains("src/policy.rs:5"), "{searched}");
    let hit = searched.find(" (score ").expect("a hit header");
    assert!(
        searched.find("src/approval.rs:3").expect("first row") < hit,
        "{searched}"
    );
    assert!(
        searched.find("src/policy.rs:5").expect("second row") < hit,
        "{searched}"
    );

    let traced = trace(&files, "default_for_call", None);
    assert!(
        traced.starts_with("2 definitions of default_for_call"),
        "{traced}"
    );
    assert!(
        traced.contains("src/approval.rs:3 [fn Approval] pub fn default_for_call(&self) -> Self {"),
        "{traced}"
    );
    assert!(
        traced.contains("src/policy.rs:5 [fn PolicyMode] pub fn default_for_call(&self) -> Self {"),
        "{traced}"
    );
}

#[test]
fn more_than_five_search_matches_emit_directory_rollup_and_glob_hint() {
    let mut files = Vec::new();
    for i in 0..7 {
        files.push((format!("/w/src/f{i}.rs"), "pub fn broad_call() {}\n"));
    }
    let owned: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), *text))
        .collect();
    let all_shown = search(&owned, "broad_call", None);
    assert!(
        all_shown.contains("7 matches across src/ (7); narrow with glob=\"src/**\""),
        "{all_shown}"
    );
    assert!(!all_shown.contains("more matches"), "{all_shown}");
    assert!(!all_shown.contains("comparable defs"), "{all_shown}");

    let mut many = Vec::new();
    for i in 0..12 {
        many.push((format!("/w/src/f{i}.rs"), "pub fn many_call() {}\n"));
    }
    let owned_many: Vec<(&str, &str)> = many
        .iter()
        .map(|(path, text)| (path.as_str(), *text))
        .collect();
    let truncated = search(&owned_many, "many_call", None);
    assert!(
        truncated.contains("dirs (12 total, 2 dropped): src/ (12); narrow with glob=\"src/**\""),
        "{truncated}"
    );
    assert!(
        truncated.contains("... +2 more matches across src/ (2); narrow with path_prefix"),
        "{truncated}"
    );
}

#[test]
fn broad_search_hint_never_leaks_denied_paths() {
    let mut files = Vec::new();
    for i in 0..6 {
        files.push((format!("/w/src/safe/f{i}.rs"), "pub fn safe_call() {}\n"));
    }
    for i in 0..2 {
        files.push((
            format!("/w/src/secret/hidden{i}.rs"),
            "pub fn safe_call() {}\n",
        ));
    }
    let owned: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), *text))
        .collect();
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/secret".into()],
        ..Default::default()
    };
    let text = answer(&owned, "safe_call", None, Some(3), Some(&policy));
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("dirs (6 total,"), "{text}");
    assert!(text.contains("narrow with glob=\"src/safe/**\""), "{text}");
}

#[test]
fn trace_namesake_overflow_reports_total_directory_groups_and_glob_without_leaking_denied_paths() {
    let mut files = Vec::new();
    for i in 0..4 {
        files.push((
            format!("/w/src/alpha/f{i}.rs"),
            "pub fn evaluate_call() -> u32 {\n    1\n}\n",
        ));
    }
    for i in 0..3 {
        files.push((
            format!("/w/src/beta/f{i}.rs"),
            "pub fn evaluate_call() -> u32 {\n    2\n}\n",
        ));
    }
    files.push((
        "/w/src/secret/leak.rs".to_owned(),
        "pub fn evaluate_call() -> u32 {\n    3\n}\n",
    ));
    let owned: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), *text))
        .collect();
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/secret".into()],
        ..Default::default()
    };
    let text = trace(&owned, "evaluate_call", Some(&policy));
    assert!(text.starts_with("7 definitions of evaluate_call"), "{text}");
    assert!(
        text.contains("... +2 more definitions of evaluate_call across "),
        "{text}"
    );
    assert!(text.contains("narrow with glob=\""), "{text}");
    assert!(
        text.contains("src/alpha/") || text.contains("src/beta/"),
        "{text}"
    );
    assert!(!text.contains("secret"), "{text}");
}

#[test]
fn multi_symbol_trace_does_not_trigger_the_single_symbol_namesake_header() {
    let files = [
        ("/w/src/a.rs", "pub fn alpha() {}\n"),
        ("/w/src/b.rs", "pub fn beta() {}\n"),
    ];
    let text = trace(&files, "alpha, beta()", None);
    assert!(!text.contains("definitions of"), "{text}");
    assert!(!text.contains("comparable defs"), "{text}");
    assert!(
        text.contains("src/a.rs") && text.contains("src/b.rs"),
        "{text}"
    );
}

#[test]
fn drifted_namesake_refreshes_and_keeps_both_definitions_in_trace() {
    let files = [
        (
            "/w/src/approval.rs",
            "pub struct Approval;
impl Approval {
    pub fn default_for_call(&self) -> Self {
        Self
    }
}
",
        ),
        (
            "/w/src/policy.rs",
            "pub enum PolicyMode {
    Auto,
}
impl PolicyMode {
    pub fn default_for_call(&self) -> Self {
        Self::Auto
    }
}
",
        ),
    ];
    let fs = MemFs::new(&files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let cache = CodeSearchCache::default();
    let warm = CodeSearchArgs {
        query: "default_for_call".to_owned(),
        ..CodeSearchArgs::default()
    };
    let _ =
        run_code_search(&search, &cache, &warm, &fs, "s", None, Some("/w")).expect("warm index");
    fs.put(
        "/w/src/approval.rs",
        "pub struct Approval;\nimpl Approval {\n    pub fn default_for_call(&self) -> Self {\n        // refreshed_approval_body_marker\n        Self\n    }\n}\n",
    );
    let args = CodeSearchArgs {
        query: "default_for_call".to_owned(),
        mode: Some("trace".to_owned()),
        ..CodeSearchArgs::default()
    };
    let text = run_code_search(&search, &cache, &args, &fs, "s", None, Some("/w"))
        .expect("trace answer")
        .text;
    assert!(
        text.starts_with("2 definitions of default_for_call"),
        "{text}"
    );
    assert!(text.contains("src/approval.rs:3 [fn Approval]"), "{text}");
    assert!(text.contains("src/policy.rs:5 [fn PolicyMode]"), "{text}");
    assert!(text.contains("// refreshed_approval_body_marker"), "{text}");
}

#[test]
fn trace_limit_one_still_shows_namesake_table_and_overflow_rollup() {
    let files = [
        (
            "/w/src/approval.rs",
            "pub struct Approval;
impl Approval {
    pub fn default_for_call(&self) -> Self {
        Self
    }
}
",
        ),
        (
            "/w/src/policy.rs",
            "pub enum PolicyMode {
    Auto,
}
impl PolicyMode {
    pub fn default_for_call(&self) -> Self {
        Self::Auto
    }
}
",
        ),
    ];
    let text = answer(&files, "default_for_call", Some("trace"), Some(1), None);
    assert!(text.contains("2 definitions of default_for_call"), "{text}");
    assert!(
        text.contains("src/approval.rs:3 [fn Approval] pub fn default_for_call(&self) -> Self {"),
        "{text}"
    );
    assert!(
        text.contains("src/policy.rs:5 [fn PolicyMode] pub fn default_for_call(&self) -> Self {"),
        "{text}"
    );
    assert!(
        text.contains("... +1 more definitions of default_for_call across "),
        "{text}"
    );
    assert!(text.contains("narrow with glob=\""), "{text}");
}

#[test]
fn bare_generic_parse_with_same_file_namesakes_emits_upfront_rows_before_hit_body() {
    let source = "pub struct A;\nimpl A {\n    pub fn parse(&self) -> usize { 1 }\n}\npub struct B;\nimpl B {\n    pub fn parse(&self) -> usize { 2 }\n}\n";
    let text = search(&[("/w/src/lib.rs", source)], "parse", Some(1));
    assert!(text.contains("2 comparable defs:"), "{text}");
    let first = text
        .find(" 1. A::parse  src/lib.rs:3  pub fn parse(&self) -> usize { 1 }")
        .expect("A::parse row");
    let second = text
        .find(" 2. B::parse  src/lib.rs:7  pub fn parse(&self) -> usize { 2 }")
        .expect("B::parse row");
    let hit = text.find(" (score ").expect("a hit header");
    assert!(
        first < hit && second < hit,
        "namesake rows must appear before the hit body:\n{text}"
    );
}

// Keep the policy type referenced when no test uses it under a feature gate.
#[allow(dead_code)]
fn _policy_type_marker(_: &ReadPolicy) {}
