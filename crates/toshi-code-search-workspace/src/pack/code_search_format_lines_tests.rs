//! Line numbers, compact `Hits:` index and graph-first layout for `code_search` formatting.

use std::sync::RwLock;

use super::super::trace::{Scope, TRACE_MAX_BYTES, format_trace_defs, resolve_auto_defs};
use super::super::{CodeSearchArgs, run_code_search};
use super::extract_auto_locate_tokens;
use super::lines::cap_output_bytes;
use crate::code_search::{CodeSearchCache, WorkspaceCodeSearch};
use crate::pack::fs::test_fs::MemFs;

#[test]
fn byte_cap_only_marks_truncated_answers_and_keeps_whole_lines() {
    let trailer = "... (capped at 64 bytes)";
    let mut exact = "x".repeat(64);
    assert!(!cap_output_bytes(&mut exact, 64, false));
    assert_eq!(exact, "x".repeat(64));
    let mut short = "first\nsecond\n\n".to_owned();
    assert!(!cap_output_bytes(&mut short, 64, false));
    assert_eq!(short, "first\nsecond\n\n");
    assert!(cap_output_bytes(&mut short, 64, true));
    assert_eq!(short, format!("first\nsecond\n{trailer}"));

    let mut lines = format!("first\n{}", "x".repeat(50));
    assert!(cap_output_bytes(&mut lines, 64, true));
    assert_eq!(lines, format!("first\n{trailer}"));
    let first = "x".repeat(64 - trailer.len() - 1);
    let mut boundary = format!("{first}\n{}", "y".repeat(64));
    assert!(cap_output_bytes(&mut boundary, 64, false));
    assert_eq!(boundary, format!("{first}\n{trailer}"));
    assert_eq!(boundary.len(), 64);
}

#[test]
fn byte_cap_falls_back_to_a_utf8_prefix_for_an_overlong_first_line() {
    let trailer = "... (capped at 64 bytes)";
    let prefix = "界".repeat(12);
    let mut line = format!("{prefix}{}", "🚀".repeat(20));
    assert!(cap_output_bytes(&mut line, 64, false));
    assert_eq!(line, format!("{prefix}\n{trailer}"));
    for cap in 0..64 {
        let mut line = "界🚀".repeat(20);
        assert!(cap_output_bytes(&mut line, cap, false));
        assert!(line.len() <= cap, "{cap}: {line}");
    }
}

#[test]
fn run_code_search_sets_done_truncated_accurately_for_max_bytes() {
    let mut body = String::from("pub fn truncation_probe() -> usize {\n");
    for i in 0..30 {
        body.push_str(&format!("    let item_{i} = {i}; // filler line for truncation\n"));
    }
    body.push_str("    item_0\n}\n");
    let fs = MemFs::new(&[("/w/lib.rs", body.as_str())]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let cache = CodeSearchCache::default();

    let capped_args = CodeSearchArgs {
        query: "truncation_probe".into(),
        max_bytes: Some(256),
        ..Default::default()
    };
    let capped = run_code_search(&search, &cache, &capped_args, &fs, "s", None, Some("/w"))
        .expect("capped search succeeds");
    assert!(capped.truncated, "expected truncated=true: {:?}", capped.text);
    assert!(capped.text.contains("... (capped at 256 bytes)"));

    let full_args = CodeSearchArgs {
        query: "truncation_probe".into(),
        max_bytes: Some(16_384),
        ..Default::default()
    };
    let full = run_code_search(&search, &cache, &full_args, &fs, "s", None, Some("/w"))
        .expect("uncapped search succeeds");
    assert!(!full.truncated, "expected truncated=false: {:?}", full.text);
}

fn answer(files: Vec<(String, String)>, query: &str, mode: Option<&str>) -> String {
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, content)| (path.as_str(), content.as_str()))
        .collect();
    let fs = MemFs::new(&refs);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let args = CodeSearchArgs {
        query: query.to_owned(),
        mode: mode.map(str::to_owned),
        ..CodeSearchArgs::default()
    };
    run_code_search(
        &search,
        &CodeSearchCache::default(),
        &args,
        &fs,
        "s",
        None,
        Some("/w"),
    )
    .expect("answered")
    .text
}

fn long_needle_source() -> String {
    let mut source = String::from("pub fn long_needle() {\n");
    for line in 1..=43 {
        source.push_str(&format!("    let v{line} = {line};\n"));
    }
    source.push_str("}\n");
    source
}

fn long_parse_source() -> String {
    let mut source = String::from("pub fn parse() -> usize {\n");
    for line in 0..30 {
        source.push_str(&format!(
            "    let padding_{line:02} = \"{}\";\n",
            "x".repeat(80)
        ));
    }
    source.push_str("    0\n}\n");
    source
}

#[test]
fn every_rendered_body_kind_carries_exact_one_based_line_numbers() {
    let widened = vec![
        ("/w/src/a.rs".to_owned(), long_needle_source()),
        ("/w/src/b.rs".to_owned(), long_needle_source()),
    ];
    let text = answer(widened, "long_needle", Some("search"));
    let second_at = text.find("\nsrc/b.rs:").expect("second widened hit");
    let second = &text[second_at..];
    assert!(
        second.contains("\n1: pub fn long_needle() {\n2:     let v1 = 1;\n"),
        "{text}"
    );
    assert!(
        second.contains("\n17:     let v16 = 16;\n"),
        "widened window ends at source line 17: {text}"
    );

    let related_files = vec![
        (
            "/w/src/def.rs".to_owned(),
            "pub fn ResolveGate() -> u32 {\n    1\n}\n".to_owned(),
        ),
        (
            "/w/src/other.rs".to_owned(),
            "pub fn other() -> u32 {\n    let note = 1;\n    ResolveGate()\n}\n".to_owned(),
        ),
    ];
    let auto = answer(related_files, "ResolveGate", None);
    let related_at = auto
        .find("Related search hits:\n")
        .expect("related section");
    let related = &auto[related_at..];
    assert!(related.contains("\nsrc/other.rs:"), "{auto}");
    assert!(
        related.contains("3:     ResolveGate()"),
        "related hit carries exact line 3: {auto}"
    );

    let verbatim = vec![(
        "/w/src/verbatim.rs".to_owned(),
        "pub fn verbatim_target() -> u32 {\n    7\n}\n".to_owned(),
    )];
    let traced_verbatim = answer(verbatim, "verbatim_target", Some("trace"));
    assert!(
        traced_verbatim.contains("1: pub fn verbatim_target() -> u32 {\n2:     7\n3: }\n"),
        "{traced_verbatim}"
    );

    let mut folded_source = String::from("pub fn folded_target() -> usize {\n");
    for line in 1..=58 {
        folded_source.push_str(&format!("    let v{line} = {line};\n"));
    }
    folded_source.push_str("    total\n}\n");
    let folded = vec![("/w/src/folded.rs".to_owned(), folded_source)];
    let traced_folded = answer(folded, "folded_target", Some("trace"));
    assert!(
        traced_folded.contains("1: pub fn folded_target() -> usize {\n"),
        "{traced_folded}"
    );
    assert!(
        traced_folded.contains("60:     total\n61: }\n"),
        "closed folded body keeps exact end lines: {traced_folded}"
    );
    assert!(
        traced_folded.contains("// ... 53 lines (L7-59: let v6 = 6;)"),
        "{traced_folded}"
    );
}

#[test]
fn graph_lines_precede_long_bodies_in_search_and_trace() {
    let mut files = vec![("/w/src/text.rs".to_owned(), long_parse_source())];
    for i in 0..2 {
        files.push((
            format!("/w/src/caller{i}.rs"),
            format!("pub fn caller{i}() -> usize {{\n    parse()\n}}\n"),
        ));
    }
    files.push((
        "/w/tests/parse_test.rs".to_owned(),
        "#[test]\nfn parse_test() {\n    assert_eq!(parse(), 0);\n}\n".to_owned(),
    ));
    for mode in [Some("search"), Some("trace")] {
        let text = answer(files.clone(), "parse", mode);
        let head = &text[..1700.min(text.len())];
        assert!(
            head.contains("callers: "),
            "{mode:?} graph before long body: {head}"
        );
        assert!(
            head.contains("tests: "),
            "{mode:?} graph before long body: {head}"
        );
        assert!(
            head.contains("caller_check: complete"),
            "{mode:?} graph before long body: {head}"
        );
        let body_at = text
            .find("1: pub fn parse() -> usize {")
            .expect("numbered long body");
        assert!(
            text.find("callers: ").unwrap() < body_at,
            "{mode:?}: {text}"
        );
        assert!(text.find("tests: ").unwrap() < body_at, "{mode:?}: {text}");
        assert!(
            text.find("caller_check: complete").unwrap() < body_at,
            "{mode:?}: {text}"
        );
    }
}

#[test]
fn hits_index_leads_multi_hit_search_and_is_omitted_for_one_hit_or_a_disambig_header() {
    let multi = vec![
        (
            "/w/src/a.rs".to_owned(),
            "pub fn alpha_token() -> u32 {\n    1\n}\n".to_owned(),
        ),
        (
            "/w/src/b.rs".to_owned(),
            "pub fn beta_caller() -> u32 {\n    alpha_token()\n}\n".to_owned(),
        ),
    ];
    let text = answer(multi, "alpha_token", Some("search"));
    assert!(
        text.starts_with("Hits:\n  1. src/a.rs:1-3 [alpha_token]\n"),
        "{text}"
    );
    assert!(text.contains("\n  2. src/b.rs:"), "{text}");
    let header = text
        .find("\nsrc/a.rs:1-3 (score ")
        .expect("first hit header");
    let body = text
        .find("1: pub fn alpha_token() -> u32 {\n2:     1\n3: }\n")
        .expect("first hit numbered body");
    assert!(header < body, "{text}");
    assert!(
        !text[..header].contains("pub fn alpha_token"),
        "hit #1 body follows the index: {text}"
    );

    let single = vec![(
        "/w/src/only.rs".to_owned(),
        "pub fn solo_token() -> u32 {\n    9\n}\n".to_owned(),
    )];
    let one = answer(single, "solo_token", Some("search"));
    assert!(one.starts_with("src/only.rs:1-3 (score "), "{one}");
    assert!(!one.contains("Hits:\n"), "{one}");

    let namesakes = vec![(
        "/w/src/pair.rs".to_owned(),
        "pub struct Alpha;\nimpl Alpha {\n    pub fn default_for_call(&self) -> Self {\n        Self\n    }\n}\npub struct Beta;\nimpl Beta {\n    pub fn default_for_call(&self) -> Self {\n        Self\n    }\n}\n".to_owned(),
    )];
    let disambig = answer(namesakes, "default_for_call", Some("search"));
    assert!(disambig.contains("2 comparable defs:"), "{disambig}");
    assert!(!disambig.contains("Hits:\n"), "{disambig}");
}

#[test]
fn tight_multi_definition_trace_trims_body_while_preserving_head_callers_tests_and_caller_check() {
    let mut second = String::from("pub fn second_step() -> u32 {\n");
    for line in 0..40 {
        second.push_str(&format!("    let padding_value_{line} = {line};\n"));
    }
    second.push_str("    2\n}\n");
    let files = [
        (
            "/w/src/first.rs".to_owned(),
            "pub fn first_step() -> u32 {\n    second_step()\n}\n".to_owned(),
        ),
        ("/w/src/second.rs".to_owned(), second),
        (
            "/w/tests/second_test.rs".to_owned(),
            "#[test]\nfn second_check() {\n    assert_eq!(second_step(), 2);\n}\n".to_owned(),
        ),
    ];
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, content)| (path.as_str(), content.as_str()))
        .collect();
    let fs = MemFs::new(&refs);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    search.index_workspace(&fs, None).expect("indexed");
    let scope = Scope::new(None, &[], None, &fs);
    let tokens = extract_auto_locate_tokens("first_step second_step");
    let defs = resolve_auto_defs(&search, &tokens, 10, &scope);
    assert_eq!(defs.len(), 2, "{defs:?}");
    let full = format_trace_defs(
        &search,
        &defs,
        "first_step second_step",
        "",
        &scope,
        TRACE_MAX_BYTES,
    );
    // Trace reserves (MAX_VERIFY_COMMANDS + 2) * LINE_BYTES = 1200 bytes for its trailer; + 900 leaves
    // the second definition enough for its graph and a trimmed body.
    let budget = full.find("\nsrc/second.rs:").expect("second header") + 1200 + 900;
    let trimmed = format_trace_defs(&search, &defs, "first_step second_step", "", &scope, budget);
    assert!(
        trimmed.len() <= budget,
        "{} bytes over {budget}: {trimmed}",
        trimmed.len()
    );
    assert!(
        trimmed.contains("src/first.rs:1-3 [function first_step]\n"),
        "{trimmed}"
    );
    let second_at = trimmed
        .find("src/second.rs:1-")
        .expect("second header kept");
    let second = &trimmed[second_at..];
    assert!(
        second.contains("callers: src/first.rs:2 first_step"),
        "{trimmed}"
    );
    assert!(
        second.contains("tests: tests/second_test.rs:3 second_check"),
        "{trimmed}"
    );
    let check_at = second
        .find("caller_check: complete")
        .expect("caller_check kept");
    let body_at = second
        .find("1: pub fn second_step() -> u32 {\n")
        .expect("numbered body head");
    assert!(
        check_at < body_at,
        "head, callers, tests and caller_check precede the body: {trimmed}"
    );
    assert!(
        second.contains("padding_value_0"),
        "trimmed body keeps its first lines: {trimmed}"
    );
    assert!(
        !second.contains("padding_value_39"),
        "long body was trimmed: {trimmed}"
    );
}
