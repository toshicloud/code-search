//! Compound auto-locate: where no mode is named, a query naming several symbols is traced, a query naming
//! none (or one bare snake_case name) keeps the ranked search answer, and an explicit search never traces.

use std::sync::RwLock;

use crate::ReadPolicy;

use super::format::{extract_auto_locate_tokens, format_code_search};
use super::trace::{Scope, TRACE_MAX_BYTES, format_trace_defs, resolve_auto_defs};
use super::{CodeSearchArgs, kept_hits, run_code_search};
use crate::code_search::{CodeSearchCache, WorkspaceCodeSearch};
use crate::pack::fs::test_fs::MemFs;

fn owned(files: &[(&str, &str)]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|(at, text)| ((*at).to_owned(), (*text).to_owned()))
        .collect()
}

fn answered(
    files: &[(String, String)],
    args: &CodeSearchArgs,
    policy: Option<&ReadPolicy>,
) -> String {
    let fs = MemFs::from_owned(files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    run_code_search(
        &search,
        &CodeSearchCache::default(),
        args,
        &fs,
        "s",
        policy,
        Some("/w"),
    )
    .expect("answered")
    .text
}

fn ask(files: &[(String, String)], query: &str, mode: Option<&str>) -> String {
    let args = CodeSearchArgs {
        query: query.to_owned(),
        mode: mode.map(str::to_owned),
        ..CodeSearchArgs::default()
    };
    answered(files, &args, None)
}

const POLICY_RS: &str = r#"pub enum PolicyMode {
    Allow,
    Deny,
}

pub struct Gate;

impl Gate {
    pub fn admit(&self, mode: PolicyMode) -> bool {
        matches!(mode, PolicyMode::Allow)
    }
}

pub fn default_for_call() -> bool {
    Gate.admit(PolicyMode::Allow)
}
"#;

fn policy_files() -> Vec<(String, String)> {
    owned(&[
        ("/w/src/policy.rs", POLICY_RS),
        (
            "/w/src/check.rs",
            "pub fn enforce() -> bool {
    Gate.admit(PolicyMode::Deny)
}
",
        ),
        (
            "/w/src/run.rs",
            "pub fn run_policy() -> bool {
    default_for_call()
}
",
        ),
        (
            "/w/src/describe.rs",
            "pub fn describe_policy() -> &'static str {
    \"PolicyMode Gate default_for_call admit policy\"
}
",
        ),
    ])
}

const COMPOUND: &str = "policy Gate admit PolicyMode default_for_call";

#[test]
fn extract_finds_qualified_camel_and_snake_names_and_strips_edge_punctuation() {
    assert_eq!(
        extract_auto_locate_tokens(COMPOUND),
        ["Gate", "PolicyMode", "default_for_call"]
    );
    assert_eq!(
        extract_auto_locate_tokens("Gate::admit and permission.decide"),
        ["Gate::admit", "permission.decide"]
    );
    assert_eq!(
        extract_auto_locate_tokens("\"PolicyMode,\" default_for_call() (Gate) [admit];"),
        ["PolicyMode", "default_for_call", "Gate"]
    );
    assert_eq!(extract_auto_locate_tokens("Gate Gate admit Gate"), ["Gate"]);
    assert_eq!(extract_auto_locate_tokens("PolicyMode"), ["PolicyMode"]);
}

#[test]
fn extract_ignores_prose_stopwords_versions_paths_and_multiline_queries() {
    assert!(extract_auto_locate_tokens("how does token refresh work").is_empty());
    assert!(extract_auto_locate_tokens("What When Where From With Into That Have").is_empty());
    assert_eq!(
        extract_auto_locate_tokens("AND FOR THE TODO NOTE PolicyMode"),
        ["PolicyMode"]
    );
    assert!(extract_auto_locate_tokens("0.1.0 3.14 a..b").is_empty());
    assert!(extract_auto_locate_tokens("PolicyMode\nGate").is_empty());
    assert!(extract_auto_locate_tokens("src/PolicyMode.rs").is_empty());
    assert!(extract_auto_locate_tokens("https://example.com/PolicyMode").is_empty());
    assert!(extract_auto_locate_tokens("").is_empty());
}

#[test]
fn extract_keeps_a_lone_bare_snake_case_query_in_ranked_search() {
    assert!(extract_auto_locate_tokens("long_needle").is_empty());
    assert!(extract_auto_locate_tokens("ledger_total").is_empty());
    assert!(extract_auto_locate_tokens("ledger_total test").is_empty());
    assert_eq!(
        extract_auto_locate_tokens("PolicyMode default_for_call"),
        ["PolicyMode", "default_for_call"]
    );
}

#[test]
fn omitted_mode_traces_a_compound_query_and_appends_unrelated_hits() {
    let text = ask(&policy_files(), COMPOUND, None);
    assert!(
        text.lines()
            .next()
            .is_some_and(|l| l.contains("[struct Gate]") || l.contains("[enum PolicyMode]")),
        "{text}"
    );
    assert!(text.contains("[enum PolicyMode]"), "{text}");
    assert!(text.contains("[struct Gate]"), "{text}");
    assert!(text.contains("default_for_call]"), "{text}");
    assert!(text.contains("impls:"), "{text}");
    assert!(text.contains("admit"), "{text}");
    assert!(text.contains("callers:"), "{text}");
    assert!(text.contains("run_policy"), "{text}");
    assert!(text.contains("Related search hits:"), "{text}");
    let related = text
        .split("Related search hits:")
        .nth(1)
        .expect("related section");
    assert!(related.contains("describe"), "{related}");
    assert!(related.contains(" (score "), "{related}");
    assert!(!related.contains("[enum PolicyMode]"), "{related}");
    assert!(!related.contains("src/policy.rs:"), "{related}");
    assert!(text.len() <= TRACE_MAX_BYTES, "{} bytes", text.len());
}

#[test]
fn omitted_mode_on_a_concept_or_stopword_query_matches_explicit_search() {
    let files = owned(&[(
        "/w/src/lib.rs",
        "pub fn refresh_token() -> &'static str { \"what when where from with into that have\" }\n",
    )]);
    for query in [
        "how does token refresh work",
        "What When Where From With Into That Have",
    ] {
        assert_eq!(
            ask(&files, query, None),
            ask(&files, query, Some("search")),
            "{query}"
        );
    }
}

#[test]
fn explicit_search_never_auto_locates_and_trace_and_invalid_mode_are_unchanged() {
    let files = policy_files();
    for query in [COMPOUND, "PolicyMode"] {
        let text = ask(&files, query, Some("search"));
        assert!(text.contains(" (score "), "{query}: {text}");
        assert!(!text.contains("[enum PolicyMode]"), "{query}: {text}");
        assert!(!text.contains("Related search hits:"), "{query}: {text}");
    }
    let traced = ask(&files, COMPOUND, Some("trace"));
    assert!(traced.contains("[enum PolicyMode]"), "{traced}");
    assert!(!traced.contains("Related search hits:"), "{traced}");
    assert!(traced.len() <= TRACE_MAX_BYTES, "{} bytes", traced.len());

    let args = CodeSearchArgs {
        query: COMPOUND.to_owned(),
        mode: Some("bogus".to_owned()),
        ..CodeSearchArgs::default()
    };
    assert!(args.mode().is_err());
    let fs = MemFs::from_owned(&files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    assert!(
        run_code_search(
            &search,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s",
            None,
            Some("/w")
        )
        .is_err()
    );
}

#[test]
fn auto_locate_never_leaks_sandbox_denied_definitions() {
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/secret".to_owned()],
        ..Default::default()
    };
    let secret = "pub enum PolicyMode { SecretOnlyVariant }\n\npub struct Gate;\n\nimpl Gate {\n    pub fn admit(&self, mode: PolicyMode) -> bool {\n        let _marker = \"secret_marker_xyz\";\n        matches!(mode, PolicyMode::SecretOnlyVariant)\n    }\n}\n\npub fn default_for_call() -> bool {\n    Gate.admit(PolicyMode::SecretOnlyVariant)\n}\n";
    let mut files = policy_files();
    files.push(("/w/src/secret/policy.rs".to_owned(), secret.to_owned()));
    let args = CodeSearchArgs {
        query: COMPOUND.to_owned(),
        ..CodeSearchArgs::default()
    };
    let text = answered(&files, &args, Some(&policy));
    assert!(text.contains("[enum PolicyMode]"), "{text}");
    assert!(!text.contains("secret_marker_xyz"), "{text}");
    assert!(!text.contains("SecretOnlyVariant"), "{text}");
    assert!(!text.contains("src/secret"), "{text}");

    let only_secret = owned(&[
        ("/w/src/secret/policy.rs", secret),
        (
            "/w/src/describe.rs",
            "pub fn describe_policy() -> &'static str { \"PolicyMode Gate default_for_call\" }\n",
        ),
    ]);
    let text = answered(&only_secret, &args, Some(&policy));
    assert!(!text.contains("[enum PolicyMode]"), "{text}");
    assert!(!text.contains("[struct Gate]"), "{text}");
    assert!(!text.contains("secret_marker_xyz"), "{text}");
    assert!(!text.contains("src/secret"), "{text}");
}

#[test]
fn auto_locate_never_leaks_path_prefix_excluded_definitions() {
    let files = owned(&[
        ("/w/src/policy.rs", "pub enum PolicyMode { Allow, Deny }\n"),
        (
            "/w/other/policy.rs",
            "pub struct Gate;\n\nimpl Gate {\n    pub fn admit(&self) -> bool {\n        let _marker = \"other_marker_xyz\";\n        true\n    }\n}\n",
        ),
    ]);
    let args = CodeSearchArgs {
        query: "PolicyMode Gate".to_owned(),
        path_prefix: Some("src".to_owned()),
        ..CodeSearchArgs::default()
    };
    let text = answered(&files, &args, None);
    assert!(text.contains("[enum PolicyMode]"), "{text}");
    assert!(!text.contains("[struct Gate]"), "{text}");
    assert!(!text.contains("other_marker_xyz"), "{text}");
    assert!(!text.contains("other/"), "{text}");
}

fn large_policy_source() -> String {
    let mut source = String::from("pub enum PolicyMode {\n    Allow,\n    Deny,\n");
    for i in 0..30 {
        source.push_str(&format!(
            "    Variant{i}WithAnExtremelyLongDescriptiveNameForFilling,\n"
        ));
    }
    source.push_str("}\n\npub struct Gate;\n\nimpl Gate {\n    pub fn admit(&self, mode: PolicyMode) -> bool {\n");
    for i in 0..30 {
        source.push_str(&format!(
            "        let _filler_gate_{i} = {i} + 111111 + 222222 + 333333 + 444444;\n"
        ));
    }
    source.push_str("        matches!(mode, PolicyMode::Allow)\n    }\n}\n\npub fn default_for_call() -> bool {\n    let _third_def_marker = 424242;\n");
    for i in 0..30 {
        source.push_str(&format!(
            "    let _filler_default_{i} = {i} + 111111 + 222222 + 333333 + 444444;\n"
        ));
    }
    source.push_str("    Gate.admit(PolicyMode::Allow)\n}\n");
    source
}

fn large_files() -> Vec<(String, String)> {
    let mut files = vec![("/w/src/policy.rs".to_owned(), large_policy_source())];
    for i in 0..16 {
        files.push((
            format!("/w/src/caller{i}.rs"),
            format!("pub fn caller_{i}() -> bool {{\n    Gate.admit(PolicyMode::Allow) && default_for_call()\n}}\n"),
        ));
    }
    for i in 0..24 {
        files.push((
            format!("/w/src/related{i:02}.rs"),
            format!(
                "pub fn related_{i}() -> &'static str {{\n    \"PolicyMode Gate default_for_call admit policy\"\n}}\n"
            ),
        ));
    }
    files
}

#[test]
fn auto_locate_stays_within_the_trace_cap_with_large_bodies_and_many_related_hits() {
    let text = ask(&large_files(), COMPOUND, None);
    assert!(
        text.contains("[enum PolicyMode]"),
        "first lines: {}",
        text.lines().take(3).collect::<Vec<_>>().join(" | ")
    );
    assert!(
        text.contains("Related search hits:"),
        "{}",
        text.lines().last().unwrap_or_default()
    );
    assert!(text.len() <= TRACE_MAX_BYTES, "{} bytes", text.len());
}

#[test]
fn omitted_mode_without_leftover_hits_traces_without_a_related_section() {
    let files = owned(&[("/w/src/policy.rs", POLICY_RS)]);
    let text = ask(&files, COMPOUND, None);
    assert!(text.contains("[enum PolicyMode]"), "{text}");
    assert!(text.contains("[struct Gate]"), "{text}");
    assert!(text.contains("default_for_call]"), "{text}");
    assert!(!text.contains("Related search hits:"), "{text}");
    assert!(text.len() <= TRACE_MAX_BYTES, "{} bytes", text.len());
}

#[test]
fn format_trace_defs_honours_the_caller_budget_and_the_full_budget_shows_more() {
    let mut files = vec![("/w/src/policy.rs".to_owned(), large_policy_source())];
    for i in 0..16 {
        files.push((
            format!("/w/src/caller{i}.rs"),
            format!("pub fn caller_{i}() -> bool {{\n    Gate.admit(PolicyMode::Allow) && default_for_call()\n}}\n"),
        ));
    }
    let fs = MemFs::from_owned(&files);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    search.index_workspace(&fs, None).expect("indexed");
    let scope = Scope::new(None, &[], None, &fs);
    let tokens = extract_auto_locate_tokens(COMPOUND);
    let defs = resolve_auto_defs(&search, &tokens, 10, &scope);
    assert_eq!(defs.len(), 3, "{defs:?}");
    let full = format_trace_defs(&search, &defs, COMPOUND, "", &scope, TRACE_MAX_BYTES);
    let reduced = format_trace_defs(&search, &defs, COMPOUND, "", &scope, 2_000);
    assert!(full.len() <= TRACE_MAX_BYTES, "{} bytes", full.len());
    assert!(reduced.len() <= 2_000, "{} bytes", reduced.len());
    assert!(
        full.len() > reduced.len(),
        "{} vs {}",
        full.len(),
        reduced.len()
    );
    assert!(full.contains("_third_def_marker"), "{full}");
}

#[test]
fn auto_locate_drops_related_hits_that_fail_read_back() {
    let files = owned(&[
        ("/w/src/policy.rs", POLICY_RS),
        (
            "/w/src/stale.rs",
            "pub fn describe_stale() -> &'static str {\n    \"PolicyMode Gate default_for_call admit policy\"\n}\n",
        ),
    ]);
    let mut indexed = WorkspaceCodeSearch::new("/w").expect("a root");
    indexed
        .index_workspace(&MemFs::from_owned(&files), None)
        .expect("indexed");
    let args = CodeSearchArgs {
        query: COMPOUND.to_owned(),
        ..CodeSearchArgs::default()
    };
    let hits = kept_hits(&indexed, COMPOUND, args.display_limit(), None, None, &[]);
    assert!(
        hits.iter().any(|hit| hit.path == "src/stale.rs"),
        "{hits:?}"
    );

    let confirming = MemFs::from_owned(&files);
    let scope = Scope::new(None, &[], None, &confirming);
    let text = format_code_search(&indexed, &args, &hits, &scope);
    assert!(text.contains("[enum PolicyMode]"), "{text}");
    assert!(text.contains("Related search hits:"), "{text}");
    assert!(text.contains("src/stale.rs:"), "{text}");

    let refusing = MemFs::from_owned(&files).refusing("/w/src/stale.rs");
    let scope = Scope::new(None, &[], None, &refusing);
    let text = format_code_search(&indexed, &args, &hits, &scope);
    assert!(text.contains("[enum PolicyMode]"), "{text}");
    assert!(!text.contains("Related search hits:"), "{text}");
    assert!(!text.contains("src/stale.rs"), "{text}");
}

#[test]
fn trace_orders_direct_callers_ahead_of_indirect_and_name_tiers() {
    let files = owned(&[
        (
            "/w/src/core/engine.rs",
            "pub struct Engine;\n\nimpl Engine {\n    pub fn dispatch(&self) -> usize { 1 }\n}\n",
        ),
        (
            "/w/src/core/direct.rs",
            "use crate::core::engine::Engine;\n\npub fn exact_call(e: &Engine) -> usize {\n    Engine::dispatch(e)\n}\n",
        ),
        (
            "/w/other/loose.rs",
            "pub fn loose_call(x: &Thing) -> usize {\n    x.dispatch()\n}\n",
        ),
    ]);
    let text = ask(&files, "Engine::dispatch", Some("trace"));
    let callers = text
        .lines()
        .find(|line| line.starts_with("callers: "))
        .expect("callers line");
    let direct_pos = callers
        .find("src/core/direct.rs:4 exact_call")
        .expect("direct caller");
    let name_pos = callers
        .find("other/loose.rs:2 loose_call [name]")
        .expect("name-only caller");
    assert!(
        direct_pos < name_pos,
        "Direct must sort before Name: {callers}"
    );
    assert!(
        !callers.contains("exact_call [indirect]") && !callers.contains("exact_call [name]"),
        "direct caller must stay undecorated: {callers}"
    );
}

#[test]
fn auto_locate_zero_hit_non_ast_trace_emits_bounded_uncertainty() {
    let files = owned(&[("/w/src/lib.rs", "pub fn alpha() {}\n")]);
    let text = ask(&files, "schema.sql", Some("trace"));
    assert!(text.starts_with("No indexed file matches"), "{text}");
    let uline = text
        .lines()
        .find(|line| line.starts_with("uncertainty: "))
        .expect("uncertainty line");
    assert!(uline.contains("not AST-parsed"), "{uline}");
    assert!(uline.chars().count() <= 140, "{uline}");
}

#[test]
fn omitted_mode_auto_locates_lone_snake_case_with_unique_exact_def() {
    let files = owned(&[
        (
            "/w/src/lib.rs",
            "pub fn resolve_widget_id(raw: &str) -> usize {\n    raw.len()\n}\n",
        ),
        (
            "/w/src/caller.rs",
            "use crate::resolve_widget_id;\n\npub fn handle(input: &str) -> usize {\n    resolve_widget_id(input)\n}\n",
        ),
    ]);
    let text = ask(&files, "resolve_widget_id", None);
    assert!(text.contains("[function resolve_widget_id]"), "{text}");
    assert!(text.contains("callers:"), "{text}");
    assert!(text.contains("handle"), "{text}");
    let explicit = ask(&files, "resolve_widget_id", Some("search"));
    assert_ne!(text, explicit, "auto mode should upgrade to auto-locate");
    assert!(explicit.contains(" (score "), "{explicit}");
}

#[test]
fn omitted_mode_keeps_unindexed_lone_snake_case_in_ranked_search() {
    let files = owned(&[(
        "/w/src/lib.rs",
        "pub fn alpha() -> &'static str {\n    \"missing_widget_key\"\n}\n",
    )]);
    let auto = ask(&files, "missing_widget_key", None);
    let explicit = ask(&files, "missing_widget_key", Some("search"));
    assert_eq!(auto, explicit, "unindexed snake_case must stay ranked search");
    assert!(auto.contains(" (score "), "{auto}");
}
