//! `mode: "trace"` held to bounded reads and a bounded answer: a caller check past `MAX_CONFIRM_FILES` reads back
//! only its frontier, a file blast radius at most `MAX_IMPACT_CONFIRM` dependents, a type's `impls:` line only
//! files that read back; several names trace together with less detail, one verify block and a byte budget, and a
//! query naming no definition is traced by its one clear best hit or answered as ranked search hits.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use crate::FsError;
use crate::{FsErrorKind as Kind, ReadPolicy};

use super::super::super::fs::{Contents, DigestStatus, Fs, Stat};
use super::super::{
    CodeSearchArgs, CodeSearchServices, Confirmed, confirmed, run_code_search_with,
};
use super::impact::{format_file_impact, format_removed_symbols};
use super::{
    DOWNGRADE_NOTE, MAX_CONFIRM_FILES, SEARCH_CALLER_CHECK_CONFIRM_CAP, Scope, TRACE_MAX_BYTES,
    TRACE_TRAILER_BYTES, fit_trace_bytes, fit_trace_bytes_at, format_trace_defs,
    verified_caller_check, verified_caller_check_with_cap,
};
use crate::code_search::{CodeSearchCache, SearchHit, SymbolGraph, WorkspaceCodeSearch};
use crate::pack::fs::test_fs::MemFs;
use crate::test_reports::TestReportCache;

fn files(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(at, text)| ((*at).to_owned(), (*text).to_owned()))
        .collect()
}

/// An index of `files` below `/w`, walked with no policy.
fn indexed(files: &[(String, String)]) -> RwLock<WorkspaceCodeSearch> {
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    search
        .index_workspace(&MemFs::from_owned(files), None)
        .expect("indexed");
    RwLock::new(search)
}

/// `query`'s `mode: "trace"` answer over `search` read back through `fs`, with `reports` where given.
fn trace(
    search: &RwLock<WorkspaceCodeSearch>,
    fs: &MemFs,
    query: &str,
    reports: Option<&Mutex<TestReportCache>>,
) -> String {
    let cache = CodeSearchCache::default();
    let services = CodeSearchServices {
        test_reports: reports,
        ..CodeSearchServices::indexes(search, &cache)
    };
    let args = CodeSearchArgs {
        query: query.to_owned(),
        mode: Some("trace".to_owned()),
        ..CodeSearchArgs::default()
    };
    run_code_search_with(services, &args, fs, "s", None, Some("/w"))
        .expect("answered")
        .text
}

fn line_of<'t>(text: &'t str, label: &str) -> &'t str {
    text.lines()
        .find(|line| line.starts_with(label))
        .unwrap_or_default()
}

// --- bounded read-back ---------------------------------------------------------------------------------------------

/// `target_fn` in `src/def.rs` and `users` files, each calling it once where no reported graph accounts for it.
fn census_workspace(users: usize) -> Vec<(String, String)> {
    let mut out = files(&[("/w/src/def.rs", "pub fn target_fn() -> u32 {\n    1\n}\n")]);
    out.extend((0..users).map(|i| {
        (
            format!("/w/src/u{i:03}.rs"),
            format!("pub fn user_{i}() -> u32 {{\n    target_fn()\n}}\n"),
        )
    }));
    out
}

#[test]
fn a_caller_check_past_the_file_cap_reads_back_only_its_frontier_and_never_counts_what_it_hides() {
    let workspace = census_workspace(300);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let def = search.find_defs("target_fn", |_| true).remove(0);
    let check = |fs: &MemFs| {
        let scope = Scope::new(None, &[], None, fs);
        verified_caller_check_with_cap(
            &search,
            &scope,
            &def.path,
            &def.def,
            &SymbolGraph::default(),
            256,
        )
    };

    let open = MemFs::from_owned(&workspace);
    let report = check(&open);
    assert!(
        open.source_reads() <= 16,
        "only the frontier is read back: {}",
        open.source_reads()
    );
    assert!(report.scope_capped && !report.complete, "{report:?}");
    assert_eq!(report.frontier.len(), 4, "{report:?}");
    let line = report.format_line(str::to_owned);
    assert!(
        line.contains("scope_capped") && !line.contains("capped_"),
        "no hidden count: {line}"
    );

    // The backend refuses two listed sites' files: neither is named, and confirmed spares take their places.
    let hidden: Vec<String> = report.frontier[..2]
        .iter()
        .map(|site| format!("/w/{}", site.path))
        .collect();
    let refusing = MemFs::from_owned(&workspace)
        .refusing_paths(&hidden.iter().map(String::as_str).collect::<Vec<_>>());
    let report = check(&refusing);
    assert!(refusing.source_reads() <= 16, "{}", refusing.source_reads());
    assert_eq!(report.frontier.len(), 4, "{report:?}");
    let line = report.format_line(str::to_owned);
    for at in &hidden {
        assert!(
            !line.contains(at.trim_start_matches("/w/")),
            "a refused site is never named: {line}"
        );
    }
    assert!(
        line.contains("scope_capped") && !line.contains("capped_"),
        "{line}"
    );
}

#[test]
fn a_capped_empty_frontier_is_unverified_only_when_policy_withholds_an_in_scope_path() {
    let workspace = files(&[
        ("/w/src/def.rs", "pub fn target_fn() {}\n"),
        ("/w/src/other.rs", "fn other() {}\n"),
        ("/w/private/hidden.rs", "fn hidden() {}\n"),
    ]);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let def = search.find_defs("target_fn", |_| true).remove(0);
    let fs = MemFs::from_owned(&workspace);
    let policy = ReadPolicy {
        read_denies: vec!["/w/private/hidden.rs".into()],
        ..Default::default()
    };
    for (prefix, policy, withheld) in [
        (None, None, false),
        (Some("src"), Some(&policy), false),
        (None, Some(&policy), true),
    ] {
        let scope = Scope::new(prefix, &[], policy, &fs);
        let report = verified_caller_check_with_cap(
            &search,
            &scope,
            &def.path,
            &def.def,
            &SymbolGraph::default(),
            1,
        );
        assert!(report.scope_capped && !report.complete, "{report:?}");
        assert_eq!(report.total_open_sites, 0, "{report:?}");
        assert_eq!(report.unverified_files > 0, withheld, "{report:?}");
    }
}

#[test]
fn a_capped_caller_check_drops_the_zero_mention_claim_after_a_failed_callee_read_back() {
    let workspace = files(&[
        ("/w/src/def.rs", "pub fn target_fn() { helper(); }\n"),
        ("/w/src/helper.rs", "pub fn helper() {}\n"),
    ]);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let def = search.find_defs("target_fn", |_| true).remove(0);
    let fs = SpyFs::default().with("/w/src/helper.rs", DigestStatus::Drifted);
    let scope = Scope::new(None, &[], None, &fs);
    let check = || {
        verified_caller_check_with_cap(
            &search,
            &scope,
            &def.path,
            &def.def,
            &SymbolGraph::default(),
            1,
        )
    };
    let clean = check().format_line(str::to_owned);
    assert!(
        clean.contains("scope_capped (0 unaccounted mentions in index; narrow with path_prefix/glob to certify complete)"),
        "{clean}"
    );

    scope.confirm(&search, ["src/helper.rs"]);
    assert!(!scope.read_back_ok("src/helper.rs"));
    let report = check();
    assert!(report.unverified_files > 0, "{report:?}");
    let line = report.format_line(str::to_owned);
    assert!(
        line.contains("scope_capped") && !line.contains("0 unaccounted mentions"),
        "{line}"
    );
}

#[test]
fn a_caller_check_within_the_file_cap_still_reads_back_every_admitted_file() {
    let workspace = census_workspace(3);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let def = search.find_defs("target_fn", |_| true).remove(0);
    let fs = MemFs::from_owned(&workspace);
    let scope = Scope::new(None, &[], None, &fs);
    let report = verified_caller_check(
        &search,
        &scope,
        &def.path,
        &def.def,
        &SymbolGraph::default(),
    );
    assert_eq!(
        fs.source_reads(),
        4,
        "every admitted file is read back once"
    );
    assert!(
        !report.scope_capped && report.total_open_sites == 3,
        "{report:?}"
    );
}

/// `lib.py` and `dependents` files that import and call its `util`.
fn library(dependents: usize) -> Vec<(String, String)> {
    let mut workspace = files(&[("/w/lib.py", "def util():\n    return 1\n")]);
    let user = |k: usize| format!("from lib import util\n\n\ndef f{k}():\n    return util()\n");
    workspace.extend((0..dependents).map(|k| (format!("/w/d{k:02}.py"), user(k))));
    workspace
}

#[test]
fn a_file_blast_radius_past_the_confirm_cap_reads_back_at_most_one_more_and_shows_a_floor() {
    let workspace = library(70);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let fs = MemFs::from_owned(&workspace);
    let text = format_file_impact(&search, "lib.py", "", &Scope::new(None, &[], None, &fs))
        .expect("a blast radius");
    assert!(
        text.starts_with("lib.py [file blast radius: 1 symbols, 60+ dependents]"),
        "{text}"
    );
    assert!(
        fs.source_reads() <= 62,
        "the file and at most 61 dependents: {}",
        fs.source_reads()
    );
}

#[test]
fn a_refused_dependent_past_the_confirm_cap_never_shows_as_a_floor() {
    // 61 dependents, one refused, is told exactly as 60 readable ones are; no `+` hints at the refused one.
    let workspace = library(61);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let open = MemFs::from_owned(&workspace);
    let text = format_file_impact(&search, "lib.py", "", &Scope::new(None, &[], None, &open))
        .expect("a blast radius");
    assert!(
        text.starts_with("lib.py [file blast radius: 1 symbols, 60+ dependents]"),
        "{text}"
    );
    for refused in ["/w/d00.py", "/w/d60.py"] {
        let fs = MemFs::from_owned(&workspace).refusing_paths(&[refused]);
        let text = format_file_impact(&search, "lib.py", "", &Scope::new(None, &[], None, &fs))
            .expect("a blast radius");
        assert!(
            text.starts_with("lib.py [file blast radius: 1 symbols, 60 dependents]"),
            "{refused}: {text}"
        );
        assert!(!text.contains(refused.trim_start_matches("/w/")), "{text}");
    }
}

#[test]
fn a_removed_symbol_whose_sites_pass_the_confirm_cap_is_never_called_cleanly_removed() {
    // Three symbols with 50 callers each pass the 128-file cap; with none of their read-back sites left, each
    // is unchecked, not clean. A symbol nothing names is still cleanly removed.
    let names = ["f_one", "f_two", "f_three", "gone_fn"];
    let legacy: String = names
        .iter()
        .map(|name| format!("def {name}():\n    return 1\n\n\n"))
        .collect::<String>()
        + "def keep():\n    pass\n";
    let mut workspace = files(&[("/w/legacy.py", legacy.as_str())]);
    for k in 0..150 {
        let name = names[k / 50];
        workspace.push((
            format!("/w/u{k:03}.py"),
            format!("from legacy import {name}\n\n\ndef use_{k}():\n    return {name}()\n"),
        ));
    }
    let hunk: Vec<String> = legacy
        .lines()
        .enumerate()
        .map(|(at, line)| format!("{}{line}", if at < 16 { '-' } else { ' ' }))
        .collect();
    let diff = format!(
        "--- a/legacy.py\n+++ b/legacy.py\n@@ -1,18 +1,2 @@\n{}\n",
        hunk.join("\n")
    );
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let users: Vec<String> = (0..150).map(|k| format!("/w/u{k:03}.py")).collect();
    let fs = MemFs::from_owned(&workspace)
        .refusing_paths(&users.iter().map(String::as_str).collect::<Vec<_>>());
    let text = format_removed_symbols(&search, &diff, "", &Scope::new(None, &[], None, &fs));
    assert!(
        text.starts_with("removed_symbols: 4 removed (0 still referenced)\n"),
        "{text}"
    );
    assert_eq!(
        line_of(&text, "  cleanly removed: "),
        "  cleanly removed: gone_fn",
        "{text}"
    );
    assert_eq!(
        line_of(&text, "  unchecked (confirm cap): "),
        "  unchecked (confirm cap): f_one, f_two, f_three",
        "{text}"
    );
    let site_reads = fs
        .reads()
        .iter()
        .filter(|at| at.starts_with("/w/u"))
        .count();
    assert_eq!(
        site_reads, 128,
        "at most 128 sites' files are read back, shared round-robin"
    );
    let scope = Scope::new(None, &[], None, &fs);
    let answer = super::impact::removed_symbols(&search, &diff, "", &scope);
    for label in ["  cleanly removed: ", "  unchecked (confirm cap): "] {
        let block = answer.blocks.iter().find(|b| b.text.starts_with(label));
        let paths: Vec<&str> = block.expect(label).provenance.paths().collect();
        assert_eq!(paths, ["legacy.py"], "{label}");
    }
}

// --- impls ---------------------------------------------------------------------------------------------------------

const FOO: &str = "pub struct Foo {\n    x: u32,\n}\n\nimpl Foo {\n    pub fn new() -> Self {\n        Foo { x: 0 }\n    }\n\n    pub fn get(&self) -> u32 {\n        self.x\n    }\n}\n";
const MORE: &str =
    "use crate::foo::Foo;\n\nimpl Foo {\n    pub fn extra(&self) -> u32 {\n        1\n    }\n}\n";
const FMT: &str = "use crate::foo::Foo;\n\nimpl std::fmt::Display for Foo {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        write!(f, \"foo\")\n    }\n}\n";
const EXT: &str = "impl Bar {\n    pub fn bar_ext(&self) {}\n}\n";

fn types() -> Vec<(String, String)> {
    files(&[
        ("/w/src/foo.rs", FOO),
        ("/w/src/more.rs", MORE),
        ("/w/src/fmt.rs", FMT),
        ("/w/src/ext.rs", EXT),
    ])
}

#[test]
fn a_type_trace_shows_its_declaration_once_with_an_impls_line_of_the_blocks_that_read_back() {
    let workspace = types();
    let search = indexed(&workspace);
    let text = trace(&search, &MemFs::from_owned(&workspace), "Foo", None);
    assert!(text.starts_with("src/foo.rs:1-3 [struct Foo]\n"), "{text}");
    assert!(
        !text.contains("[impl Foo]"),
        "the declaration answers, not its impl blocks: {text}"
    );
    let impls = line_of(&text, "impls: ");
    assert!(
        impls.contains("src/foo.rs:5-13 (new, get)") && impls.contains("src/more.rs:3-7 (extra)"),
        "{text}"
    );

    // An impl block whose file the backend refuses is never named.
    let refusing = MemFs::from_owned(&workspace).refusing_paths(&["/w/src/more.rs"]);
    let text = trace(&search, &refusing, "Foo", None);
    let impls = line_of(&text, "impls: ");
    assert!(
        impls.contains("src/foo.rs:5-13") && !text.contains("more.rs"),
        "{text}"
    );

    // An extension impl with no declaration in the workspace is still found.
    let text = trace(&search, &MemFs::from_owned(&workspace), "Bar", None);
    assert!(text.starts_with("src/ext.rs:1-3 [impl Bar]\n"), "{text}");
    assert!(!text.contains("impls: "), "{text}");
}

// --- several names, and none ---------------------------------------------------------------------------------------

fn pair() -> Vec<(String, String)> {
    let mut out = files(&[
        ("/w/src/a.rs", "pub fn alpha() -> u32 {\n    beta()\n}\n"),
        ("/w/src/b.rs", "pub fn beta() -> u32 {\n    2\n}\n"),
    ]);
    out.extend((0..8).map(|k| {
        (
            format!("/w/src/z{k}.rs"),
            format!("// zebra stripes {k}\npub const Z{k}: u32 = {k};\n"),
        )
    }));
    out
}

#[test]
fn a_trace_of_several_names_shows_each_that_resolves_and_notes_the_rest() {
    let workspace = pair();
    let search = indexed(&workspace);
    let text = trace(
        &search,
        &MemFs::from_owned(&workspace),
        "alpha, beta(), missing_one",
        None,
    );
    assert!(
        text.starts_with("src/a.rs:1-3 [function alpha]\n"),
        "{text}"
    );
    assert!(text.contains("\nsrc/b.rs:1-3 [function beta]\n"), "{text}");
    assert_eq!(text.matches("caller_check: ").count(), 2, "{text}");
    assert!(
        text.ends_with("unresolved: missing_one — use mode=\"search\"\n"),
        "{text}"
    );
}

const POLICY: &str = "pub enum PolicyMode {\n    AcceptEdits,\n    Exec,\n    Write,\n}\n\nimpl PolicyMode {\n    pub fn default_for() -> Self {\n        PolicyMode::AcceptEdits\n    }\n}\n";

fn policy() -> Vec<(String, String)> {
    files(&[
        ("/w/src/policy.rs", POLICY),
        ("/w/src/exec.rs", "pub struct Exec;\n"),
        ("/w/src/io.rs", "pub trait Write {}\n"),
    ])
}

#[test]
fn a_trace_of_an_enum_variant_resolves_it_plain_and_qualified() {
    let workspace = policy();
    let search = indexed(&workspace);
    for query in ["PolicyMode::AcceptEdits", "AcceptEdits"] {
        let text = trace(&search, &MemFs::from_owned(&workspace), query, None);
        assert!(
            text.starts_with("src/policy.rs:2-2 [variant AcceptEdits]\n"),
            "{query}: {text}"
        );
        assert!(
            line_of(&text, "callers: ").contains("default_for"),
            "{query}: {text}"
        );
        assert!(!text.contains("unresolved:"), "{query}: {text}");
    }
}

#[test]
fn a_trace_of_several_names_prefers_definitions_sharing_a_type() {
    let workspace = policy();
    let search = indexed(&workspace);
    let fs = MemFs::from_owned(&workspace);
    let text = trace(
        &search,
        &fs,
        "PolicyMode default_for AcceptEdits Exec Write",
        None,
    );
    for header in [
        "[enum PolicyMode]",
        "[function default_for]",
        "[variant AcceptEdits]",
        "[variant Exec]",
        "[variant Write]",
    ] {
        assert!(text.contains(header), "{header}: {text}");
    }
    assert!(
        !text.contains("[struct Exec]") && !text.contains("[trait Write]"),
        "{text}"
    );

    let two = trace(&search, &fs, "PolicyMode Write", None);
    assert!(
        two.contains("[enum PolicyMode]") && two.contains("[variant Write]"),
        "{two}"
    );
    assert!(
        !two.contains("[trait Write]"),
        "an unrelated global never tags along: {two}"
    );
}

#[test]
fn a_trace_of_several_names_prefers_definitions_sharing_a_file_and_keeps_both_where_none_do() {
    let workspace = files(&[
        ("/w/src/a.rs", "pub fn beta() {}\n"),
        ("/w/src/z.rs", "pub fn alpha() {}\n\npub fn beta() {}\n"),
        ("/w/src/g.rs", "pub fn gamma() {}\n"),
    ]);
    let search = indexed(&workspace);
    let fs = MemFs::from_owned(&workspace);
    let shared = trace(&search, &fs, "alpha beta", None);
    assert!(
        shared.contains("src/z.rs:3-3 [function beta]") && !shared.contains("src/a.rs:1-1"),
        "{shared}"
    );
    let apart = trace(&search, &fs, "gamma beta", None);
    assert!(
        apart.contains("src/a.rs:1-1 [function beta]")
            && apart.contains("src/z.rs:3-3 [function beta]"),
        "{apart}"
    );
}

#[test]
fn a_trace_naming_no_definition_traces_one_clear_best_hit_or_answers_as_ranked_search() {
    let workspace = pair();
    let search = indexed(&workspace);
    let fs = MemFs::from_owned(&workspace);
    let clear = trace(&search, &fs, "Nope::alpha", None);
    assert!(
        clear.starts_with("src/a.rs:1-3 [function alpha]\n"),
        "{clear}"
    );
    assert_eq!(
        clear.matches(" [function ").count(),
        1,
        "one definition: {clear}"
    );
    assert!(
        clear.ends_with("note: no exact def for Nope::alpha; tracing top match\n"),
        "{clear}"
    );

    let broad = trace(&search, &fs, "zebra", None);
    assert!(
        broad.starts_with(&format!("{DOWNGRADE_NOTE}\n\n")),
        "{broad}"
    );
    assert!(
        broad.contains("(score ") && !broad.contains("caller_check: "),
        "ranked search hits: {broad}"
    );

    let none = trace(&search, &fs, "absent_symbol", None);
    assert!(none.starts_with("No indexed file matches"), "{none}");
}

// --- budget and detail ---------------------------------------------------------------------------------------------

const STEPS: [&str; 5] = ["step_a", "step_b", "step_c", "step_d", "step_e"];

/// Five long functions, each called by the same 15 long-named callers.
fn crowded() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for step in STEPS {
        let mut body = format!("pub fn {step}() -> u32 {{\n");
        for k in 0..40 {
            body.push_str(&format!(
                "    let value_{k} = {k} + some_rather_long_identifier_to_pad_the_line_out_{k};\n"
            ));
        }
        body.push_str("    0\n}\n");
        out.push((format!("/w/src/{step}.rs"), body));
    }
    for j in 0..15 {
        let calls: Vec<String> = STEPS.iter().map(|step| format!("{step}()")).collect();
        let text = format!(
            "pub fn caller_with_a_long_descriptive_name_{j:02}() -> u32 {{\n    {}\n}}\n",
            calls.join(" + ")
        );
        out.push((
            format!("/w/src/a_rather_long_directory_name_for_callers/caller_number_{j:02}.rs"),
            text,
        ));
    }
    out
}

#[test]
fn a_trace_of_many_definitions_stays_within_its_byte_budget_and_trims_bodies() {
    let workspace = crowded();
    let search = indexed(&workspace);
    let text = trace(
        &search,
        &MemFs::from_owned(&workspace),
        &STEPS.join(" "),
        None,
    );
    assert!(text.len() <= TRACE_MAX_BYTES, "{} bytes", text.len());
    for step in STEPS {
        assert!(
            text.contains(&format!("src/{step}.rs:1-")),
            "every definition is named, shown or stubbed: {step}: {text}"
        );
    }
    assert_eq!(
        text.matches("— omitted (budget); trace individually\n")
            .count(),
        0,
        "bodies trim before definitions are stubbed: {text}"
    );
    assert!(
        text.matches("caller_check: ").count() == STEPS.len()
            && text.matches("1: pub fn step_").count() == STEPS.len(),
        "every definition keeps its graph and numbered body head: {text}"
    );
    assert!(
        !text.contains("callers_d2") && !text.contains(" | "),
        "four or more show the 1-hop graph alone: {text}"
    );

    // Two definitions each keep their call lines, within their smaller body budget.
    let two = trace(
        &search,
        &MemFs::from_owned(&workspace),
        "step_a step_b",
        None,
    );
    assert!(
        !two.contains("omitted (budget)") && two.matches("caller_check: ").count() == 2,
        "{two}"
    );
    assert!(two.contains(" | "), "call lines: {two}");
    let one = trace(&search, &MemFs::from_owned(&workspace), "step_a", None);
    assert!(
        one.len() > two.len() / 2,
        "one definition shows more of itself: {} vs {}",
        one.len(),
        two.len()
    );
}

/// `hub` with a long body, calling 12 long-named callees, called by 15 long-named callers and 8 long-named tests.
fn hub_workspace() -> Vec<(String, String)> {
    let dir = "a_very_long_directory_name_segment_that_pads_every_path_out".repeat(2);
    let pad = "with_an_extremely_long_name_used_to_pad_the_footer_line";
    let calls: Vec<String> = (0..12)
        .map(|k| format!("    callee_{pad}_{k:02}();\n"))
        .collect();
    let pad_line = |k: usize| {
        format!(
            "    let padding_value_{k} = {k} + {};\n",
            format!("another_long_identifier_for_padding_{k}").repeat(4)
        )
    };
    let lines: Vec<String> = (0..25).map(pad_line).collect();
    let hub = format!(
        "pub fn hub() -> u32 {{\n{}{}    0\n}}\n",
        calls.concat(),
        lines.concat()
    );
    let mut out = vec![("/w/src/hub.rs".to_owned(), hub)];
    out.extend((0..12).map(|k| {
        (
            format!("/w/{dir}/callee_{k:02}.rs"),
            format!("pub fn callee_{pad}_{k:02}() -> u32 {{\n    1\n}}\n"),
        )
    }));
    out.extend((0..15).map(|j| {
        (
            format!("/w/{dir}/caller_{j:02}.rs"),
            format!("pub fn caller_{pad}_{j:02}() -> u32 {{\n    hub()\n}}\n"),
        )
    }));
    let test = |t: usize| format!("#[test]\nfn test_{pad}_{t:02}() {{\n    hub();\n}}\n");
    out.extend((0..8).map(|t| (format!("/w/tests/{dir}_{t:02}.rs"), test(t))));
    out
}

#[test]
fn a_single_definition_trace_trims_its_graph_to_stay_within_the_byte_budget() {
    // One definition whose call lines, depth-2 and footer would pass the budget keeps its header, body and
    // `caller_check:` line and drops call lines first, then footer lines.
    let workspace = hub_workspace();
    let search = indexed(&workspace);
    let text = trace(&search, &MemFs::from_owned(&workspace), "hub", None);
    assert!(text.len() <= TRACE_MAX_BYTES, "{} bytes", text.len());
    assert!(
        text.starts_with("src/hub.rs:1-") && text.contains("[function hub]\n"),
        "{text}"
    );
    assert_eq!(text.matches("caller_check: ").count(), 1, "{text}");
    assert!(!text.contains(" | "), "the call lines go first: {text}");
    assert!(
        text.contains("callers: "),
        "the callers line is the last to go: {text}"
    );
}

#[test]
fn a_large_first_definition_shares_the_trace_budget_with_smaller_following_definitions() {
    let mut workspace = hub_workspace();
    workspace.extend(files(&[
        ("/w/src/policy.rs", "pub fn policy_mode() -> u32 {\n    let mode_value = 1 + a_rather_long_identifier_for_the_mode;\n    mode_value\n}\n"),
        ("/w/src/policy_user.rs", "pub fn use_policy_mode() -> u32 {\n    policy_mode()\n}\n"),
        ("/w/src/rule.rs", "pub fn rule_entry() -> u32 {\n    let rule_value = 2 + a_rather_long_identifier_for_the_rule;\n    rule_value\n}\n"),
        ("/w/src/rule_user.rs", "pub fn use_rule_entry() -> u32 {\n    rule_entry()\n}\n"),
    ]));
    let search = indexed(&workspace);
    let text = trace(
        &search,
        &MemFs::from_owned(&workspace),
        "hub policy_mode rule_entry",
        None,
    );
    assert!(
        text.len() <= TRACE_MAX_BYTES,
        "{} bytes: {text}",
        text.len()
    );
    assert!(!text.contains("omitted (budget)"), "{text}");
    for header in [
        "[function hub]",
        "[function policy_mode]",
        "[function rule_entry]",
    ] {
        assert!(text.contains(header), "{header}: {text}");
    }
    assert_eq!(text.matches("caller_check: ").count(), 3, "{text}");
    let hub_at = text.find("[function hub]").expect("hub first");
    let rest = &text[hub_at..];
    let hub_end = rest[1..].find("[function ").map_or(rest.len(), |at| at + 1);
    let hub_section = &rest[..hub_end];
    assert!(
        !hub_section.contains(" | "),
        "the large first definition shed its call lines: {hub_section}"
    );
    assert!(
        hub_section.contains("callers: "),
        "its callers line survives the fair share: {hub_section}"
    );
}

#[test]
fn a_multi_definition_trace_trims_a_body_when_head_alone_exceeds_room() {
    let second_body: String = (0..40)
        .map(|k| {
            format!(
                "    let padding_value_{k} = {k} + a_rather_long_identifier_to_pad_the_line_{k};\n"
            )
        })
        .collect();
    let workspace = files(&[
        (
            "/w/src/first.rs",
            "pub fn first_step() -> u32 {\n    second_step()\n}\n",
        ),
        (
            "/w/src/second.rs",
            &format!("pub fn second_step() -> u32 {{\n{second_body}    2\n}}\n"),
        ),
    ]);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let first = super::impact::def_hit(search.find_defs("first_step", |_| true).remove(0));
    let second = super::impact::def_hit(search.find_defs("second_step", |_| true).remove(0));
    let full = format_trace_defs(
        &search,
        &[first.clone(), second.clone()],
        "first_step second_step",
        "",
        &Scope::new(None, &[], None, &MemFs::from_owned(&workspace)),
        TRACE_MAX_BYTES,
    );
    let budget = full.find("\nsrc/second.rs:").expect("second header") + TRACE_TRAILER_BYTES + 300;
    let one_fs = SpyFs::default();
    let one = format_trace_defs(
        &search,
        std::slice::from_ref(&first),
        "first_step second_step",
        "",
        &Scope::new(None, &[], None, &one_fs),
        budget,
    );
    assert!(one.contains("caller_check: "), "{one}");
    let two_fs = SpyFs::default();
    let two = format_trace_defs(
        &search,
        &[first, second],
        "first_step second_step",
        "",
        &Scope::new(None, &[], None, &two_fs),
        budget,
    );
    let second = &two[two
        .find("src/second.rs:1-")
        .unwrap_or_else(|| panic!("second header: {two}"))..];
    let check = second.find("caller_check: complete");
    assert!(
        two.len() <= budget
            && !two.contains("omitted (budget)")
            && second.contains("callers: src/first.rs:2 first_step [indirect]")
            && check.is_some_and(|at| at
                < second
                    .find("1: pub fn second_step() -> u32 {")
                    .unwrap_or(usize::MAX))
            && two_fs.verify_batches.borrow().len() == one_fs.verify_batches.borrow().len(),
        "{} bytes over {budget}: {two}",
        two.len()
    );
}

const JUNIT: &str = r#"<testsuites><testsuite name="pytest">
<testcase classname="tests.test_fast" name="test_fast" file="tests/test_fast.py" time="0.1"/>
<testcase classname="tests.test_slow" name="test_slow" file="tests/test_slow.py" time="2.0"/>
</testsuite></testsuites>"#;

fn ledger() -> Vec<(String, String)> {
    let mut out = files(&[
        (
            "/w/billing.py",
            "def tally_invoice(items):\n    return len(items)\n\n\ndef refund_invoice(items):\n    return -len(items)\n",
        ),
        ("/w/junit.xml", JUNIT),
        ("/w/.gitignore", "junit.xml\n"),
    ]);
    for name in ["fast", "slow"] {
        let text = format!(
            "from billing import tally_invoice, refund_invoice\n\n\ndef test_{name}():\n    assert tally_invoice([]) == 0\n    assert refund_invoice([]) == 0\n"
        );
        out.push((format!("/w/tests/test_{name}.py"), text));
    }
    out
}

#[test]
fn a_trace_of_several_definitions_merges_their_verify_commands_into_one_block_at_the_bottom() {
    let workspace = ledger();
    let search = indexed(&workspace);
    let reports = Mutex::new(TestReportCache::new());
    let fs = MemFs::from_owned(&workspace);
    let text = trace(&search, &fs, "tally_invoice refund_invoice", Some(&reports));
    assert_eq!(text.matches("verify commands, ").count(), 1, "{text}");
    let verify = text.find("verify commands, ").expect("a verify block");
    let second = text
        .find("[function refund_invoice]")
        .expect("the second definition");
    assert!(
        verify > second,
        "the block follows every definition: {text}"
    );
    assert!(
        text.contains("pytest tests/test_fast.py") && text.contains("pytest tests/test_slow.py"),
        "{text}"
    );

    let one = trace(&search, &fs, "tally_invoice", Some(&reports));
    assert_eq!(
        one.matches("verify commands, ").count(),
        1,
        "a single definition keeps its own: {one}"
    );
}

// --- reading back by digest ------------------------------------------------------------------------------------------

/// A workspace that answers `verify_digests` from `statuses` (`Same` for a path it names none for) and counts how it
/// is asked: each batch of digests, each batch of reads, and the paths read.
#[derive(Default)]
struct SpyFs {
    files: BTreeMap<String, Vec<u8>>,
    statuses: BTreeMap<String, DigestStatus>,
    verify_batches: RefCell<Vec<Vec<String>>>,
    read_batches: Cell<usize>,
    reads: RefCell<Vec<String>>,
}

impl SpyFs {
    fn with(mut self, at: &str, status: DigestStatus) -> Self {
        self.statuses.insert(at.to_owned(), status);
        self
    }

    fn holding(mut self, at: &str, bytes: &[u8]) -> Self {
        self.files.insert(at.to_owned(), bytes.to_vec());
        self
    }
}

impl Fs for SpyFs {
    fn stat(&self, _: &str) -> Result<Option<Stat>, FsError> {
        Ok(None)
    }

    fn read(&self, at: &str) -> Result<Contents, FsError> {
        self.reads.borrow_mut().push(at.to_owned());
        let bytes = self
            .files
            .get(at)
            .cloned()
            .ok_or_else(|| FsError::new(Kind::NotFound, at.to_owned()))?;
        Ok(Contents {
            bytes,
            digest: String::new(),
            media_type: String::new(),
        })
    }

    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        self.read_batches.set(self.read_batches.get() + 1);
        paths.iter().map(|at| self.read(at)).collect()
    }

    fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
        self.verify_batches
            .borrow_mut()
            .push(checks.iter().map(|(at, _)| (*at).to_owned()).collect());
        checks
            .iter()
            .map(|(at, _)| {
                self.statuses
                    .get(*at)
                    .copied()
                    .unwrap_or(DigestStatus::Same)
            })
            .collect()
    }

    fn list(&self, _: &str) -> Result<Vec<Stat>, FsError> {
        Ok(Vec::new())
    }

    fn write(&self, at: &str, _: &[u8], _: &str) -> Result<String, FsError> {
        Err(FsError::internal(format!("code_search never writes {at}")))
    }

    fn delete(&self, at: &str, _: &str) -> Result<(), FsError> {
        Err(FsError::internal(format!("code_search never deletes {at}")))
    }
}

fn hit(path: &str) -> SearchHit {
    SearchHit {
        path: path.to_owned(),
        score: 1.0,
        matched_symbols: Vec::new(),
        snippet: String::new(),
        snippet_start_line: 1,
        snippet_end_line: 1,
        total_lines: 0,
        is_test_file: false,
        demoted: false,
    }
}

/// `paths` as hits held as `held` with a digest each, for [`confirmed`] of the root `/w`.
fn confirm(paths: &[&str], held: &[&str], fs: &SpyFs) -> Confirmed {
    let hits = paths.iter().map(|at| hit(at)).collect();
    let held = held.iter().map(|text| Some(Arc::from(*text))).collect();
    confirmed(
        "/w",
        hits,
        held,
        paths
            .iter()
            .map(|_| Some("sha256:held".to_owned()))
            .collect(),
        fs,
    )
}

fn kept(confirmed: Confirmed) -> Vec<String> {
    match confirmed {
        Confirmed::Same(hits) => hits.into_iter().map(|hit| hit.path).collect(),
        Confirmed::Drifted(_) => panic!("drifted"),
        Confirmed::Gone(paths) => panic!("gone: {paths:?}"),
        Confirmed::Unknown => panic!("unknown"),
    }
}

#[test]
fn hits_whose_digests_match_are_confirmed_in_one_digest_check_and_no_read() {
    let fs = SpyFs::default();
    let same = kept(confirm(&["a.rs", "b.rs", "c.rs"], &["a", "b", "c"], &fs));
    assert_eq!(same, ["a.rs", "b.rs", "c.rs"]);
    assert_eq!(fs.verify_batches.borrow().len(), 1);
    assert_eq!(
        fs.verify_batches.borrow()[0],
        ["/w/a.rs", "/w/b.rs", "/w/c.rs"]
    );
    assert_eq!(fs.read_batches.get(), 0);
    assert!(fs.reads.borrow().is_empty());
}

#[test]
fn only_a_drifted_hit_is_read_and_a_refused_one_is_dropped_unnamed() {
    let fs = SpyFs::default()
        .with("/w/drift.rs", DigestStatus::Drifted)
        .with("/w/gone.rs", DigestStatus::Missing)
        .with("/w/deny.rs", DigestStatus::Denied)
        .holding("/w/drift.rs", b"new text");
    let all = ["same.rs", "drift.rs", "gone.rs", "deny.rs"];
    match confirm(&all, &["s", "old text", "g", "d"], &fs) {
        Confirmed::Drifted(drifted) => {
            assert_eq!(drifted, [("/w/drift.rs".to_owned(), b"new text".to_vec())])
        }
        _ => panic!("a drifted file makes the answer Drifted"),
    }
    assert_eq!(fs.verify_batches.borrow().len(), 1);
    assert_eq!(fs.read_batches.get(), 1);
    assert_eq!(*fs.reads.borrow(), ["/w/drift.rs"]);

    // No drift: the file found missing is what the answer names; the refused one never is.
    let fs = SpyFs::default()
        .with("/w/gone.rs", DigestStatus::Missing)
        .with("/w/deny.rs", DigestStatus::Denied);
    match confirm(&all, &["s", "d", "g", "d"], &fs) {
        Confirmed::Gone(paths) => assert_eq!(paths, ["gone.rs"]),
        _ => panic!("a missing file makes the answer Gone"),
    }
    assert_eq!(fs.read_batches.get(), 0);
}

#[test]
fn a_digest_that_drifted_over_text_that_is_lossy_the_same_keeps_its_place_in_the_ranking() {
    let fs = SpyFs::default()
        .with("/w/lossy.rs", DigestStatus::Drifted)
        .with("/w/deny.rs", DigestStatus::Denied)
        .holding("/w/lossy.rs", b"f\xffx");
    let order = ["first.rs", "lossy.rs", "third.rs", "deny.rs"];
    let same = kept(confirm(&order, &["1", "f\u{fffd}x", "3", "4"], &fs));
    assert_eq!(same, ["first.rs", "lossy.rs", "third.rs"]);
    assert_eq!(*fs.reads.borrow(), ["/w/lossy.rs"]);
}

#[test]
fn a_hit_without_a_digest_is_read_back_and_a_mismatched_count_is_unknown() {
    let fs = SpyFs::default().holding("/w/a.rs", b"a");
    let hits = vec![hit("a.rs")];
    let held = vec![Some(Arc::from("a"))];
    assert_eq!(
        kept(confirmed("/w", hits.clone(), held.clone(), vec![None], &fs)),
        ["a.rs"]
    );
    assert!(fs.verify_batches.borrow().is_empty());
    assert_eq!(fs.read_batches.get(), 1);
    assert!(matches!(
        confirmed("/w", hits.clone(), held, Vec::new(), &fs),
        Confirmed::Unknown
    ));
    assert!(matches!(
        confirmed(
            "/w",
            hits,
            vec![None],
            vec![Some("sha256:x".to_owned())],
            &fs
        ),
        Confirmed::Unknown
    ));
}

#[test]
fn the_scope_checks_digests_in_one_batch_and_reads_nothing_and_only_same_passes() {
    let workspace = census_workspace(3);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let fs = SpyFs::default()
        .with("/w/src/u000.rs", DigestStatus::Drifted)
        .with("/w/src/u001.rs", DigestStatus::Missing)
        .with("/w/src/u002.rs", DigestStatus::Denied);
    let scope = Scope::new(None, &[], None, &fs);
    scope.confirm(
        &search,
        [
            "src/u002.rs",
            "src/def.rs",
            "src/u000.rs",
            "src/u001.rs",
            "src/def.rs",
            "src/not_indexed.rs",
        ],
    );
    assert!(scope.read_back_ok("src/def.rs"));
    for rel in [
        "src/u000.rs",
        "src/u001.rs",
        "src/u002.rs",
        "src/not_indexed.rs",
    ] {
        assert!(!scope.read_back_ok(rel), "{rel}");
    }
    assert_eq!(fs.verify_batches.borrow().len(), 1);
    assert_eq!(
        fs.verify_batches.borrow()[0],
        [
            "/w/src/def.rs",
            "/w/src/u000.rs",
            "/w/src/u001.rs",
            "/w/src/u002.rs"
        ]
    );
    assert_eq!(fs.read_batches.get(), 0);
    scope.confirm(&search, ["src/def.rs"]);
    assert_eq!(
        fs.verify_batches.borrow().len(),
        1,
        "a path is checked once per answer"
    );
}

#[test]
fn a_caller_check_confirms_by_digest_with_no_read_within_and_past_the_cap() {
    assert_eq!(MAX_CONFIRM_FILES, 2_048);
    let workspace = census_workspace(20);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let def = search.find_defs("target_fn", |_| true).remove(0);
    for (cap, capped) in [(MAX_CONFIRM_FILES, false), (8, true)] {
        let fs = SpyFs::default()
            .with("/w/src/u003.rs", DigestStatus::Drifted)
            .with("/w/src/u004.rs", DigestStatus::Missing);
        let scope = Scope::new(None, &[], None, &fs);
        let report = verified_caller_check_with_cap(
            &search,
            &scope,
            &def.path,
            &def.def,
            &SymbolGraph::default(),
            cap,
        );
        assert_eq!(report.scope_capped, capped, "{report:?}");
        assert_eq!(fs.read_batches.get(), 0, "cap {cap}");
        assert_eq!(fs.verify_batches.borrow().len(), 1, "cap {cap}");
        assert!(
            !report.complete,
            "a file that failed its digest is never a complete census: {report:?}"
        );
    }
}

#[test]
fn a_tight_second_definition_trims_its_body_and_keeps_its_caller_check() {
    let beta_body: String = (0..40)
        .map(|k| {
            format!(
                "    let padding_value_{k} = {k} + a_rather_long_identifier_to_pad_the_line_{k};\n"
            )
        })
        .collect();
    let workspace = files(&[
        ("/w/src/a.rs", "pub fn alpha() -> u32 {\n    beta()\n}\n"),
        (
            "/w/src/b.rs",
            &format!("pub fn beta() -> u32 {{\n{beta_body}    2\n}}\n"),
        ),
    ]);
    let search = indexed(&workspace);
    let search = search.read().expect("lock");
    let alpha = super::impact::def_hit(search.find_defs("alpha", |_| true).remove(0));
    let beta = super::impact::def_hit(search.find_defs("beta", |_| true).remove(0));
    let full = format_trace_defs(
        &search,
        &[alpha.clone(), beta.clone()],
        "alpha beta",
        "",
        &Scope::new(None, &[], None, &MemFs::from_owned(&workspace)),
        TRACE_MAX_BYTES,
    );
    let budget = full.find("\nsrc/b.rs:").expect("second header") + TRACE_TRAILER_BYTES + 300;
    let one_fs = SpyFs::default();
    let one = format_trace_defs(
        &search,
        std::slice::from_ref(&alpha),
        "alpha beta",
        "",
        &Scope::new(None, &[], None, &one_fs),
        budget,
    );
    assert!(one.contains("caller_check: "), "{one}");
    let two_fs = SpyFs::default();
    let two = format_trace_defs(
        &search,
        &[alpha, beta],
        "alpha beta",
        "",
        &Scope::new(None, &[], None, &two_fs),
        budget,
    );
    let beta = &two[two
        .find("src/b.rs:1-")
        .unwrap_or_else(|| panic!("beta header: {two}"))..];
    let check = beta.find("caller_check: complete");
    assert!(
        two.contains("src/b.rs:1-")
            && !two.contains("omitted (budget)")
            && beta.contains("callers: src/a.rs:2 alpha [indirect]")
            && check
                .is_some_and(|at| at < beta.find("1: pub fn beta() -> u32 {").unwrap_or(usize::MAX))
            && two_fs.verify_batches.borrow().len() == one_fs.verify_batches.borrow().len(),
        "{two}"
    );
}

#[test]
fn a_trace_without_exact_defs_falls_back_to_ranked_lexical_matches() {
    let workspace = files(&[
        ("/w/src/alpha.rs", "pub fn alpha() {}\n"),
        ("/w/config/settings.toml", "max_retry_budget = 42\n"),
        (
            "/w/config/routes.toml",
            "health_endpoint = \"api/v1/health\"\n",
        ),
        (
            "/w/src/macros.rs",
            "declare_route!(health_check);\n// unique_partial_banner_token\n",
        ),
    ]);
    let search = indexed(&workspace);
    let fs = MemFs::from_owned(&workspace);
    let exact = trace(&search, &fs, "alpha", None);
    assert!(
        exact.starts_with("src/alpha.rs:1-1 [function alpha]\n"),
        "{exact}"
    );
    assert!(
        !exact.contains("No exact symbol definitions") && !exact.contains(DOWNGRADE_NOTE),
        "{exact}"
    );
    let route = trace(&search, &fs, "api/v1/health", None);
    assert!(
        route.starts_with("No exact symbol definitions for api/v1/health; showing ranked lexical matches (fallback):\n\n"),
        "{route}"
    );
    assert!(
        route.contains("config/routes.toml") && route.contains("(score "),
        "{route}"
    );
    assert!(route.len() <= TRACE_MAX_BYTES, "{} bytes", route.len());
    let config = trace(&search, &fs, "max_retry_budget", None);
    assert!(
        config.starts_with(&format!("{DOWNGRADE_NOTE}\n\n")),
        "{config}"
    );
    assert!(
        config.contains("config/settings.toml") && config.contains("(score "),
        "{config}"
    );
    assert!(config.len() <= TRACE_MAX_BYTES, "{} bytes", config.len());
    let partial = trace(&search, &fs, "unique_partial_banner_token", None);
    assert!(
        partial.starts_with(&format!("{DOWNGRADE_NOTE}\n\n")),
        "{partial}"
    );
    assert!(
        partial.contains("src/macros.rs") && partial.contains("(score "),
        "{partial}"
    );
    assert!(partial.len() <= TRACE_MAX_BYTES, "{} bytes", partial.len());
    let absent = trace(&search, &fs, "qqzzxxww_absentqq", None);
    assert!(absent.starts_with("No indexed file matches"), "{absent}");
}

#[test]
fn lexical_fallback_filters_out_drifted_or_missing_files_and_caps_bytes() {
    let workspace = files(&[(
        "/w/config/routes.toml",
        "health_endpoint = \"api/v1/health\"\n",
    )]);
    let search = indexed(&workspace);
    let drifted = MemFs::from_owned(&files(&[(
        "/w/config/routes.toml",
        "health_endpoint = \"api/v2/other\"\n",
    )]));
    let stale = trace(&search, &drifted, "api/v1/health", None);
    assert!(
        stale.starts_with("No indexed file matches"),
        "drifted content never leaks: {stale}"
    );
    assert!(
        !stale.contains("config/routes.toml") && !stale.contains("health_endpoint"),
        "{stale}"
    );
    let oversized = format!("head\n{}\n{}", "\u{2014}".repeat(5_000), "x".repeat(5_000));
    assert!(oversized.len() > TRACE_MAX_BYTES);
    let capped = fit_trace_bytes(oversized);
    assert!(capped.len() <= TRACE_MAX_BYTES, "{} bytes", capped.len());
    assert!(capped.is_char_boundary(capped.len()));
    assert!(capped.starts_with("head\n"), "{capped:.40}");
    assert_eq!(fit_trace_bytes_at("ab\u{2014}cd".to_owned(), 3), "ab");
    assert_eq!(
        fit_trace_bytes_at("header\nlong line here\nsecond".to_owned(), 15),
        "header\n"
    );
    assert_eq!(fit_trace_bytes_at("short".to_owned(), 15), "short");
}

#[test]
fn warm_child_trace_reuses_the_parent_walk_and_confirms_only_the_child() {
    let fs = MemFs::new(&[
        ("/w/sub/child/a.rs", "pub fn probe() {}\n"),
        ("/w/sub/b.rs", "fn sibling() { probe(); }\n"),
    ]);
    let (search, cache) = (
        RwLock::new(WorkspaceCodeSearch::new("/w").unwrap()),
        CodeSearchCache::default(),
    );
    let ask = |prefix: &str| {
        let args = CodeSearchArgs {
            query: "probe".into(),
            mode: Some("trace".into()),
            path_prefix: Some(prefix.into()),
            ..Default::default()
        };
        run_code_search_with(
            CodeSearchServices::indexes(&search, &cache),
            &args,
            &fs,
            "s",
            None,
            Some("/w"),
        )
        .unwrap()
        .text
    };
    assert!(ask("sub").contains("sub/child/a.rs"));
    let (start, text) = (fs.calls().len(), ask("sub/child"));
    assert!(
        text.contains("caller_check: complete") && !text.contains("sub/b.rs"),
        "{text}"
    );
    assert!(
        !fs.calls()[start..]
            .iter()
            .any(|call| call.starts_with("list "))
    );
}

#[test]
fn search_callers_cap_at_256_where_trace_confirms_all_within_2048() {
    assert_eq!(SEARCH_CALLER_CHECK_CONFIRM_CAP, 256);
    assert_eq!(MAX_CONFIRM_FILES, 2_048);
    let mut workspace = files(&[("/w/src/def.rs", "pub fn unique_cap_probe() -> u32 { 1 }\n")]);
    workspace.extend((0..259).map(|i| {
        (
            format!("/w/src/f{i:03}.rs"),
            format!("pub fn filler_{i}() -> u32 {{ {i} }}\n"),
        )
    }));
    let search = indexed(&workspace);
    let run = |mode: &str| {
        let cache = CodeSearchCache::default();
        let fs = MemFs::from_owned(&workspace);
        let services = CodeSearchServices {
            test_reports: None,
            ..CodeSearchServices::indexes(&search, &cache)
        };
        let args = CodeSearchArgs {
            query: "unique_cap_probe".to_owned(),
            mode: Some(mode.to_owned()),
            ..CodeSearchArgs::default()
        };
        let text = run_code_search_with(services, &args, &fs, "s", None, Some("/w"))
            .expect("answered")
            .text;
        (text, fs.source_reads())
    };
    let (by_search, reads) = run("search");
    assert!(
        by_search.contains("caller_check: partial") && by_search.contains("scope_capped"),
        "{by_search}"
    );
    assert!(reads < 260, "{reads}");
    let (by_trace, _) = run("trace");
    assert!(by_trace.contains("caller_check: complete"), "{by_trace}");
}
