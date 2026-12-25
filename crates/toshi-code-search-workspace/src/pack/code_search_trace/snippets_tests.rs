//! Tests for uncertainty-first multi-line snippets, caller-first two-phase budgeting,
//! gradual tier packing, reason-grouped open frontier formatting, and scope/read-back security.

use crate::ReadPolicy;

use super::frontier::{
    MAX_FRONTIER_BYTES_FULL, REASON_ORDER, build_structured_frontier, format_frontier_section,
    verified_caller_check_with_cap,
};
use super::impact::Block;
use super::snippets::{SnippetLimits, pack_trace_snippets};
use super::{Scope, format_trace, ranked};
use crate::code_search::{
    CallerCheckReport, FrontierReason, FrontierSite, GraphEdge, SymbolGraph, WorkspaceCodeSearch,
};
use crate::pack::code_search::CodeSearchArgs;
use crate::pack::fs::test_fs::MemFs;

fn indexed(files: &[(&str, &str)]) -> WorkspaceCodeSearch {
    let fs = MemFs::new(files);
    let mut search = WorkspaceCodeSearch::new("/w").expect("workspace");
    search.index_workspace(&fs, None).expect("index");
    search
}

fn confirm_all(search: &WorkspaceCodeSearch, scope: &Scope<'_>) {
    let paths: Vec<String> = search.indexed_paths(|rel| scope.allows(search, rel));
    scope.confirm(search, paths.iter().map(String::as_str));
}

fn edge(path: &str, line: usize, symbol: &str) -> GraphEdge {
    GraphEdge {
        path: path.to_owned(),
        line,
        symbol: Some(symbol.to_owned()),
        container: None,
        confidence: 90,
    }
}

fn site(path: &str, line: usize, reason: FrontierReason) -> FrontierSite {
    FrontierSite {
        path: path.to_owned(),
        line,
        reason,
    }
}

fn partial_report(
    sites: Vec<FrontierSite>,
    total_open_sites: usize,
    scope_capped: bool,
) -> CallerCheckReport {
    CallerCheckReport {
        complete: false,
        scanned_files: 6,
        frontier: sites,
        total_open_sites,
        unverified_files: 0,
        scope_capped,
        frontier_candidates: Vec::new(),
        set_aside_count: 1,
    }
}

#[test]
fn open_frontier_and_value_ref_sites_get_enclosing_snippets_before_confirmed_callers() {
    let files = [
        (
            "/w/src/lib.rs",
            "pub fn target_op(v: u32) -> u32 {\n    v + 1\n}\n",
        ),
        (
            "/w/src/caller_a.rs",
            "use crate::lib::target_op;\n\npub fn caller_a() -> u32 {\n    let a = 1;\n    target_op(a)\n}\n",
        ),
        (
            "/w/src/caller_b.rs",
            "use crate::lib::target_op;\n\npub fn caller_b() -> u32 {\n    let b = 2;\n    target_op(b)\n}\n",
        ),
        (
            "/w/src/callbacks.rs",
            "use crate::lib::target_op;\n\npub fn register_cb(items: Vec<u32>) -> Vec<u32> {\n    let pre = 1;\n    let pre2 = pre + 1;\n    let out: Vec<u32> = items.into_iter().map(target_op).collect();\n    out\n}\n",
        ),
        (
            "/w/src/dyn_call.rs",
            "pub fn run_dyn(svc: &dyn Service) -> u32 {\n    let k = 1;\n    svc.target_op(k)\n}\n",
        ),
    ];
    let search = indexed(&files);
    let fs = MemFs::new(&files);
    let scope = Scope::new(None, &[], None, &fs);
    confirm_all(&search, &scope);

    let graph = SymbolGraph {
        callers: vec![
            edge("src/caller_a.rs", 5, "caller_a"),
            edge("src/caller_b.rs", 5, "caller_b"),
        ],
        ..Default::default()
    };
    let report = partial_report(
        vec![
            site("src/dyn_call.rs", 3, FrontierReason::DynamicReceiver),
            site("src/callbacks.rs", 6, FrontierReason::FunctionValue),
        ],
        2,
        false,
    );

    // Budget fits both Phase 1 compact lines + BOTH open-frontier snippets, leaving room for at most 0 confirmed snippets.
    let compact_only = pack_trace_snippets(
        &search,
        &scope,
        &graph,
        &report,
        "",
        SnippetLimits::full(120),
    );
    assert!(
        compact_only
            .compact_sites
            .contains("  src/caller_a.rs:5 | target_op(a)\n")
    );
    assert!(
        compact_only
            .compact_sites
            .contains("  src/caller_b.rs:5 | target_op(b)\n")
    );
    assert!(
        compact_only.context_snippets.is_empty(),
        "tight compact budget emits no snippets"
    );

    let open_first = pack_trace_snippets(
        &search,
        &scope,
        &graph,
        &report,
        "",
        SnippetLimits::full(620),
    );
    // Phase 1 compact lines are 100% preserved.
    assert!(
        open_first
            .compact_sites
            .contains("  src/caller_a.rs:5 | target_op(a)\n")
    );
    assert!(
        open_first
            .compact_sites
            .contains("  src/caller_b.rs:5 | target_op(b)\n")
    );
    // Phase 2 spends budget on open-frontier (`function_value/value_ref` before `dynamic_receiver`) FIRST.
    assert!(
        open_first
            .context_snippets
            .starts_with("open_frontier_context:\n"),
        "{}",
        open_first.context_snippets
    );
    let val_at = open_first
        .context_snippets
        .find("[function_value/value_ref] src/callbacks.rs:6 (in register_cb)")
        .expect("value_ref snippet");
    assert!(
        open_first
            .context_snippets
            .contains("  > 6|     let out: Vec<u32> = items.into_iter().map(target_op).collect();"),
        "{}",
        open_first.context_snippets
    );
    if let Some(dyn_at) = open_first
        .context_snippets
        .find("[dynamic_receiver] src/dyn_call.rs:3")
    {
        assert!(
            val_at < dyn_at,
            "function_value ranked ahead of dynamic_receiver:\n{}",
            open_first.context_snippets
        );
    }
    assert!(
        !open_first.context_snippets.contains("caller_context:"),
        "open sites took priority over confirmed snippets:\n{}",
        open_first.context_snippets
    );

    // Generous budget fits open-frontier snippets FIRST AND confirmed caller snippets SECOND.
    let full = pack_trace_snippets(
        &search,
        &scope,
        &graph,
        &report,
        "",
        SnippetLimits::full(2_400),
    );
    let open_pos = full
        .context_snippets
        .find("open_frontier_context:\n")
        .expect("open section");
    let conf_pos = full
        .context_snippets
        .find("caller_context:\n")
        .expect("confirmed section");
    assert!(
        open_pos < conf_pos,
        "open context precedes confirmed context:\n{}",
        full.context_snippets
    );
    assert!(
        full.open_snippets_only.is_some(),
        "fallback keeps open-only snippets"
    );
}

#[test]
fn overlapping_open_frontier_windows_deduplicate_in_one_cluster() {
    let files = [(
        "/w/src/multi_open.rs",
        "pub fn dispatch(xs: Vec<u32>) {\n    let a = 1;\n    let b = target_op;\n    let c = xs.into_iter().map(target_op).count();\n    let _ = (a, b, c);\n}\n",
    )];
    let search = indexed(&files);
    let fs = MemFs::new(&files);
    let scope = Scope::new(None, &[], None, &fs);
    confirm_all(&search, &scope);

    let report = partial_report(
        vec![
            site("src/multi_open.rs", 3, FrontierReason::UnaccountedCall),
            site("src/multi_open.rs", 4, FrontierReason::FunctionValue),
        ],
        2,
        false,
    );
    let packed = pack_trace_snippets(
        &search,
        &scope,
        &SymbolGraph::default(),
        &report,
        "",
        SnippetLimits::full(2_000),
    );
    assert_eq!(
        packed.context_snippets.matches("    2| ").count(),
        1,
        "overlapping line 2 printed once:\n{}",
        packed.context_snippets
    );
    assert!(
        packed
            .context_snippets
            .contains("  > 3|     let b = target_op;"),
        "{}",
        packed.context_snippets
    );
    assert!(
        packed
            .context_snippets
            .contains("  > 4|     let c = xs.into_iter().map(target_op).count();"),
        "{}",
        packed.context_snippets
    );
}

#[test]
fn reason_grouped_frontier_preserves_priority_separates_certified_hides_scope_capped_and_avoids_none()
 {
    let files = [
        ("/w/src/u.rs", "fn u_caller() {\n    target_op()\n}\n"),
        ("/w/src/v.rs", "fn reg_cb() {\n    let _ = target_op;\n}\n"),
        (
            "/w/src/d.rs",
            "fn via_dyn(x: &dyn T) {\n    x.target_op()\n}\n",
        ),
        ("/w/src/m.rs", "fn in_mac() {\n    invoke!(target_op);\n}\n"),
    ];
    let search = indexed(&files);
    let fs = MemFs::new(&files);
    let scope = Scope::new(None, &[], None, &fs);
    confirm_all(&search, &scope);

    let graph = SymbolGraph {
        callers: vec![edge("src/u.rs", 2, "u_caller")],
        tests: vec![edge("src/u.rs", 2, "t")],
        ..Default::default()
    };
    let report = partial_report(
        vec![
            site("src/m.rs", 2, FrontierReason::MacroOrUnparsed),
            site("src/d.rs", 2, FrontierReason::DynamicReceiver),
            site("src/v.rs", 2, FrontierReason::FunctionValue),
            site("src/u.rs", 2, FrontierReason::UnaccountedCall),
        ],
        7,
        false,
    );
    let structured = build_structured_frontier(&search, &scope, &report, &graph, "");
    assert_eq!(structured.certified.confirmed_callers, 1);
    assert_eq!(structured.certified.confirmed_tests, 1);
    assert_eq!(structured.omitted_open_total, 3);
    let reasons: Vec<FrontierReason> = structured.groups.iter().map(|g| g.reason).collect();
    assert_eq!(reasons, &REASON_ORDER[..4], "groups ordered by priority");

    let rendered = format_frontier_section(&structured, MAX_FRONTIER_BYTES_FULL);
    assert!(
        rendered.contains("open_frontier (4 groups; +3 more open; certified: 1 callers, 1 tests):"),
        "{rendered}"
    );
    assert!(
        rendered.contains("  [function_value] value_ref (1): src/v.rs:2 (reg_cb)"),
        "{rendered}"
    );
    let pos: Vec<usize> = [
        "[unaccounted_call]",
        "[function_value]",
        "[dynamic_receiver]",
        "[macro_or_unparsed]",
    ]
    .iter()
    .map(|tag| {
        rendered
            .find(tag)
            .unwrap_or_else(|| panic!("missing {tag} in:\n{rendered}"))
    })
    .collect();
    assert!(
        pos.windows(2).all(|w| w[0] < w[1]),
        "deterministic order:\n{rendered}"
    );

    // Tight byte cap reports omitted groups instead of `: none`.
    let tight = format_frontier_section(&structured, 180);
    assert!(!tight.contains(": none"), "{tight}");
    assert!(tight.contains("omitted (budget)"), "{tight}");

    // Under `scope_capped`, hidden counts are never leaked.
    let capped_report = partial_report(
        vec![site("src/v.rs", 2, FrontierReason::FunctionValue)],
        99,
        true,
    );
    let capped_struct = build_structured_frontier(&search, &scope, &capped_report, &graph, "");
    assert_eq!(capped_struct.omitted_open_total, 0);
    let capped_text = format_frontier_section(&capped_struct, MAX_FRONTIER_BYTES_FULL);
    assert!(capped_text.contains("scope_capped"), "{capped_text}");
    assert!(
        !capped_text.contains("99") && !capped_text.contains("98") && !capped_text.contains("(1)"),
        "{capped_text}"
    );
}

#[test]
fn two_phase_block_fit_sheds_snippets_before_compact_sites_and_gradual_packing_avoids_starvation() {
    // One huge caller (long lines in Tier B) followed by two small callers: gradual packing must not
    // starve the later smaller callers when uniform Tier B exceeds budget.
    let long = "z".repeat(180);
    let huge_src = format!(
        "pub fn huge_caller() {{\n    let a = \"{long}\";\n    let b = \"{long}\";\n    target_op(a, b);\n    let c = \"{long}\";\n    let d = \"{long}\";\n}}\n"
    );
    let files = [
        ("/w/src/huge.rs", huge_src.as_str()),
        ("/w/src/small1.rs", "pub fn s1() {\n    target_op();\n}\n"),
        ("/w/src/small2.rs", "pub fn s2() {\n    target_op();\n}\n"),
    ];
    let search = indexed(&files);
    let fs = MemFs::new(&files);
    let scope = Scope::new(None, &[], None, &fs);
    confirm_all(&search, &scope);

    let graph = SymbolGraph {
        callers: vec![
            edge("src/huge.rs", 4, "huge_caller"),
            edge("src/small1.rs", 2, "s1"),
            edge("src/small2.rs", 2, "s2"),
        ],
        ..Default::default()
    };
    let complete = CallerCheckReport {
        complete: true,
        scanned_files: 3,
        frontier: Vec::new(),
        total_open_sites: 0,
        unverified_files: 0,
        scope_capped: false,
        frontier_candidates: Vec::new(),
        set_aside_count: 0,
    };

    // Budget fits all 3 compact lines (~100 bytes) + small1/small2 snippets, NOT huge_caller's ~620B Tier B.
    let packed = pack_trace_snippets(
        &search,
        &scope,
        &graph,
        &complete,
        "",
        SnippetLimits::full(320),
    );
    assert!(
        packed
            .compact_sites
            .contains("  src/huge.rs:4 | target_op(a, b);\n"),
        "{}",
        packed.compact_sites
    );
    assert!(
        packed
            .compact_sites
            .contains("  src/small1.rs:2 | target_op();\n"),
        "{}",
        packed.compact_sites
    );
    assert!(
        packed
            .compact_sites
            .contains("  src/small2.rs:2 | target_op();\n"),
        "{}",
        packed.compact_sites
    );
    assert!(
        packed.context_snippets.contains("src/small1.rs:2"),
        "smaller later caller not starved:\n{}",
        packed.context_snippets
    );
    assert!(
        !packed.context_snippets.contains("src/huge.rs:4"),
        "oversized caller skipped cleanly:\n{}",
        packed.context_snippets
    );

    // `Block::fit` steps down: drops confirmed snippets first -> keeps open snippets + compact sites ->
    // drops open snippets next -> STILL keeps 100% of compact sites!
    let mk_block = || {
        Block {
        head: "src/lib.rs:1-3 [function target_op]\n".into(),
        body: "1: pub fn target_op() {}\n".into(),
        footer: vec![("callers: src/small1.rs:2 s1\n".into(), Default::default())],
        depth2: Vec::new(),
        compact_sites: "  src/small1.rs:2 | target_op()\n  src/small2.rs:2 | target_op()\n".into(),
        context_snippets: "open_frontier_context:\n  [function_value/value_ref] src/v.rs:2\n    2| target_op\ncaller_context:\n  src/small1.rs:2 s1\n    1| pub fn s1() {\n  > 2|     target_op();\n    3| }\n".into(),
        open_snippets_only: Some("open_frontier_context:\n  [function_value/value_ref] src/v.rs:2\n    2| target_op\n".into()),
        caller_check: "caller_check: partial (d1; open frontier: function_value; sites: src/v.rs:2)\n".into(),
        frontier_details: "open_frontier (1 group; certified: 2 callers, 0 tests):\n  [function_value] value_ref (1): src/v.rs:2\n".into(),
        verify: Default::default(),
        indirect_tests: Default::default(),
        stopped_hubs: Default::default(),
        graph: SymbolGraph::default(),
    }
    };
    let step1_room = mk_block().len() - 40;
    let step1 = mk_block().fit(step1_room).0.text;
    assert!(
        step1.contains("open_frontier_context:"),
        "open snippets survive step 1:\n{step1}"
    );
    assert!(
        !step1.contains("caller_context:"),
        "confirmed snippets shed first:\n{step1}"
    );
    assert!(
        step1.contains("  src/small1.rs:2 | target_op()")
            && step1.contains("  src/small2.rs:2 | target_op()")
    );

    let step2_room = step1.len() - 40;
    let step2 = mk_block().fit(step2_room).0.text;
    assert!(
        !step2.contains("open_frontier_context:"),
        "open snippets shed in step 2:\n{step2}"
    );
    assert!(
        step2.contains("  src/small1.rs:2 | target_op()")
            && step2.contains("  src/small2.rs:2 | target_op()"),
        "100% compact sites retained:\n{step2}"
    );
    assert!(
        step2.contains("caller_check: partial"),
        "caller_check protected:\n{step2}"
    );
}

#[test]
fn denied_drifted_or_unconfirmed_files_never_emit_snippets_or_frontier_counts() {
    let files = [
        ("/w/src/lib.rs", "pub fn secret_target() {}\n"),
        (
            "/w/src/ok.rs",
            "use crate::lib::secret_target;\nfn ok() {\n    let _ = secret_target;\n}\n",
        ),
        (
            "/w/src/secret/leak.rs",
            "use crate::lib::secret_target;\nfn leak() {\n    let _ = secret_target;\n}\n",
        ),
        (
            "/w/src/drifted.rs",
            "use crate::lib::secret_target;\nfn drift() {\n    let _ = secret_target;\n}\n",
        ),
    ];
    let search = indexed(&files);
    // Backend holds drifted bytes for `src/drifted.rs` and policy denies `/w/src/secret`.
    let backend = MemFs::new(&[
        files[0],
        files[1],
        files[2],
        ("/w/src/drifted.rs", "fn changed_on_disk() {}\n"),
    ]);
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/secret".into()],
        ..Default::default()
    };
    let scope = Scope::new(None, &[], Some(&policy), &backend);
    let args = CodeSearchArgs {
        query: "secret_target".into(),
        mode: Some("trace".into()),
        ..Default::default()
    };
    let hits = ranked(&search, &args, 10, &scope);
    scope.read_back_as_indexed(&hits);
    let traced = format_trace(&search, &hits, "secret_target", "", &scope);

    assert!(
        traced.contains("src/ok.rs:3"),
        "allowed confirmed value_ref shown:\n{traced}"
    );
    assert!(
        !traced.contains("secret/leak.rs") && !traced.contains("fn leak"),
        "policy-denied file never leaks:\n{traced}"
    );
    assert!(
        !traced.contains("drifted.rs") && !traced.contains("fn drift"),
        "drifted file never leaks:\n{traced}"
    );

    // Direct call with a synthetic report naming denied + drifted sites must also strip them and hide counts.
    let synthetic = partial_report(
        vec![
            site("src/ok.rs", 3, FrontierReason::FunctionValue),
            site("src/secret/leak.rs", 3, FrontierReason::FunctionValue),
            site("src/drifted.rs", 3, FrontierReason::UnaccountedCall),
        ],
        3,
        false,
    );
    let structured =
        build_structured_frontier(&search, &scope, &synthetic, &SymbolGraph::default(), "");
    assert!(
        structured.scope_capped,
        "filtered sites force scope_capped so counts never leak"
    );
    assert_eq!(structured.omitted_open_total, 0);
    let section = format_frontier_section(&structured, MAX_FRONTIER_BYTES_FULL);
    assert!(
        !section.contains("leak.rs")
            && !section.contains("drifted.rs")
            && !section.contains("(3)")
            && !section.contains("+2")
            && !section.contains("more open"),
        "{section}"
    );

    let packed = pack_trace_snippets(
        &search,
        &scope,
        &SymbolGraph::default(),
        &synthetic,
        "",
        SnippetLimits::full(2_000),
    );
    assert!(
        !packed.context_snippets.contains("leak.rs")
            && !packed.context_snippets.contains("drifted.rs"),
        "{}",
        packed.context_snippets
    );
    let _ = verified_caller_check_with_cap(
        &search,
        &scope,
        "src/lib.rs",
        &search.find_defs("secret_target", |_| true)[0].def,
        &SymbolGraph::default(),
        2,
    );
}

#[test]
fn confirmed_caller_snippets_step_down_smoothly_from_wide_to_tight_to_compact() {
    let long_fn = concat!(
        "pub fn long_caller() -> u32 {\n",
        "    let l2 = 2;\n",
        "    let l3 = 3;\n",
        "    let l4 = 4;\n",
        "    let l5 = 5;\n",
        "    let l6 = 6;\n",
        "    let l7 = target_op(l6);\n",
        "    let l8 = l7 + 1;\n",
        "    let l9 = l8 + 1;\n",
        "    let l10 = l9 + 1;\n",
        "    let l11 = l10 + 1;\n",
        "    l11\n",
        "}\n",
    );
    let short_fn =
        "pub fn short_caller() -> u32 {\n    let x = 1;\n    let y = 2;\n    target_op(x + y)\n}\n";
    let files = [("/w/src/long.rs", long_fn), ("/w/src/short.rs", short_fn)];
    let search = indexed(&files);
    let fs = MemFs::new(&files);
    let scope = Scope::new(None, &[], None, &fs);
    confirm_all(&search, &scope);

    let graph = SymbolGraph {
        callers: vec![
            edge("src/long.rs", 7, "long_caller"),
            edge("src/short.rs", 4, "short_caller"),
        ],
        ..Default::default()
    };
    let complete = CallerCheckReport {
        complete: true,
        scanned_files: 2,
        frontier: Vec::new(),
        total_open_sites: 0,
        unverified_files: 0,
        scope_capped: false,
        frontier_candidates: Vec::new(),
        set_aside_count: 0,
    };

    // Tier A (wide): long_caller (> 10 lines) gets header + `...` + ±2 (lines 5..=9); short_caller (<= 10) gets whole fn (lines 1..=5).
    let wide = pack_trace_snippets(
        &search,
        &scope,
        &graph,
        &complete,
        "",
        SnippetLimits::full(2_000),
    );
    assert!(
        wide.context_snippets
            .contains("    1| pub fn long_caller() -> u32 {\n    ...\n    5| "),
        "{}",
        wide.context_snippets
    );
    assert!(
        wide.context_snippets
            .contains("  > 7|     let l7 = target_op(l6);"),
        "{}",
        wide.context_snippets
    );
    assert!(
        wide.context_snippets
            .contains("    9|     let l9 = l8 + 1;"),
        "{}",
        wide.context_snippets
    );
    assert!(
        wide.context_snippets.contains("    2|     let x = 1;"),
        "short_caller shown whole:\n{}",
        wide.context_snippets
    );

    // Tier B (tight): fits both callers at header + ±1 (lines 6..=8 for long_caller, no line 5 or 9).
    let tight_budget = wide.compact_sites.len() + wide.context_snippets.len() - 60;
    let tight = pack_trace_snippets(
        &search,
        &scope,
        &graph,
        &complete,
        "",
        SnippetLimits::full(tight_budget),
    );
    assert!(
        tight
            .context_snippets
            .contains("    1| pub fn long_caller() -> u32 {\n    ...\n    6| "),
        "{}",
        tight.context_snippets
    );
    assert!(
        !tight.context_snippets.contains("let l5") && !tight.context_snippets.contains("let l9"),
        "stepped down to ±1:\n{}",
        tight.context_snippets
    );
    assert!(
        tight.context_snippets.contains("src/short.rs:4"),
        "second caller kept:\n{}",
        tight.context_snippets
    );

    // Tier C (compact only): tiny budget keeps 100% of compact lines and drops multi-line snippets.
    let compact = pack_trace_snippets(
        &search,
        &scope,
        &graph,
        &complete,
        "",
        SnippetLimits::full(wide.compact_sites.len() + 10),
    );
    assert_eq!(compact.compact_sites, wide.compact_sites);
    assert!(
        compact.context_snippets.is_empty(),
        "{}",
        compact.context_snippets
    );
}

#[test]
fn scope_capped_header_suppresses_group_total_and_over_cap_clusters_split_without_dropping_targets()
{
    // F1: under `scope_capped` with 3 groups trimmed by byte budget, header must not reveal total group count.
    let mut lines = String::from("pub fn chain() {\n");
    for i in 2..=24 {
        lines.push_str(&format!("    let line_{i} = target_op({i});\n"));
    }
    lines.push_str("}\n");
    let files = [
        ("/w/src/a.rs", lines.as_str()),
        ("/w/src/b.rs", "fn b() { let _ = target_op; }\n"),
        ("/w/src/c.rs", "fn c(x: &dyn T) { x.target_op(); }\n"),
    ];
    let search = indexed(&files);
    let fs = MemFs::new(&files);
    let scope = Scope::new(None, &[], None, &fs);
    confirm_all(&search, &scope);

    let capped_three = partial_report(
        vec![
            site("src/a.rs", 20, FrontierReason::UnaccountedCall),
            site("src/b.rs", 1, FrontierReason::FunctionValue),
            site("src/c.rs", 1, FrontierReason::DynamicReceiver),
        ],
        12,
        true,
    );
    let structured =
        build_structured_frontier(&search, &scope, &capped_three, &SymbolGraph::default(), "");
    let tight = format_frontier_section(&structured, 145);
    assert!(
        tight.starts_with("open_frontier (scope_capped; certified: 0 callers, 0 tests):\n"),
        "{tight}"
    );
    assert!(
        !tight.contains("3 groups") && !tight.contains("+2"),
        "must not leak withheld group count:\n{tight}"
    );
    assert!(
        tight.contains("more open frontier groups omitted (budget)"),
        "{tight}"
    );

    // F2: three chained overlapping windows in one file (lines 20, 14, 8) split cleanly past MAX_OPEN_CLUSTER_LINES
    // so the highest-priority target (line 20) is NEVER clipped out of its snippet.
    let chained = partial_report(
        vec![
            site("src/a.rs", 20, FrontierReason::UnaccountedCall),
            site("src/a.rs", 14, FrontierReason::FunctionValue),
            site("src/a.rs", 8, FrontierReason::DynamicReceiver),
        ],
        3,
        false,
    );
    let packed = pack_trace_snippets(
        &search,
        &scope,
        &SymbolGraph::default(),
        &chained,
        "",
        SnippetLimits::full(2_400),
    );
    assert!(
        packed
            .context_snippets
            .contains("  > 20|     let line_20 = target_op(20);"),
        "{}",
        packed.context_snippets
    );
    assert!(
        packed
            .context_snippets
            .contains("  > 14|     let line_14 = target_op(14);"),
        "{}",
        packed.context_snippets
    );
    assert!(
        packed
            .context_snippets
            .contains("  > 8|     let line_8 = target_op(8);"),
        "{}",
        packed.context_snippets
    );
}

#[test]
fn medium_limits_keep_all_eight_compact_callers_within_total_budget_and_spend_remainder_on_context()
{
    // F3: 8 compact rows of ~90 bytes (~720 bytes > 700, < 1_100) must ALL stay in Phase 1 and leave ~380 bytes for context.
    let pad = "x".repeat(62);
    let owned: Vec<(String, String)> = (0..8)
        .map(|i| {
            (
                format!("/w/src/m{i}.rs"),
                format!("pub fn m{i}() {{\n    target_op(\"{pad}_{i}\");\n}}\n"),
            )
        })
        .collect();
    let pairs: Vec<(&str, &str)> = owned
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let search = indexed(&pairs);
    let fs = MemFs::new(&pairs);
    let scope = Scope::new(None, &[], None, &fs);
    confirm_all(&search, &scope);

    let graph = SymbolGraph {
        callers: (0..8)
            .map(|i| edge(&format!("src/m{i}.rs"), 2, &format!("m{i}")))
            .collect(),
        ..Default::default()
    };
    let complete = CallerCheckReport {
        complete: true,
        scanned_files: 8,
        frontier: Vec::new(),
        total_open_sites: 0,
        unverified_files: 0,
        scope_capped: false,
        frontier_candidates: Vec::new(),
        set_aside_count: 0,
    };
    let packed = pack_trace_snippets(
        &search,
        &scope,
        &graph,
        &complete,
        "",
        SnippetLimits::medium(),
    );
    assert_eq!(
        packed.compact_sites.lines().count(),
        8,
        "all 8 compact callers fit in 1_100B total:\n{}",
        packed.compact_sites
    );
    assert!(
        packed.compact_sites.len() > 700 && packed.compact_sites.len() < 1_100,
        "len={}",
        packed.compact_sites.len()
    );
    assert!(
        !packed.context_snippets.is_empty(),
        "remaining ~380 bytes must render context snippets"
    );
    assert!(packed.compact_sites.len() + packed.context_snippets.len() <= 1_100);
}
