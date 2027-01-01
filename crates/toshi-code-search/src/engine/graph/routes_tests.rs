//! Shortest CALLS routes over an in-memory graph.

use super::{CallGraph, MAX_ROUTE_DEPTH, MAX_ROUTE_NODES, RouteHop, RouteOutcome, RouteReport};
use crate::engine::ast::{AstFileAnalysis, IndexedSymbol, RefSite, analyze_file};
use crate::engine::symbols::{SymbolDef, SymbolKind};

fn add_file(g: &mut CallGraph, path: &str, text: &str) {
    g.upsert_file(path, &analyze_file(path, text));
}

fn route(g: &CallGraph, from: &str, to: &str) -> RouteReport {
    g.shortest_route(from, to, MAX_ROUTE_DEPTH, |_| true)
}

fn found(report: RouteReport) -> Vec<RouteHop> {
    match report.outcome {
        RouteOutcome::Found { hops } => hops,
        other => panic!("expected a route, got {other:?}"),
    }
}

#[test]
fn direct_call_uses_first_call_not_an_earlier_reference() {
    let mut g = CallGraph::default();
    add_file(
        &mut g,
        "src/lib.rs",
        "fn a() {
    let alias = b;
    b();
    b();
}
fn b() {}
fn indirect() { let alias = b; }",
    );
    let hops = found(g.shortest_route("a", "b", 0, |_| true));
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].caller.def.name, "a");
    assert_eq!(hops[0].callee.def.name, "b");
    assert_eq!(hops[0].call_line, 3);
    assert_eq!(route(&g, "indirect", "b").outcome, RouteOutcome::NoRoute);
}

#[test]
fn chain_preserves_call_lines_and_reports_depth_exhaustion() {
    let mut g = CallGraph::default();
    add_file(
        &mut g,
        "lib.rs",
        "fn a() {
    b();
}
fn b() { c(); }
fn c() {
    d();
}
fn d() {}",
    );
    let hops = found(route(&g, "a", "d"));
    let steps: Vec<_> = hops
        .iter()
        .map(|h| {
            (
                h.caller.def.name.as_str(),
                h.callee.def.name.as_str(),
                h.call_line,
            )
        })
        .collect();
    assert_eq!(steps, [("a", "b", 2), ("b", "c", 4), ("c", "d", 6)]);
    let limited = g.shortest_route("a", "d", 2, |_| true);
    assert_eq!(limited.outcome, RouteOutcome::NoRoute);
    assert!(limited.truncated);
}

#[test]
fn diamond_prefers_shorter_then_stronger_then_earlier_calls() {
    let mut g = CallGraph::default();
    add_file(
        &mut g,
        "start.rs",
        "fn start() { weak(); late(); early(); }",
    );
    add_file(&mut g, "a.rs", "fn weak() { finish(); }");
    add_file(&mut g, "z/lib.rs", "fn late() { finish(); }");
    add_file(&mut g, "z/a.rs", "fn early() { finish(); }");
    add_file(&mut g, "z/end.rs", "fn finish() {}");
    // weak is reached first, but the other two final calls have stronger same-dir evidence.
    let hops = found(route(&g, "start", "finish"));
    assert_eq!(hops.len(), 2);
    assert_eq!(hops[0].callee.path, "z/a.rs");

    // Competing parents of a non-final node must obey the same rule.
    add_file(&mut g, "z/end.rs", "fn finish() { tail(); }\nfn tail() {}");
    let hops = found(route(&g, "start", "tail"));
    assert_eq!(hops[1].caller.path, "z/a.rs");

    add_file(
        &mut g,
        "z/a.rs",
        "fn earlier() { finish(); }\nfn early() { finish(); }",
    );
    add_file(
        &mut g,
        "start.rs",
        "fn start() { early(); earlier(); weak(); }",
    );
    assert_eq!(
        found(route(&g, "start", "finish"))[1].caller.def.start_line,
        1
    );
    add_file(&mut g, "start.rs", "fn start() { early(); finish(); }");
    assert_eq!(found(route(&g, "start", "finish")).len(), 1);
}

#[test]
fn cycles_terminate_with_and_without_an_exit() {
    let mut g = CallGraph::default();
    add_file(
        &mut g,
        "lib.rs",
        "fn a() { b(); }\nfn b() { a(); target(); }\nfn target() {}",
    );
    assert_eq!(found(route(&g, "a", "target")).len(), 2);
    assert_eq!(found(route(&g, "b", "target")).len(), 1);
    add_file(
        &mut g,
        "lib.rs",
        "fn a() { b(); }\nfn b() { a(); }\nfn target() {}",
    );
    let miss = route(&g, "a", "target");
    assert_eq!(miss.outcome, RouteOutcome::NoRoute);
    assert!(!miss.truncated);
    assert_eq!(miss.reverse_hops, None);
}

#[test]
fn same_symbol_checks_every_resolved_candidate_before_traversal() {
    let mut g = CallGraph::default();
    add_file(&mut g, "a.rs", "fn a() {}");
    add_file(&mut g, "b.rs", "fn a() { a(); }");
    assert!(matches!(
        route(&g, "a", "a").outcome,
        RouteOutcome::SameSymbol(_)
    ));
    let RouteOutcome::SameSymbol(loc) = route(&g, "a", "b.rs::a").outcome else {
        panic!("expected zero hops");
    };
    assert_eq!(loc.path, "b.rs");
}

#[test]
fn qualified_endpoints_prefer_exact_files_and_allow_suffixes_and_modules() {
    let mut g = CallGraph::default();
    add_file(
        &mut g,
        "src/a.rs",
        "struct Foo;\nimpl Foo { fn bar() { inner(); } }",
    );
    add_file(&mut g, "src/outer.rs", "fn inner() {}");
    for from in [
        "Foo::bar",
        "Foo.bar",
        "a.rs::Foo::bar",
        " ./src/a.rs::Foo::bar ",
        r"src\a.rs::Foo.bar",
    ] {
        let hops = found(route(&g, from, "outer::inner"));
        assert_eq!(hops[0].caller.container.as_deref(), Some("Foo"));
        assert_eq!(hops[0].callee.path, "src/outer.rs");
    }
    add_file(&mut g, "outer.rs", "fn inner() {}");
    let hops = found(route(&g, "/src/a.rs::Foo::bar", "outer.rs::inner"));
    assert_eq!(hops[0].callee.path, "outer.rs");
    assert_eq!(
        route(&g, "Foo.bar", "missing.rs::inner").outcome,
        RouteOutcome::TargetNotFound
    );
}

#[test]
fn reverse_route_is_a_hint_not_a_forward_success() {
    let mut g = CallGraph::default();
    add_file(&mut g, "lib.rs", "fn b() { a(); }\nfn a() {}");
    let report = route(&g, "a", "b");
    assert_eq!(report.outcome, RouteOutcome::NoRoute);
    assert_eq!(report.reverse_hops, Some(1));
    assert_eq!(route(&g, "b", "a").reverse_hops, None);
}

#[test]
fn unresolved_endpoints_are_distinguished() {
    let mut g = CallGraph::default();
    add_file(&mut g, "lib.rs", "fn existing() {}");
    for missing in ["absent", " "] {
        assert_eq!(
            route(&g, missing, "existing").outcome,
            RouteOutcome::SourceNotFound
        );
        assert_eq!(
            route(&g, "existing", missing).outcome,
            RouteOutcome::TargetNotFound
        );
    }
}

#[test]
fn disallowed_files_cannot_bridge_or_supply_endpoints() {
    let mut g = CallGraph::default();
    add_file(&mut g, "start.rs", "fn start() { bridge(); alternate(); }");
    add_file(&mut g, "hidden.rs", "fn bridge() { finish(); }");
    add_file(&mut g, "finish.rs", "fn finish() {}");
    let allow = |path: &str| path != "hidden.rs";
    assert_eq!(found(route(&g, "start", "finish")).len(), 2);
    assert_eq!(
        g.shortest_route("start", "finish", 10, allow).outcome,
        RouteOutcome::NoRoute
    );
    assert_eq!(
        g.shortest_route("start", "bridge", 10, allow).outcome,
        RouteOutcome::TargetNotFound
    );
    add_file(
        &mut g,
        "other.rs",
        "fn alternate() { detour(); }\nfn detour() { finish(); }",
    );
    let hops = found(g.shortest_route("start", "finish", 10, allow));
    assert_eq!(hops.len(), 3);
    assert_eq!(hops[0].callee.def.name, "alternate");
}

#[test]
fn full_node_budget_drops_the_last_branch_and_reports_truncation() {
    // Eight branches fan out to 512 leaves. The last leaf would reach finish.
    let mut g = CallGraph::default();
    let mut file = AstFileAnalysis {
        mentions: vec![],
        symbols: vec![],
        imports: vec![],
        refs: vec![],
    };
    let mut define = |name: String, calls: Vec<String>| {
        let index = file.symbols.len();
        let line = index + 1;
        file.symbols.push(IndexedSymbol {
            def: SymbolDef {
                name,
                kind: SymbolKind::Function,
                start_line: line,
                end_line: line,
            },
            container: None,
            is_test: false,
        });
        file.refs
            .extend(calls.into_iter().map(|target_name| RefSite {
                target_name,
                receiver: None,
                enclosing_symbol: Some(index),
                line,
                is_call: true,
                is_in_test: false,
                is_implements: false,
            }));
    };
    define(
        "root".into(),
        (0..8).map(|i| format!("branch{i}")).collect(),
    );
    for i in 0..8 {
        define(
            format!("branch{i}"),
            (0..64).map(|j| format!("leaf{}", 64 * i + j)).collect(),
        );
    }
    for i in 0..MAX_ROUTE_NODES {
        let calls = if i + 1 == MAX_ROUTE_NODES {
            vec!["finish".into()]
        } else {
            vec![]
        };
        define(format!("leaf{i}"), calls);
    }
    define("finish".into(), vec![]);
    g.upsert_file("lib.rs", &file);
    let miss = route(&g, "root", "finish");
    assert_eq!(miss.outcome, RouteOutcome::NoRoute);
    assert!(miss.truncated);
    assert_eq!(found(route(&g, "branch7", "finish")).len(), 2);
}
