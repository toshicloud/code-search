//! Query-local scoring must preserve the direct scorer's decisions and edge order.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;

use super::super::{
    CallGraph, GENERIC_NAMES, GraphCaps, GraphEdge, GraphView, ModuleEvidence, PreparedTarget, RefView,
    SELF_RECEIVERS, ScoreCache, SymbolDef, SymbolKind, Target, parent, starts_upper,
};
use super::{TRANSITIVE_CALLERS_NOTE, TransitiveCallerEdge, TransitiveCallersReport};
use crate::engine::ast::{AstFileAnalysis, ImportEntry, IndexedSymbol, RefSite};

fn function(name: &str, container: Option<&str>, start_line: usize) -> IndexedSymbol {
    IndexedSymbol {
        def: SymbolDef { name: name.into(), kind: SymbolKind::Function, start_line, end_line: start_line + 8 },
        container: container.map(str::to_owned),
        is_test: false,
    }
}

fn call(name: &str, receiver: Option<&str>, line: usize) -> RefSite {
    RefSite {
        target_name: name.into(),
        receiver: receiver.map(str::to_owned),
        enclosing_symbol: Some(0),
        line,
        is_call: true,
        is_in_test: false,
        is_implements: false,
    }
}

fn file(symbols: Vec<IndexedSymbol>, refs: Vec<RefSite>) -> AstFileAnalysis {
    AstFileAnalysis { symbols, refs, imports: vec![], mentions: vec![] }
}

#[test]
fn cached_scores_match_direct_lookups_and_scope_decisions() {
    let mut g = CallGraph::default();
    let mut type_def = function("kind", None, 20);
    type_def.def.kind = SymbolKind::Struct;
    g.upsert_file("gated.rs", &file(vec![type_def, function("parse", Some("other"), 1)], vec![]));
    let mut source = file(
        vec![function("outer", None, 1), function("outer", None, 3), function("new", Some("outer"), 4)],
        vec![call("new", None, 2), call("new", None, 5), call("new", None, 12)],
    );
    source.symbols[0].def.end_line = 15;
    source.symbols[1].def.end_line = 8;
    source.refs[2].is_call = false;
    g.upsert_file("main.rs", &source);
    source.imports.push(ImportEntry {
        local_name: "ns".into(), imported_name: "*".into(), module_path: "./lib".into(), is_reexport: false, line: 1,
    });
    g.upsert_file("app.ts", &source);
    g.upsert_file("lib.ts", &file(vec![function("new", None, 1)], vec![]));
    let graph = GraphView::delta_only(&g);
    for admit in [true, false] {
        let allow = |p: &str| admit || p != "gated.rs";
        let mut cache = ScoreCache::new(allow);
        for name in ["other", "kind", "other", "kind"] {
            assert_eq!(cache.is_known_type(&graph, name, "parse"), admit);
        }
        let nested = Target { path: "main.rs", name: "new", container: Some("outer"), start_line: 4 };
        let mut scopes = vec![];
        for g in graph.refs_named("new") {
            let mut view = graph.view(&g).unwrap();
            let prepared = cache.prepared_target(&graph, &nested);
            let result = cache.score_named(&graph, &nested, &prepared, &view, "new");
            if g.path == nested.path {
                scopes.push(result);
            } else {
                assert_eq!(result, None);
            }
            for (path, module) in [
                ("main.rs", None), ("lib.ts", None), ("lib.ts", Some("./lib")), ("lib.ts", Some("./wrong")),
            ] {
                view.module = module;
                for name in ["new", "parse"] {
                    for container in [None, Some("A"), Some("ns")] {
                        let target = Target { path, name, container, start_line: 4 };
                        let prepared = cache.prepared_target(&graph, &target);
                        for receiver in [None, Some("self"), Some("A"), Some("B"), Some("other"), Some("kind"), Some("ns")] {
                            view.receiver = receiver;
                            for caller in [None, Some("A")] {
                                view.caller_container = caller;
                                for reference in [name, "alias"] {
                                    assert_eq!(
                                        cache.score_named(&graph, &target, &prepared, &view, reference),
                                        graph.score_named_uncached(&target, &view, reference, &allow),
                                        "{path}:{name} {container:?} <- {}:{receiver:?} {caller:?} {reference} {module:?}", g.path,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(scopes, [None, Some(85), None]);
    }
}

#[test]
fn admitted_containers_and_type_defs_match_direct_receiver_checks() {
    let mut g = CallGraph::default();
    for (path, owner, ty) in [("a.rs", "left", "Alpha"), ("b.rs", "right", "Beta")] {
        let mut declaration = function(ty, None, 20);
        declaration.def.kind = SymbolKind::Struct;
        g.upsert_file(path, &file(vec![
            function("parse", Some(owner), 1), function("emit", Some("shared"), 10), declaration,
        ], vec![]));
    }
    let graph = GraphView::delta_only(&g);
    for a in [true, false] {
        for b in [true, false] {
            let allow = |p: &str| (a && p == "a.rs") || (b && p == "b.rs");
            let mut cache = ScoreCache::new(allow);
            for method in ["parse", "emit", "missing"] {
                let containers = graph.method_containers(method, &allow);
                for receiver in ["left", "right", "shared", "Alpha", "Beta", "unknown"] {
                    let direct = graph.is_known_type(receiver, method, &allow);
                    assert_eq!(containers.contains(receiver) || graph.is_type_def(receiver, &allow), direct);
                    assert_eq!(cache.is_known_type(&graph, receiver, method), direct);
                }
            }
        }
    }
}

#[test]
fn external_counts_and_repeated_callees_match_direct_barrel_scores_and_check_each_path_once() {
    let mut g = CallGraph::default();
    for path in ["a.ts", "z.ts"] {
        g.upsert_file(path, &file(vec![function("parseDoc", None, 1)], vec![]));
    }
    let mut barrel = file(vec![], vec![]);
    for (path, name) in [("direct.ts", "parseDoc"), ("app.ts", "facade")] {
        barrel.imports.push(ImportEntry {
            local_name: name.into(), imported_name: "parseDoc".into(), module_path: "./z".into(), is_reexport: true, line: 1,
        });
        let mut app = file(vec![function("run", None, 1)], vec![call(name, None, 2), call(name, None, 3)]);
        app.imports.push(ImportEntry {
            local_name: name.into(), imported_name: name.into(), module_path: "./barrel".into(), is_reexport: false, line: 1,
        });
        g.upsert_file(path, &app);
    }
    g.upsert_file("barrel.ts", &barrel);
    let graph = GraphView::delta_only(&g);
    let locs: Vec<_> = graph.defs_named("parseDoc").collect();
    let run = g.test_def("app.ts", "run").unwrap();
    for admit_barrel in [true, false] {
        let allow = |p: &str| admit_barrel || p != "barrel.ts";
        let seen = RefCell::new(HashSet::new());
        let check_once = |p: &str| {
            assert!(seen.borrow_mut().insert(p.to_owned()), "rechecked {p}");
            allow(p)
        };
        let mut counts = vec![0; locs.len()];
        let mut expected = Vec::new();
        for name in ["parseDoc", "facade"] {
            // Both repeated calls in the one production file have identical hints and count once.
            let site = graph.refs_named(name).next().unwrap();
            let view = graph.view(&site).unwrap();
            let scores: Vec<_> = locs.iter().map(|loc| {
                let target = Target { path: loc.path, name: loc.name, container: None, start_line: 1 };
                graph.score_named_uncached(&target, &view, name, &allow)
            }).collect();
            let best = scores.iter().copied().flatten().max();
            for (i, (loc, score)) in locs.iter().zip(scores).enumerate() {
                let Some(confidence) = score else { continue };
                if name == "parseDoc" {
                    counts[i] = usize::from(score == best && confidence >= 50);
                    continue;
                }
                expected.push(GraphEdge {
                    path: loc.path.into(), line: 1, symbol: Some(loc.name.into()), container: None, confidence,
                });
            }
        }
        assert_eq!(expected.len(), usize::from(admit_barrel));
        assert_eq!(graph.external_caller_counts("parseDoc", &locs, &check_once), counts);
        let ranked = graph.find_defs("parseDoc", allow);
        assert_eq!(ranked[0].path, if admit_barrel { "z.ts" } else { "a.ts" });
        seen.borrow_mut().clear();
        let mut cache = ScoreCache::new(check_once);
        let entry = graph.entry("app.ts").unwrap();
        for _ in 0..2 {
            let extra = cache.ts_barrel_targets(&graph, "app.ts", "./barrel", "facade", None);
            assert_eq!(extra, graph.ts_barrel_targets("app.ts", "./barrel", "facade", None, &allow));
            assert_eq!(extra.len(), usize::from(admit_barrel));
            assert_eq!(graph.callees("app.ts", entry, 0, &run, 10, &mut cache), expected);
        }
    }
}

#[test]
fn generic_second_hop_checks_each_path_once() {
    let mut g = CallGraph::default();
    g.upsert_file("leaf.rs", &file(vec![function("leaf", None, 1)], vec![]));
    g.upsert_file("maker.rs", &file(
        vec![function("new", Some("Maker"), 1)],
        vec![call("leaf", None, 2), call("new", Some("Maker"), 3)],
    ));
    for n in 0..24 {
        let path = format!("use{n:02}.rs");
        let ty = format!("Type{n}");
        let mut refs: Vec<_> = (2..7).map(|line| call("new", Some(&ty), line)).collect();
        if n < 3 {
            refs.push(call("new", Some("Maker"), 7));
        }
        g.upsert_file(&path, &file(vec![function("build", None, 1), function("new", Some(&ty), 10)], refs));
    }
    let count = Cell::new(0);
    let def = g.test_def("leaf.rs", "leaf").unwrap();
    let report = GraphView::delta_only(&g).transitive_callers("leaf.rs", &def, 2, 10, |path| {
        count.set(count.get() + 1);
        path != "use02.rs"
    });
    assert_eq!(count.get(), 26);
    let edge = |path: &str, line, name: &str, depth, via: &str, source: &str| TransitiveCallerEdge {
        path: path.into(), line, symbol: Some(name.into()), depth, via_callee: via.into(), via_path: source.into(), is_test: false,
    };
    assert_eq!(report, TransitiveCallersReport {
        callers: vec![
            edge("maker.rs", 2, "new", 1, "leaf", "leaf.rs"),
            edge("use00.rs", 7, "build", 2, "new", "maker.rs"),
            edge("use01.rs", 7, "build", 2, "new", "maker.rs"),
        ],
        truncated: 0, note: TRANSITIVE_CALLERS_NOTE,
    });
}

#[test]
fn callees_match_only_the_selected_containers() {
    let mut g = CallGraph::default();
    for (path, ty) in [("a.rs", "A"), ("b.rs", "B"), ("c.rs", "C")] {
        g.upsert_file(path, &file(vec![function("new", Some(ty), 1), function("parse", Some(ty), 10)], vec![]));
    }
    let refs = vec![call("new", Some("A"), 2), call("parse", Some("B"), 3), call("new", Some("A"), 4)];
    g.upsert_file("app.rs", &file(vec![function("run", None, 1)], refs));
    let def = g.test_def("app.rs", "run").unwrap();
    let graph = GraphView::delta_only(&g).symbol_graph("app.rs", &def, GraphCaps::TRACE, |_| true);
    let edge = |path: &str, ty: &str, name: &str, line| GraphEdge {
        path: path.into(), line, symbol: Some(name.into()), container: Some(ty.into()), confidence: 88,
    };
    assert_eq!(graph.callees, [edge("a.rs", "A", "new", 1), edge("b.rs", "B", "parse", 10)]);
}

fn node(g: &mut CallGraph, name: &str, targets: &[&str]) {
    let refs = targets.iter().enumerate().map(|(i, target)| call(target, None, i + 2)).collect();
    let mut symbol = function(name, None, 1);
    symbol.def.end_line = targets.len() + 2;
    g.upsert_file(&format!("{name}.rs"), &file(vec![symbol], refs));
}

fn chain(names: &[&str]) -> CallGraph {
    let mut g = CallGraph::default();
    for (i, name) in names.iter().enumerate() {
        node(&mut g, name, &names[i + 1..names.len().min(i + 2)]);
    }
    g
}

#[test]
fn chain_follows_both_directions_and_checks_each_path_once() {
    let g = chain(&["a", "b", "c", "d", "e"]);
    let graph = GraphView::delta_only(&g);
    let a = g.test_def("a.rs", "a").unwrap();
    let e = g.test_def("e.rs", "e").unwrap();
    let calls = Cell::new(0);
    let allow = |_: &str| {
        calls.set(calls.get() + 1);
        true
    };
    let up = graph.transitive_callers("e.rs", &e, 4, 1, allow);
    assert_eq!(calls.replace(0), 5);
    let down = graph.transitive_callees("a.rs", &a, 5, 1, allow);
    assert_eq!(calls.get(), 5);
    assert_eq!(down.note, "static AST transitive callees graph");
    assert_eq!((up.truncated, down.truncated), (0, 0));
    assert_eq!(
        up.callers.iter().map(|e| (e.depth, e.symbol.as_deref().unwrap())).collect::<Vec<_>>(),
        [(1, "d"), (2, "c"), (3, "b"), (4, "a")],
    );
    assert_eq!(
        down.callees.iter().map(|e| (e.depth, e.symbol.as_str(), e.via_path.as_str())).collect::<Vec<_>>(),
        [(1, "b", "a.rs"), (2, "c", "b.rs"), (3, "d", "c.rs"), (4, "e", "d.rs")],
    );
    assert_eq!(graph.transitive_callees("a.rs", &a, 0, 1, allow), Default::default());
    assert_eq!(graph.transitive_callees("missing.rs", &a, 5, 1, allow), Default::default());
    assert_eq!(graph.transitive_callees("a.rs", &a, 5, 1, |_| false), Default::default());
}

#[test]
fn twelve_hops_stop_at_ten_in_both_directions() {
    let g = chain(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m"]);
    let graph = GraphView::delta_only(&g);
    let a = g.test_def("a.rs", "a").unwrap();
    let m = g.test_def("m.rs", "m").unwrap();
    let up = graph.transitive_callers("m.rs", &m, 20, 1, |_| true);
    let down = graph.transitive_callees("a.rs", &a, 20, 1, |_| true);
    assert_eq!((up.callers.len(), down.callees.len()), (10, 10));
    assert_eq!((up.callers[9].depth, up.callers[9].path.as_str()), (10, "c.rs"));
    assert_eq!((down.callees[9].depth, down.callees[9].path.as_str()), (10, "k.rs"));
}

#[test]
fn two_and_three_node_cycles_never_revisit_a_definition() {
    for names in [&["a", "b"][..], &["a", "b", "c"]] {
        let mut g = chain(names);
        node(&mut g, names.last().unwrap(), &["a"]);
        let graph = GraphView::delta_only(&g);
        let a = g.test_def("a.rs", "a").unwrap();
        let up = graph.transitive_callers("a.rs", &a, 10, 10, |_| true);
        let down = graph.transitive_callees("a.rs", &a, 10, 10, |_| true);
        assert!(up.callers.iter().map(|e| e.symbol.as_deref().unwrap()).eq(names[1..].iter().copied().rev()));
        assert!(down.callees.iter().map(|e| e.symbol.as_str()).eq(names[1..].iter().copied()));
    }
}

#[test]
fn diamond_expands_the_first_ranked_branch_once() {
    let mut g = CallGraph::default();
    node(&mut g, "top", &["right", "left"]);
    node(&mut g, "right", &["leaf"]);
    node(&mut g, "left", &["leaf"]);
    node(&mut g, "leaf", &[]);
    let graph = GraphView::delta_only(&g);
    let top = g.test_def("top.rs", "top").unwrap();
    let leaf = g.test_def("leaf.rs", "leaf").unwrap();
    let up = graph.transitive_callers("leaf.rs", &leaf, 10, 10, |_| true);
    let down = graph.transitive_callees("top.rs", &top, 10, 10, |_| true);
    assert_eq!((up.callers.len(), down.callees.len()), (3, 3));
    let caller = &up.callers[2];
    let callee = &down.callees[2];
    assert_eq!((caller.depth, caller.path.as_str(), caller.via_callee.as_str()), (2, "top.rs", "left"));
    assert_eq!((callee.depth, callee.path.as_str(), callee.via_caller.as_str()), (2, "leaf.rs", "left"));
}

#[test]
fn blocked_middle_hides_both_sides_of_the_chain() {
    let g = chain(&["a", "b", "c", "d", "e"]);
    let graph = GraphView::delta_only(&g);
    let a = g.test_def("a.rs", "a").unwrap();
    let e = g.test_def("e.rs", "e").unwrap();
    let allow = |path: &str| path != "c.rs";
    let up = graph.transitive_callers("e.rs", &e, 10, 10, allow);
    let down = graph.transitive_callees("a.rs", &a, 10, 10, allow);
    assert_eq!((up.callers.len(), down.callees.len()), (1, 1));
    assert_eq!((up.callers[0].path.as_str(), down.callees[0].path.as_str()), ("d.rs", "b.rs"));
}

#[test]
fn test_symbols_are_leaves_in_both_directions() {
    let mut g = chain(&["a", "b", "c", "d", "e"]);
    let mut test = function("c", None, 1);
    test.is_test = true;
    g.upsert_file("c.rs", &file(vec![test], vec![call("d", None, 2)]));
    let graph = GraphView::delta_only(&g);
    let a = g.test_def("a.rs", "a").unwrap();
    let e = g.test_def("e.rs", "e").unwrap();
    let up = graph.transitive_callers("e.rs", &e, 10, 10, |_| true);
    let down = graph.transitive_callees("a.rs", &a, 10, 10, |_| true);
    assert_eq!((up.callers.len(), down.callees.len()), (2, 2));
    assert!(up.callers[1].is_test && down.callees[1].is_test);
    assert_eq!((up.callers[1].path.as_str(), down.callees[1].path.as_str()), ("c.rs", "c.rs"));
}

// Bidirectional spokes let one graph exercise the same fanout in both directions.
fn hub(width: usize, leaves: usize) -> CallGraph {
    let mut g = CallGraph::default();
    let spokes: Vec<_> = (0..width).map(|i| format!("spoke{i:03}")).collect();
    node(&mut g, "hub", &spokes.iter().map(String::as_str).collect::<Vec<_>>());
    for (i, spoke) in spokes.iter().enumerate() {
        let mut targets = vec!["hub".to_owned()];
        for j in 0..leaves {
            let outer = format!("outer{i:03}_{j:03}");
            node(&mut g, &outer, &[spoke]);
            targets.push(outer);
        }
        let refs: Vec<_> = targets.iter().enumerate().map(|(n, t)| call(t, None, n + 2)).collect();
        let mut symbol = function(spoke, None, 1);
        symbol.def.end_line = refs.len() + 2;
        // Put the first spoke in a different directory: it sorts first by path but scores lower.
        let dir = if i == 0 { "away/" } else { "" };
        g.upsert_file(&format!("{dir}{spoke}.rs"), &file(vec![symbol], refs));
    }
    g
}

#[test]
fn two_hop_callers_expand_every_spoke_but_deeper_walks_bound_the_frontier() {
    // Cross both the frontier limit and, on the larger hub, the total visit limit.
    for width in [26, 260] {
        let g = hub(width, 1);
        let graph = GraphView::delta_only(&g);
        let root = g.test_def("hub.rs", "hub").unwrap();
        let shallow = graph.transitive_callers("hub.rs", &root, 2, 30, |_| true);
        assert_eq!(shallow.callers.iter().filter(|e| e.depth == 2).count(), width.min(30));
        assert_eq!(shallow.truncated, 2 * width.saturating_sub(30));
        if width == 26 {
            let deep = graph.transitive_callers("hub.rs", &root, 3, 30, |_| true);
            let outer = deep.callers.iter().filter(|e| e.depth == 2).map(|e| &e.path);
            let expected: Vec<_> = (1..=24).map(|i| format!("outer{i:03}_000.rs")).collect();
            assert!(outer.eq(&expected));
        }
    }
}

#[test]
fn only_the_best_twenty_four_spokes_expand_and_caps_apply_per_depth() {
    let g = hub(25, 1);
    let graph = GraphView::delta_only(&g);
    let hub = g.test_def("hub.rs", "hub").unwrap();
    let up = graph.transitive_callers("hub.rs", &hub, 4, 25, |_| true);
    let down = graph.transitive_callees("hub.rs", &hub, 4, 25, |_| true);
    let expected: Vec<_> = (1..=24).map(|i| format!("outer{i:03}_000.rs")).collect();
    assert_eq!((up.callers.len(), down.callees.len()), (49, 49));
    assert!(up.callers.iter().filter(|e| e.depth == 2).map(|e| &e.path).eq(&expected));
    assert!(down.callees.iter().filter(|e| e.depth == 2).map(|e| &e.path).eq(&expected));
    let up = graph.transitive_callers("hub.rs", &hub, 4, 1, |_| true);
    let down = graph.transitive_callees("hub.rs", &hub, 4, 1, |_| true);
    assert_eq!((up.truncated, down.truncated), (47, 47));
}

#[test]
fn deep_visits_count_the_root_but_direct_hubs_are_never_cut_early() {
    for (width, leaves, total) in [(24, 12, 255), (270, 0, 270)] {
        let g = hub(width, leaves);
        let graph = GraphView::delta_only(&g);
        let hub = g.test_def("hub.rs", "hub").unwrap();
        let up = graph.transitive_callers("hub.rs", &hub, 10, 1, |_| true);
        let down = graph.transitive_callees("hub.rs", &hub, 10, 1, |_| true);
        assert_eq!(up.callers.len() + up.truncated, total);
        assert_eq!(down.callees.len() + down.truncated, total);
    }
}

// Keep the original scorer independent of the cache and its early returns.
impl GraphView<'_> {
    fn score_named_uncached(
        &self,
        target: &Target<'_>,
        view: &RefView<'_, '_>,
        ref_name: &str,
        allow_path: &impl Fn(&str) -> bool,
    ) -> Option<u8> {
        if let Some(in_scope) = PreparedTarget::new(self, target).rust_nested_fn_in_scope(target, view) {
            return in_scope.then_some(if view.site.is_call() { 85 } else { 80 });
        }
        let same_file = view.path == target.path;
        let same_dir = parent(view.path) == parent(target.path);
        let caller_container = view.caller_container;
        let evidence = view.module.map(|m| {
            self.resolve_module_evidence(view.path, m, ref_name, view.receiver, target.path, target.name, allow_path)
        });
        if ref_name != target.name && evidence != Some(ModuleEvidence::Matched) {
            return None;
        }
        if evidence == Some(ModuleEvidence::DefiniteMismatch) {
            return None;
        }
        let is_ns_recv = view.receiver.is_some_and(|r| self.is_namespace_import(view.path, r, view.module));
        let mut score: i32 = 50;
        let mut disambiguated = evidence == Some(ModuleEvidence::Matched);

        match (view.receiver, target.container) {
            (Some(r), Some(tc)) if !is_ns_recv && r == tc => {
                score += 30;
                disambiguated = true;
            }
            (Some(r), Some(tc)) if SELF_RECEIVERS.contains(&r) => {
                if same_file && caller_container == Some(tc) {
                    score += 25;
                    disambiguated = true;
                }
            }
            (Some(r), Some(_)) => {
                if is_ns_recv || self.is_known_type(r, target.name, allow_path) || starts_upper(r) {
                    return None;
                }
                score -= 10;
            }
            (Some(r), None) => {
                if !SELF_RECEIVERS.contains(&r) && !is_ns_recv {
                    if self.is_known_type(r, target.name, allow_path) {
                        return None;
                    }
                    if starts_upper(r) && evidence != Some(ModuleEvidence::Matched) {
                        score -= 15;
                    }
                }
            }
            (None, Some(tc)) => {
                if same_file && caller_container == Some(tc) {
                    score += 20;
                    disambiguated = true;
                } else {
                    score -= 10;
                }
            }
            (None, None) => disambiguated |= same_file,
        }

        if GENERIC_NAMES.contains(&target.name) && !disambiguated {
            return None;
        }
        match evidence {
            Some(ModuleEvidence::Matched) => score += 25,
            Some(ModuleEvidence::Mismatch) => score -= 20,
            Some(ModuleEvidence::Neutral | ModuleEvidence::DefiniteMismatch) | None => {}
        }
        if same_file {
            score += 15;
        } else if same_dir {
            score += 8;
        }
        if !view.site.is_call() {
            score -= 5;
        }
        u8::try_from(score.clamp(1, 100)).ok()
    }
}
