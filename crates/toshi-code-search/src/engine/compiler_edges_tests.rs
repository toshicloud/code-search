//! CE01 storage, shard overlay visibility, and AST/compiler graph joins.

use crate::shard_store::InMemoryShardStore;
use super::compiler_edges::*;
use super::graph::GraphView;
use super::{
    BaseLayer, CodeSearchIndex, GraphCaps, GraphEdge, SymbolDef, SymbolGraph, SymbolKind, TransitiveCallersReport,
};

fn call(from: &str, name: &str, line: usize, to: &str, target: &str) -> CompilerEdge {
    CompilerEdge {
        caller_path: from.into(),
        caller_line: line,
        caller_symbol: Some(name.into()),
        callee_path: to.into(),
        callee_line: 1,
        callee_symbol: target.into(),
        kind: CompilerEdgeKind::Calls,
        source: EdgeSource::Lsp,
        confidence: 99,
    }
}

fn root() -> SymbolDef {
    SymbolDef { name: "target".into(), kind: SymbolKind::Function, start_line: 1, end_line: 4 }
}

#[test]
fn dedup_keeps_the_best_confidence_and_indexes_recovered_caller() {
    let mut store = CompilerEdgeStore::default();
    let mut site = call("a.rs", "run", 7, "b.rs", "fetch");
    site.caller_symbol = None;
    site.confidence = 1;
    assert_eq!(store.insert_edges([site.clone(), site.clone()]), 1);
    assert_eq!(store.incoming("b.rs", "fetch")[0].confidence, 1);
    assert!(store.outgoing("a.rs", "run").is_empty());
    site.caller_symbol = Some("run".into());
    site.confidence = 255;
    assert_eq!(store.insert_edges([site.clone()]), 0);
    site.confidence = 96;
    assert_eq!(store.insert_edges([site.clone()]), 0);
    assert_eq!(store.outgoing("a.rs", "run")[0].confidence, 100);
    assert_eq!(store.outgoing("a.rs", "run"), store.incoming("b.rs", "fetch"));
    site.kind = CompilerEdgeKind::MacroSite;
    assert_eq!(store.insert_edges([site]), 1);
    for path in ["", "/tmp/file", "../a", "a/../b", "a\0b", "a\\b", "C:/src/foo"] {
        assert_eq!(store.insert_edges([call(path, "x", 1, "b.rs", "y"), call("a.rs", "x", 1, path, "y")]), 0);
    }
    assert_eq!(store.len(), 2);
}

#[test]
fn each_source_keeps_its_own_confidence_and_provenance_for_one_site() {
    let edge = |source, confidence| CompilerEdge { source, confidence, ..call("a.rs", "run", 7, "b.rs", "fetch") };
    let (scip, lsp) = (edge(EdgeSource::Scip, 80), edge(EdgeSource::Lsp, 95));
    for order in [[scip.clone(), lsp.clone()], [lsp.clone(), scip.clone()]] {
        let mut store = CompilerEdgeStore::default();
        assert_eq!(store.insert_edges(order), 2, "one per source, neither taking over the other");
        let mut held: Vec<_> = store.incoming("b.rs", "fetch").iter().map(|e| (e.source as u8, e.confidence)).collect();
        held.sort_unstable();
        assert_eq!(held, [(EdgeSource::Lsp as u8, 95), (EdgeSource::Scip as u8, 80)]);
        let mut copy = CompilerEdgeStore::decode(&store.encode().unwrap()).unwrap();
        assert_eq!(copy.incoming("b.rs", "fetch").len(), 2, "sealed and read back apart");
        copy.clear_source(EdgeSource::Scip);
        assert_eq!(copy.incoming("b.rs", "fetch"), [&lsp], "a replaced index takes only its own edges");
    }
    // Both sources of one site are still one caller, at the better confidence.
    let index = CodeSearchIndex::new();
    let to_root = |e| CompilerEdge { callee_path: "root.rs".into(), callee_symbol: "target".into(), ..e };
    index.record_compiler_edges([scip, lsp].map(to_root));
    let graph = index.symbol_graph("root.rs", &root(), GraphCaps::TRACE, |_| true);
    assert_eq!(graph.callers.iter().map(|e| (e.line, e.confidence)).collect::<Vec<_>>(), [(7, 95)]);
    assert_eq!(index.transitive_callers("root.rs", &root(), 2, 10, |_| true).callers.len(), 1);
}

#[test]
fn edge_cap_still_allows_existing_edges_to_be_upgraded() {
    let mut store = CompilerEdgeStore::default();
    let mut edge = call("a", "a", 1, "b", "b");
    edge.caller_symbol = None;
    let edges = (1..=MAX_COMPILER_EDGES + 1).map(|caller_line| CompilerEdge { caller_line, ..edge.clone() });
    assert_eq!(store.insert_edges(edges), MAX_COMPILER_EDGES);
    assert_eq!(store.len(), MAX_COMPILER_EDGES);
    assert_eq!(store.insert_edges([call("a", "a", 1, "b", "b")]), 0);
    assert_eq!(store.outgoing("a", "a").len(), 1);
}

#[test]
fn invalidate_either_endpoint_reindexes_survivors_and_only_forgets_local_harvests() {
    let mut store = CompilerEdgeStore::default();
    let keep = call("a.rs", "x", 1, "b.rs", "y");
    store.mark_scip_ingested("index-one", "all");
    store.mark_harvested("a.rs", "x", "old");
    store.mark_harvested("a.rs", "x", "current");
    assert!(!store.is_harvested("a.rs", "x", "old"));
    for _ in 0..3 {
        store.mark_harvested("edit.rs", "z", "changed");
        store.insert_edges([
            call("edit.rs", "z", 1, "b.rs", "y"),
            keep.clone(),
            call("a.rs", "x", 4, "edit.rs", "z"),
            call("edit.rs", "z", 5, "edit.rs", "other"),
        ]);
        assert_eq!(store.invalidate_file("edit.rs"), 3);
        assert_eq!(store.invalidate_file("edit.rs"), 0);
        assert!(!store.is_harvested("edit.rs", "z", "changed"));
        assert!(store.is_harvested("a.rs", "x", "current"));
        assert_eq!(store.incoming("b.rs", "y"), [&keep]);
        assert_eq!(store.outgoing("a.rs", "x"), [&keep]);
        assert!(store.incoming("edit.rs", "z").is_empty());
        assert!(store.outgoing("edit.rs", "z").is_empty());
    }
    assert!(store.scip_ingested("index-one", "all"));
    store.mark_scip_ingested("index-two", "all");
    assert!(!store.scip_ingested("index-one", "all"));
    assert!(store.scip_ingested("index-two", "all"));
    store.mark_harvested("empty.rs", "nothing", "no-calls");
    assert_eq!(store.invalidate_file("empty.rs"), 0);
    assert!(!store.is_harvested("empty.rs", "nothing", "no-calls"));
}

#[test]
fn binary_round_trip_rebuilds_both_directions_and_rejects_malformed_records() {
    let mut store = CompilerEdgeStore::decode(&[]).unwrap();
    assert!(store.is_empty());
    assert!(store.encode().unwrap().is_empty());
    let first = call("src/é.rs", "x", 7, "b.rs", "fetch");
    let mut second = call("other", "y", 9, "b.rs", "fetch");
    second.caller_symbol = None;
    second.kind = CompilerEdgeKind::MacroSite;
    second.source = EdgeSource::Scip;
    let third = CompilerEdge { kind: CompilerEdgeKind::Implements, ..first.clone() };
    store.insert_edges([first.clone(), second.clone(), third.clone()]);
    let bytes = store.encode().unwrap();
    assert_eq!(&bytes[..8], b"CE01\x01\0\0\0");
    let copy = CompilerEdgeStore::decode(&bytes).unwrap();
    assert_eq!(copy.incoming("b.rs", "fetch"), [&first, &second, &third]);
    assert_eq!(copy.outgoing("src/é.rs", "x"), [&first, &third]);
    assert_eq!(copy.encode().unwrap(), bytes);
    for len in 1..bytes.len() {
        assert!(CompilerEdgeStore::decode(&bytes[..len]).is_err(), "length {len}");
    }
    let record = bytes.len() - 3 * 28;
    let rejects = |offset: usize, bad: &[u8]| {
        let mut corrupt = bytes.clone();
        corrupt[offset..offset + bad.len()].copy_from_slice(bad);
        assert!(CompilerEdgeStore::decode(&corrupt).is_err(), "offset {offset}");
    };
    for off in [0, 4, 8, 12, 16, record - 4, record, record + 12, record + 20] {
        rejects(off, &u32::MAX.to_le_bytes());
    }
    rejects(record + 8, &999u32.to_le_bytes());
    for off in [24, 25, 27] {
        rejects(record + off, &[0xff]);
    }
    rejects(16, b"../");
    rejects(16, b"/");
    let mut extra = bytes;
    extra.push(0);
    assert!(CompilerEdgeStore::decode(&extra).is_err());
}

fn reopened(edges: Vec<CompilerEdge>) -> CodeSearchIndex {
    let mut index = CodeSearchIndex::new();
    let store = InMemoryShardStore::new();
    let mut files = std::collections::BTreeMap::new();
    let hash = crate::sha256::sha256_hex(b"// indexed");
    for path in ["root.rs", "base.rs", "gone.rs", "replaced.rs", "tests/check.rs", "hidden.rs", "leaf.rs"] {
        assert!(index.upsert_file_with_analysis_and_hash(path, "// indexed", None, Some(&hash)));
        files.insert(path.to_owned(), hash.clone());
    }
    index.record_compiler_edges(edges);
    assert!(index.seal_to_shard(&store, "key"));
    let mut fresh = CodeSearchIndex::new();
    assert!(fresh.reopen_shard(&store, "key", &files));
    fresh
}

#[test]
fn seal_to_shard_preserves_lsp_without_a_server() {
    let index = reopened(vec![call("base.rs", "middle", 8, "root.rs", "target")]);
    let graph = index.symbol_graph("root.rs", &root(), GraphCaps::TRACE, |_| true);
    assert_eq!(graph.callers[0].symbol.as_deref(), Some("middle"));
}

#[test]
fn same_named_methods_keep_distinct_callers_and_callees() {
    let mut index = CodeSearchIndex::new();
    index.upsert_file("methods.rs", "impl A { fn run() {\n\n\n\n} }\n\n\n\n\nimpl B { fn run() {\n\n\n\n\n} }");
    index.record_compiler_edges([
        call("a.rs", "a", 1, "methods.rs", "run"),
        CompilerEdge { callee_line: 10, ..call("b.rs", "b", 1, "methods.rs", "run") },
        call("methods.rs", "run", 3, "root.rs", "target"),
        call("methods.rs", "run", 12, "other.rs", "other"),
    ]);
    for (start_line, end_line, caller, callee) in [(1, 5, "a.rs", "root.rs"), (10, 15, "b.rs", "other.rs")] {
        let def = SymbolDef { name: "run".into(), start_line, end_line, ..root() };
        let graph = index.symbol_graph("methods.rs", &def, GraphCaps::TRACE, |_| true);
        assert_eq!((graph.callers.len(), graph.callees.len()), (1, 1));
        assert_eq!(graph.callers[0].path, caller);
        assert_eq!(graph.callees[0].path, callee);
    }
    let report = index.transitive_callers("root.rs", &root(), 2, 10, |_| true);
    assert_eq!(report.callers.iter().filter(|e| e.depth == 2).map(|e| e.path.as_str()).collect::<Vec<_>>(), ["a.rs"]);
}

#[test]
fn scip_replacement_retires_old_edges_and_broader_scope_adds_docs() {
    // a.rs defines x; b.rs references x.
    let bytes = b"\x12\x12\x0a\x04a.rs\x12\x0a\x0a\x03\0\0\x01\x12\x01x\x18\x01\
                  \x12\x10\x0a\x04b.rs\x12\x08\x0a\x03\0\0\x01\x12\x01x";
    let index = CodeSearchIndex::new();
    let lsp = call("c.rs", "c", 1, "a.rs", "x");
    index.record_compiler_edges([lsp.clone()]);
    index.mark_compiler_edges_harvested("a.rs", "x", "sha");
    assert_eq!(index.ingest_scip_bytes(bytes, "one", "all", |_| true), Ok(1));
    let replacement = bytes.map(|b| if b == b'b' { b'd' } else { b });
    assert_eq!(index.ingest_scip_bytes(&replacement, "two", "a", |p| p == "a.rs"), Ok(0));
    assert_eq!(index.compiler_edges().incoming("a.rs", "x"), [&lsp]);
    assert!(index.compiler_edges_harvested("a.rs", "x", "sha"));
    assert!(!index.scip_already_ingested("two", "all"));
    assert_eq!(index.ingest_scip_bytes(&replacement, "two", "all", |_| true), Ok(1));
    assert_eq!(index.compiler_edges().incoming("a.rs", "x")[1].caller_path, "d.rs");
}

fn fixture() -> (BaseLayer, CodeSearchIndex, CompilerEdgeStore) {
    let mut base = reopened(vec![
        call("base.rs", "middle", 8, "root.rs", "target"),
        call("tests/check.rs", "check", 7, "root.rs", "target"),
        call("hidden.rs", "private", 6, "root.rs", "target"),
        call("missing.rs", "absent", 1, "root.rs", "target"),
        call("leaf.rs", "parent", 3, "base.rs", "middle"),
        call("leaf.rs", "from_base", 4, "base.rs", "middle"),
        call("root.rs", "target", 2, "leaf.rs", "leaf"),
        call("gone.rs", "gone", 3, "root.rs", "target"),
        call("root.rs", "target", 3, "gone.rs", "gone"),
        call("replaced.rs", "old", 3, "root.rs", "target"),
        call("root.rs", "target", 4, "replaced.rs", "old"),
    ]).base.unwrap();
    assert!(base.tombstone(base.lookup_live("gone.rs").unwrap()));
    let mut index = CodeSearchIndex::new();
    index.upsert_file("replaced.rs", "fn replacement() {}");
    let mut delta = CompilerEdgeStore::default();
    delta.insert_edges([
        CompilerEdge { kind: CompilerEdgeKind::MacroSite, ..call("delta.rs", "warm", 2, "root.rs", "target") },
        CompilerEdge { kind: CompilerEdgeKind::Implements, ..call("impl.rs", "method", 1, "root.rs", "target") },
        call("root.rs", "target", 3, "extra.rs", "child"),
        call("hidden.rs", "private", 9, "root.rs", "target"),
    ]);
    (base, index, delta)
}

#[test]
fn symbol_graph_merges_live_base_and_delta_routes_tests_and_upgrades_ast_sites_within_caps() {
    let (base, index, delta) = fixture();
    let names = Default::default();
    let view = GraphView::with_names(Some(&base), &index.graph, &names);
    let mut graph = SymbolGraph::default();
    graph.callers.push(GraphEdge { path: "base.rs".into(), line: 8, symbol: None, container: None, confidence: 40 });
    merge_symbol_graph(&view, &delta, "root.rs", &root(), GraphCaps::TRACE, &|p| p != "hidden.rs", &mut graph);
    let callers: Vec<_> = graph.callers.iter().map(|e| (e.path.as_str(), e.symbol.as_deref(), e.confidence)).collect();
    assert_eq!(callers, [("base.rs", Some("middle"), 99), ("delta.rs", Some("warm"), 99)]);
    assert_eq!(graph.tests.len(), 1);
    assert_eq!(graph.tests[0].path, "tests/check.rs");
    assert_eq!(graph.callees.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["extra.rs", "leaf.rs"]);
    let mut capped = SymbolGraph::default();
    let caps = GraphCaps { callers: 1, tests: 0, callees: 1 };
    merge_symbol_graph(&view, &delta, "root.rs", &root(), caps, &|_| true, &mut capped);
    assert_eq!((capped.callers.len(), capped.tests.len(), capped.callees.len()), (1, 0, 1));
    assert_eq!(capped.callers[0].path, "base.rs");
    let mut denied = SymbolGraph::default();
    merge_symbol_graph(&view, &delta, "root.rs", &root(), caps, &|p| p != "root.rs", &mut denied);
    assert_eq!(denied, SymbolGraph::default());
}

#[test]
fn transitive_callers_joins_live_shard_delta_and_ast_in_both_directions() {
    let (base, mut index, mut delta) = fixture();
    index.upsert_file("delta.rs", "fn warm() {\n}\nfn ast_grandparent() { warm(); }");
    index.upsert_file("ast.rs", "fn target() {}\nfn ast_caller() { target(); }");
    delta.insert_edges([
        call("root.rs", "target", 2, "root.rs", "target"),
        CompilerEdge { callee_line: 2, ..call("ancestor.rs", "ancestor", 4, "ast.rs", "ast_caller") },
        call("leaf.rs", "parent", 3, "delta.rs", "warm"),
    ]);
    let names = Default::default();
    let view = GraphView::with_names(Some(&base), &index.graph, &names);
    let allow = |p: &str| p != "hidden.rs";
    let mut report = TransitiveCallersReport::default();
    merge_transitive_callers(&view, &delta, "root.rs", &root(), 2, 20, &allow, &mut report);
    let direct: Vec<_> = report.callers.iter().filter(|e| e.depth == 1).map(|e| e.path.as_str()).collect();
    assert_eq!(direct, ["base.rs", "delta.rs", "tests/check.rs"]);
    assert!(report.callers.iter().any(|e| e.is_test && e.path == "tests/check.rs"));
    assert!(report.callers.iter().any(|e| e.depth == 2 && e.symbol.as_deref() == Some("ast_grandparent")));
    assert_eq!(report.callers.iter().filter(|e| e.path == "leaf.rs" && e.line == 3).count(), 1);
    assert!(report.callers.iter().any(|e| e.depth == 2 && e.line == 4 && e.via_callee == "middle"));
    let mut ast = view.transitive_callers("ast.rs", &root(), 2, 20, allow);
    assert!(ast.callers.iter().any(|e| e.symbol.as_deref() == Some("ast_caller")));
    merge_transitive_callers(&view, &delta, "ast.rs", &root(), 2, 20, &allow, &mut ast);
    assert!(ast.callers.iter().any(|e| e.depth == 2 && e.path == "ancestor.rs" && e.via_callee == "ast_caller"));
    let mut limited = TransitiveCallersReport::default();
    merge_transitive_callers(&view, &delta, "root.rs", &root(), 1, 2, &allow, &mut limited);
    assert_eq!(limited.callers.len(), 2);
    assert_eq!(limited.truncated, 1);
}

#[test]
fn merge_transitive_callers_caps_each_depth_independently() {
    let index = CodeSearchIndex::new();
    let d = SymbolDef { name: "d".into(), ..root() };
    index.record_compiler_edges([
        call("a.rs", "a", 1, "b.rs", "b"),
        call("b.rs", "b", 1, "c.rs", "c"),
        call("c.rs", "c", 1, "d.rs", "d"),
    ]);
    let report = index.transitive_callers("d.rs", &d, 3, 1, |_| true);
    let sites = |report: &TransitiveCallersReport| {
        report.callers.iter().map(|e| (e.depth, e.path.clone())).collect::<Vec<_>>()
    };
    assert_eq!(sites(&report), [(1, "c.rs".into()), (2, "b.rs".into()), (3, "a.rs".into())]);
    assert_eq!(report.truncated, 0);

    // Three direct callers, two parents, and three grandparents: one overflow at each end.
    index.record_compiler_edges([
        call("x.rs", "x", 1, "d.rs", "d"),
        call("y.rs", "y", 1, "d.rs", "d"),
        call("p.rs", "p", 1, "x.rs", "x"),
        call("q.rs", "q", 1, "p.rs", "p"),
        call("r.rs", "r", 1, "p.rs", "p"),
    ]);
    let report = index.transitive_callers("d.rs", &d, 3, 2, |_| true);
    assert_eq!(sites(&report), [
        (1, "c.rs".into()), (1, "x.rs".into()),
        (2, "b.rs".into()), (2, "p.rs".into()),
        (3, "a.rs".into()), (3, "q.rs".into()),
    ]);
    assert_eq!(report.truncated, 2);
}

#[test]
fn merge_transitive_callers_walks_compiler_edges_to_depth_4_and_handles_cycles() {
    let mut index = CodeSearchIndex::new();
    index.upsert_file("a.rs", "fn a() {}");
    index.upsert_file("b.rs", "fn b() {}\nfn c() { b(); }");
    index.upsert_file("d.rs", "fn d() {}\nfn e() { d(); }");
    index.record_compiler_edges([
        call("b.rs", "b", 1, "a.rs", "a"),
        call("a.rs", "a", 1, "b.rs", "b"),
        CompilerEdge { callee_line: 2, ..call("d.rs", "d", 1, "b.rs", "c") },
    ]);
    let a = SymbolDef { name: "a".into(), end_line: 1, ..root() };
    let report = index.transitive_callers("a.rs", &a, 4, 10, |_| true);
    let hops: Vec<_> = report.callers.iter().map(|e| (e.depth, e.symbol.as_deref(), e.via_callee.as_str())).collect();
    assert_eq!(hops, [(1, Some("b"), "a"), (2, Some("c"), "b"), (3, Some("d"), "c"), (4, Some("e"), "d")]);
    assert_eq!(report.truncated, 0);
}

#[test]
fn index_invalidates_only_edges_touching_the_replaced_or_removed_file() {
    let mut index = CodeSearchIndex::new();
    index.upsert_file("root.rs", "fn target() {}");
    index.upsert_file("a.rs", "fn a() {}");
    index.upsert_file("b.rs", "fn b() {}");
    assert_eq!(index.record_compiler_edges([
        call("a.rs", "a", 1, "root.rs", "target"),
        call("b.rs", "b", 1, "root.rs", "target"),
    ]), 2);
    index.mark_compiler_edges_harvested("root.rs", "target", "one");
    assert!(!index.compiler_edges_harvested("root.rs", "target", "two"));
    let callers = |index: &CodeSearchIndex| index.symbol_graph("root.rs", &root(), GraphCaps::TRACE, |_| true).callers;
    assert_eq!(callers(&index).len(), 2);
    index.upsert_file("a.rs", "fn replaced() {}");
    assert!(index.compiler_edges_harvested("root.rs", "target", "one"));
    assert_eq!(callers(&index).len(), 1);
    let report = index.transitive_callers("root.rs", &root(), 2, 10, |_| true);
    assert_eq!(report.callers.len(), 1);
    assert_eq!(report.callers[0].path, "b.rs");
    index.remove_file("root.rs");
    assert!(callers(&index).is_empty());
    assert!(!index.compiler_edges_harvested("root.rs", "target", "one"));
}
