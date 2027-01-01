use super::super::removed_symbols::FileDiff;
use super::super::{CallGraph, GraphCaps};
use crate::engine::ast::analyze_file;

const ALL: fn(&str) -> bool = |_| true;
const DEF: &str = "pub fn target_symbol() {}\n";
const USE: &str = "fn user() {\n    target_symbol();\n}\n";

fn put(g: &mut CallGraph, path: &str, src: &str) {
    g.upsert_file(path, &analyze_file(path, src));
}

fn caller_paths(g: &CallGraph) -> Vec<String> {
    let def = g
        .find_defs("target_symbol", ALL)
        .into_iter()
        .next()
        .expect("definition")
        .def;
    let mut paths: Vec<String> = g
        .symbol_graph("src/a.rs", &def, GraphCaps::TRACE, ALL)
        .callers
        .into_iter()
        .map(|e| e.path)
        .collect();
    paths.sort();
    paths
}

fn dependents(g: &CallGraph) -> Vec<String> {
    let mut paths: Vec<String> = g
        .file_impact("src/a.rs", 50, ALL)
        .dependent_files
        .into_iter()
        .map(|d| d.path)
        .collect();
    paths.sort();
    paths
}

fn transitive(g: &CallGraph) -> Vec<String> {
    let def = g
        .find_defs("target_symbol", ALL)
        .into_iter()
        .next()
        .expect("definition")
        .def;
    let mut paths: Vec<String> = g
        .transitive_callers("src/a.rs", &def, 1, 20, ALL)
        .callers
        .into_iter()
        .map(|e| e.path)
        .collect();
    paths.sort();
    paths
}

fn removed_users(g: &CallGraph) -> Vec<String> {
    let diff = FileDiff {
        path: "src/a.rs".to_owned(),
        before: Some(DEF.to_owned()),
        after: None,
    };
    let report = g.removed_symbols(&[diff], 20, ALL);
    let mut paths: Vec<String> = report
        .removed
        .iter()
        .filter(|r| r.name == "target_symbol")
        .flat_map(|r| r.used_by.iter().map(|s| s.path.clone()))
        .collect();
    paths.sort();
    paths
}

#[test]
fn a_removed_files_id_is_reused_without_ghost_refs() {
    let mut g = CallGraph::default();
    put(&mut g, "src/a.rs", DEF);
    put(&mut g, "src/b.rs", USE);
    put(&mut g, "src/c.rs", USE);
    let b_id = g.file_table.lookup("src/b.rs").expect("b is interned");
    assert_eq!(caller_paths(&g), ["src/b.rs", "src/c.rs"]);
    assert_eq!(dependents(&g), ["src/b.rs", "src/c.rs"]);
    assert_eq!(transitive(&g), ["src/b.rs", "src/c.rs"]);
    assert_eq!(removed_users(&g), ["src/b.rs", "src/c.rs"]);

    g.remove_file("src/b.rs");
    assert_eq!(g.file_table.lookup("src/b.rs"), None);
    assert_eq!(g.file_path(b_id), None);
    assert_eq!(caller_paths(&g), ["src/c.rs"]);
    assert_eq!(dependents(&g), ["src/c.rs"]);
    assert_eq!(transitive(&g), ["src/c.rs"]);
    assert_eq!(removed_users(&g), ["src/c.rs"]);

    // A different path takes the freed slot and answers under its own name only.
    put(&mut g, "src/d.rs", USE);
    assert_eq!(g.file_table.lookup("src/d.rs"), Some(b_id));
    assert_eq!(g.file_path(b_id), Some("src/d.rs"));
    assert_eq!(caller_paths(&g), ["src/c.rs", "src/d.rs"]);
    assert_eq!(dependents(&g), ["src/c.rs", "src/d.rs"]);
    assert_eq!(transitive(&g), ["src/c.rs", "src/d.rs"]);
    assert_eq!(removed_users(&g), ["src/c.rs", "src/d.rs"]);

    // Re-upserting the same path replaces its refs rather than doubling them.
    put(&mut g, "src/c.rs", USE);
    put(&mut g, "src/c.rs", USE);
    assert_eq!(caller_paths(&g), ["src/c.rs", "src/d.rs"]);
    put(&mut g, "src/c.rs", "fn user() {}\n");
    assert_eq!(caller_paths(&g), ["src/d.rs"]);

    for path in ["src/a.rs", "src/c.rs", "src/d.rs"] {
        g.remove_file(path);
    }
    assert!(g.is_empty());
    assert_eq!(g.file_table.active_len(), 0);
    assert!(g.refs_by_name.is_empty() && g.reexports_by_name.is_empty());
}

#[test]
fn a_removed_reexporter_leaves_no_reexport_edge() {
    let mut g = CallGraph::default();
    put(&mut g, "crates/policy/src/gate.rs", "pub struct Gate;\n");
    put(
        &mut g,
        "crates/app/src/lib.rs",
        "pub use toshi_policy::gate::Gate;\n",
    );
    let edges = |g: &CallGraph| {
        let def = g
            .find_defs("Gate", ALL)
            .into_iter()
            .next()
            .expect("definition")
            .def;
        g.symbol_graph("crates/policy/src/gate.rs", &def, GraphCaps::TRACE, ALL)
            .callers
            .len()
    };
    assert_eq!(edges(&g), 1);
    g.remove_file("crates/app/src/lib.rs");
    assert_eq!(edges(&g), 0);
    assert!(g.reexports_by_name.is_empty());
    put(&mut g, "crates/other/src/lib.rs", "pub fn unrelated() {}\n");
    assert_eq!(edges(&g), 0);
}
