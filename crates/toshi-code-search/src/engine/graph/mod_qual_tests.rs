//! Unit tests for the module-qualified fallback in `GraphView::find_defs`.

use super::CallGraph;
use crate::engine::ast::analyze_file;

const ALL: fn(&str) -> bool = |_| true;

fn graph(files: &[(&str, &str)]) -> CallGraph {
    let mut g = CallGraph::default();
    for (path, src) in files {
        g.upsert_file(path, &analyze_file(path, src));
    }
    g
}

fn paths(g: &CallGraph, query: &str) -> Vec<String> {
    g.find_defs(query, ALL).into_iter().map(|l| l.path).collect()
}

#[test]
fn mod_qual_file_stem_resolves_free_fn() {
    let g = graph(&[("agent/kernel/policy/src/gate/call_eval.rs", "pub fn evaluate_call() {}\n")]);
    assert_eq!(paths(&g, "call_eval::evaluate_call"), ["agent/kernel/policy/src/gate/call_eval.rs"]);
}

#[test]
fn mod_qual_mod_rs_parent_dir_resolves_free_fn() {
    let g = graph(&[("agent/kernel/policy/src/gate/mod.rs", "pub fn admit() {}\n")]);
    assert_eq!(paths(&g, "gate::admit"), ["agent/kernel/policy/src/gate/mod.rs"]);
}

#[test]
fn mod_qual_pkg_dot_init_and_index_ts_resolve() {
    let g = graph(&[
        ("pkg/__init__.py", "def helper():\n    pass\n"),
        ("src/bar/index.ts", "export function run() {}\n"),
    ]);
    assert_eq!(paths(&g, "pkg.helper"), ["pkg/__init__.py"]);
    assert_eq!(paths(&g, "bar.run"), ["src/bar/index.ts"]);
}

#[test]
fn mod_qual_multi_segment_prefers_matching_prefix_dir() {
    let g = graph(&[
        ("other/call_eval.rs", "pub fn evaluate_call() {}\n"),
        ("agent/kernel/policy/src/gate/call_eval.rs", "pub fn evaluate_call() {}\n"),
    ]);
    assert_eq!(
        paths(&g, "gate::call_eval::evaluate_call"),
        ["agent/kernel/policy/src/gate/call_eval.rs"]
    );
}

#[test]
fn mod_qual_type_container_takes_precedence_over_module_file() {
    let exact = "pub struct Foo;\nimpl Foo { pub fn bar(&self) {} }\n";
    let g = graph(&[
        ("src/types.rs", exact),
        ("src/Foo.rs", "pub fn bar() {}\n"),
        ("src/foo.rs", "pub fn bar() {}\n"),
    ]);
    let found = g.find_defs("Foo::bar", ALL);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].path, "src/types.rs");
    assert_eq!(found[0].container.as_deref(), Some("Foo"));
}

#[test]
fn mod_qual_lowercase_resolves_module_when_no_type_exists() {
    let g = graph(&[("src/foo.rs", "pub fn bar() {}\n")]);
    assert_eq!(paths(&g, "foo::bar"), ["src/foo.rs"]);
}

#[test]
fn mod_qual_allow_path_denies_out_of_scope_module_files() {
    let g = graph(&[("agent/kernel/policy/src/gate/call_eval.rs", "pub fn evaluate_call() {}\n")]);
    assert!(g.find_defs("call_eval::evaluate_call", |_| false).is_empty());
    assert!(
        g.find_defs("call_eval::evaluate_call", |p| !p.contains("gate")).is_empty()
    );
}
