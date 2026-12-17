//! Tests for the interned storage: the symbol pool, the heap estimate and stale-entry cleanup.

use std::mem::size_of;

use super::CallGraph;
use super::pool::{CompactRef, GlobalRefSite, SymId, SymPool};
use crate::engine::ast::analyze_file;

const ALL: fn(&str) -> bool = |_| true;

fn put(g: &mut CallGraph, path: &str, src: &str) {
    g.upsert_file(path, &analyze_file(path, src));
}

const LIB: &str = "pub fn alpha() {\n    beta();\n}\n\npub fn beta() {}\n";
const USER: &str = "use crate::lib::alpha;\n\npub fn run_one() {\n    alpha();\n}\n";
const FACADE: &str = "pub use crate::lib::alpha;\n";

/// Every by-name entry points at a live file, a real index and the right name, and nothing is left over.
fn assert_consistent(g: &CallGraph) {
    let mut defs = 0;
    for (name, hits) in &g.defs_by_name {
        for &(file, idx) in hits.as_slice() {
            let sym = g.files.get(&file).and_then(|e| e.symbols.get(idx as usize)).expect("def points at a symbol");
            assert_eq!(sym.name, *name);
            assert!(g.file_path(file).is_some(), "def names a freed file");
            defs += 1;
        }
    }
    assert_eq!(defs, g.files.values().map(|e| e.symbols.len()).sum::<usize>());
    for hits in g.refs_by_name.values() {
        for site in hits.as_slice() {
            let entry = g.files.get(&site.file_id).expect("ref names a live file");
            assert!((site.ref_idx as usize) < entry.refs.len());
            assert!(g.file_path(site.file_id).is_some());
        }
    }
    for hits in g.reexports_by_name.values() {
        for &(file, idx) in hits.as_slice() {
            let imp = g.files.get(&file).and_then(|e| e.imports.get(idx as usize)).expect("re-export points at an import");
            assert!(imp.is_reexport);
        }
    }
    for entry in g.files.values() {
        assert!(entry.def_keys.iter().all(|k| g.defs_by_name.contains_key(k)));
        assert!(entry.ref_keys.iter().all(|k| g.refs_by_name.contains_key(k)));
        assert!(entry.reexport_keys.iter().all(|k| g.reexports_by_name.contains_key(k)));
    }
}

#[test]
fn pool_interns_each_string_once() {
    let mut pool = SymPool::default();
    let empty = pool.estimated_heap_bytes();
    let a = pool.intern("alpha");
    let b = pool.intern("beta");
    assert_ne!(a, b);
    assert_eq!(pool.intern("alpha"), a);
    assert_eq!(a.get(), 1);
    assert_eq!(pool.lookup("beta"), Some(b));
    assert_eq!(pool.lookup("gamma"), None);
    assert_eq!(pool.resolve(a), "alpha");
    assert_eq!(pool.resolve(b), "beta");
    let two = pool.estimated_heap_bytes();
    assert!(two > empty);
    pool.intern("alpha");
    assert_eq!(pool.estimated_heap_bytes(), two, "re-interning a string stores nothing");
    pool.intern("a_much_longer_identifier_than_the_others");
    assert!(pool.estimated_heap_bytes() > two);
}

#[test]
fn compact_records_stay_small() {
    assert_eq!(size_of::<Option<SymId>>(), 4);
    assert_eq!(size_of::<GlobalRefSite>(), 16);
    assert_eq!(size_of::<CompactRef>(), 16);
}

#[test]
fn heap_estimate_grows_on_upsert_and_shrinks_on_remove() {
    let mut g = CallGraph::default();
    assert_eq!(g.estimated_heap_bytes(), 0);
    put(&mut g, "src/lib.rs", LIB);
    let one = g.estimated_heap_bytes();
    assert!(one > 0);
    put(&mut g, "src/user.rs", USER);
    let two = g.estimated_heap_bytes();
    assert!(two > one);
    g.remove_file("src/user.rs");
    let back = g.estimated_heap_bytes();
    assert!(back < two, "removing a file frees its records: {back} !< {two}");
    g.remove_file("src/lib.rs");
    assert!(g.is_empty());
    assert_eq!(g.estimated_heap_bytes(), 0, "an empty graph holds no pool or table memory");
}

#[test]
fn heap_estimate_is_bounded_under_churn() {
    let mut g = CallGraph::default();
    put(&mut g, "src/lib.rs", LIB);
    put(&mut g, "src/user.rs", USER);
    g.remove_file("src/user.rs");
    put(&mut g, "src/user.rs", USER);
    let settled = g.estimated_heap_bytes();
    for _ in 0..50 {
        g.remove_file("src/user.rs");
        put(&mut g, "src/user.rs", USER);
        put(&mut g, "src/facade.rs", FACADE);
        g.remove_file("src/facade.rs");
    }
    // One warm-up of the facade's strings is the most the churn may add.
    let growth = g.estimated_heap_bytes().saturating_sub(settled);
    assert!(growth < settled, "churn grew the estimate from {settled} by {growth}");
    let after_first = {
        g.remove_file("src/facade.rs");
        g.estimated_heap_bytes()
    };
    for _ in 0..50 {
        put(&mut g, "src/facade.rs", FACADE);
        g.remove_file("src/facade.rs");
    }
    assert!(g.estimated_heap_bytes() <= after_first, "repeating the same churn must not keep growing");
}

#[test]
fn upsert_remove_upsert_leaves_no_stale_entries() {
    let mut g = CallGraph::default();
    put(&mut g, "src/lib.rs", LIB);
    put(&mut g, "src/user.rs", USER);
    put(&mut g, "src/facade.rs", FACADE);
    assert_consistent(&g);
    assert!(!g.reexports_by_name.is_empty());
    assert_eq!(g.find_defs("alpha", ALL).len(), 1);

    g.remove_file("src/lib.rs");
    g.remove_file("src/facade.rs");
    assert_consistent(&g);
    assert!(g.find_defs("alpha", ALL).is_empty());
    assert!(g.find_defs("beta", ALL).is_empty());
    assert!(g.reexports_by_name.is_empty());
    assert_eq!(g.refs_by_name.values().flat_map(|v| v.as_slice()).filter(|s| g.file_path(s.file_id) != Some("src/user.rs")).count(), 0);

    // The path returns with different content: only the new names answer.
    put(&mut g, "src/lib.rs", "pub fn gamma() {}\n");
    assert_consistent(&g);
    assert!(g.find_defs("alpha", ALL).is_empty());
    assert_eq!(g.find_defs("gamma", ALL).len(), 1);
    assert!(g.reexports_by_name.is_empty());

    // Re-upserting an unchanged file twice neither doubles nor loses its entries.
    put(&mut g, "src/user.rs", USER);
    put(&mut g, "src/user.rs", USER);
    assert_consistent(&g);
    let alpha = g.pool.lookup("alpha").expect("alpha is still pooled while files exist");
    assert_eq!(g.refs_by_name.get(&alpha).map(|v| v.as_slice().len()), Some(1));

    g.remove_file("src/user.rs");
    g.remove_file("src/lib.rs");
    assert!(g.is_empty());
    assert!(g.defs_by_name.is_empty() && g.refs_by_name.is_empty() && g.reexports_by_name.is_empty());
    assert_eq!(g.file_table.active_len(), 0);
}
