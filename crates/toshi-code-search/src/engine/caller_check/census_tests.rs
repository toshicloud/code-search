//! Candidate selection compared with a full caller census over a sealed shard.

use std::collections::BTreeMap;

use super::super::CodeSearchIndex;
use crate::shard_store::InMemoryShardStore;
use crate::sha256::sha256_hex as content_hash_hex;

#[test]
fn caller_check_matches_full_census_across_shard_aliases_and_overlay() {
    let mut files = BTreeMap::from([
        ("lib.rs", "pub fn audit_record() {}\npub fn id() {}\npub fn café() {}"),
        ("first.rs", "pub use crate::lib::audit_record as relay;"),
        // Reverse declaration order forces the fixed point to revisit this path.
        ("chain.rs", "pub use crate::next::second as forwarded;\npub use crate::first::relay as second;"),
        ("alias.rs", "use crate::chain::forwarded as active;\nfn run() { active(); }"),
        ("call.rs", "fn call() { audit_record(); id(); café(); }"),
        ("removed.rs", "fn removed() { audit_record(); }"),
        ("edited.rs", "fn old() { audit_record(); }"),
        ("Cargo.lock", "audit_record id café"),
        // Unindexed for Unicode folding, even though no searched name occurs here.
        ("kelvin.txt", "K"),
        ("decoy.rs", "// audit record\nfn other() {}"),
        ("denied.rs", "fn hidden() { audit_record(); id(); café(); }"),
    ]);
    let mut base = CodeSearchIndex::new();
    let mut hashes = BTreeMap::new();
    for (&path, &text) in &files {
        assert!(base.upsert_file(path, text));
        hashes.insert(path.to_owned(), content_hash_hex(text.as_bytes()));
    }
    let store = InMemoryShardStore::default();
    let key = content_hash_hex(b"caller-check-aliases");
    assert!(base.seal_to_shard(&store, &key));
    let mut index = CodeSearchIndex::new();
    assert!(index.reopen_shard(&store, &key, &hashes));
    assert!(index.find("Cargo.lock").expect("sealed lock file").body_truncated());
    check_full_census(&index, &files);

    assert!(index.remove_file("removed.rs"));
    files.remove("removed.rs");
    for (path, text) in [
        ("edited.rs", "fn replacement() { id(); }"),
        ("added.rs", "fn extra() { audit_record(); id(); café(); }"),
        ("delta.rs", "use crate::chain::forwarded as dispatch;\nfn more() { dispatch(); }"),
        ("go.sum", "audit_record id café"),
    ] {
        assert!(index.upsert_file(path, text));
        files.insert(path, text);
    }
    assert!(index.find("go.sum").expect("delta lock file").body_truncated());
    check_full_census(&index, &files);
}

fn check_full_census(index: &CodeSearchIndex, files: &BTreeMap<&str, &str>) {
    let allowed: std::collections::HashSet<_> = files.keys().copied().filter(|&p| p != "denied.rs").collect();
    // No reported edges: a missing candidate cannot be rescued by pinning a known caller.
    let reported = super::SymbolGraph::default();
    let symbols = index.symbols_in("lib.rs");
    for name in ["audit_record", "id", "café"] {
        let symbol = symbols.iter().find(|s| s.name == name).expect("definition");
        let full = super::census(
            index.graph_view(&Default::default()), None, "lib.rs", symbol, &reported, &allowed,
            allowed.iter().map(|&path| (path, files[path])),
        );
        let actual = index.caller_check("lib.rs", symbol, &reported, |p| allowed.contains(p));
        assert_eq!(actual, full, "full scan for {name}");
        let sites = actual.frontier.iter().chain(&actual.frontier_candidates);
        let paths: Vec<_> = sites.map(|site| site.path.as_str()).collect();
        assert!(paths.contains(&"call.rs"), "{name}: {paths:?}");
        if name == "audit_record" {
            assert!(paths.contains(&"alias.rs"), "{paths:?}");
            if files.contains_key("delta.rs") {
                assert!(paths.contains(&"delta.rs"), "{paths:?}");
            }
            // Index selection must still admit unindexed files and reject the trigram decoy.
            let candidates = index.census_candidate_refs("lib.rs", symbol, &reported, &allowed);
            let selected: Vec<_> = candidates.refs.iter().map(|(_, doc)| doc.path()).collect();
            assert!(selected.contains(&"kelvin.txt"), "unindexed shard doc: {selected:?}");
            assert!(!selected.contains(&"decoy.rs"), "tokens alone would select the decoy: {selected:?}");
            assert!(!selected.contains(&"denied.rs"));
            // Only the subsequent exact text check may discard the unindexed false positive.
            let inflated = index.census_candidates("lib.rs", symbol, &reported, &allowed);
            assert!(!inflated.iter().any(|doc| doc.path.as_str() == "kelvin.txt"));
        }
    }
}

#[test]
fn caller_check_follows_a_default_reexport_to_a_function_value_on_a_sealed_shard() {
    let files = [
        ("src/source.js", "export function target() { return 1; }"),
        ("src/barrel.js", "export { target as default } from './source.js';"),
        ("src/consumer.js", "import run from './barrel.js'; export function getHandler() { return run; }"),
    ];
    let mut base = CodeSearchIndex::new();
    let mut hashes = BTreeMap::new();
    for (path, text) in files {
        assert!(base.upsert_file(path, text));
        hashes.insert(path.to_owned(), content_hash_hex(text.as_bytes()));
    }
    let store = InMemoryShardStore::default();
    let key = content_hash_hex(b"caller-check-default-reexport");
    assert!(base.seal_to_shard(&store, &key));
    let mut index = CodeSearchIndex::new();
    assert!(index.reopen_shard(&store, &key, &hashes));

    let path = "src/source.js";
    let symbols = index.symbols_in(path);
    let symbol = symbols.iter().find(|s| s.name == "target").expect("definition");
    let reported = super::SymbolGraph::default();
    let allowed = files.iter().map(|&(p, _)| p).collect();
    let full = super::census(index.graph_view(&Default::default()), None, path, symbol, &reported, &allowed, files);
    let report = index.caller_check(path, symbol, &reported, |_| true);
    assert_eq!(report, full);
    assert!(!report.complete, "{report:?}");
    assert!(
        report.frontier.iter().any(|site| {
            site.path == "src/consumer.js" && site.reason == super::FrontierReason::FunctionValue
        }),
        "{report:?}"
    );
}

#[test]
fn caller_check_hits_parse_cache_on_repeat_and_misses_on_content_change() {
    use super::super::ast::AstLang;
    use super::parse_cache;
    let _guard = parse_cache::test_shared_guard();

    let def_src = "// unique_caller_parse_cache_test_def_7419\npub fn target_cached_7419(v: usize) -> usize { v + 1 }\n";
    let caller_a = "// unique_caller_parse_cache_test_a_7419\nfn invoke_a() -> usize { target_cached_7419(1) }\n";
    let caller_b_v1 = "// unique_caller_parse_cache_test_b1_7419\nfn invoke_b() -> usize { target_cached_7419(2) }\n";
    let caller_b_v2 = "// unique_caller_parse_cache_test_b2_7419\nfn invoke_b() -> fn(usize) -> usize { target_cached_7419 }\n";

    let mut index = CodeSearchIndex::new();
    assert!(index.upsert_file("src/def.rs", def_src));
    assert!(index.upsert_file("src/a.rs", caller_a));
    assert!(index.upsert_file("src/b.rs", caller_b_v1));

    let symbol = index
        .symbols_in("src/def.rs")
        .iter()
        .find(|s| s.name == "target_cached_7419")
        .cloned()
        .expect("definition");
    let reported = index.symbol_graph(
        "src/def.rs",
        &symbol,
        super::super::graph::GraphCaps::TRACE,
        |_| true,
    );

    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, def_src), None);
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, caller_a), None);
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, caller_b_v1), None);

    let first = index.caller_check("src/def.rs", &symbol, &reported, |_| true);
    assert!(first.complete, "{first:?}");
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, def_src), Some(0));
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, caller_a), Some(0));
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, caller_b_v1), Some(0));

    // Clear the report cache so the repeat call exercises the underlying parse cache directly.
    index.clear_caller_check_cache();
    let (hits_before, _) = parse_cache::test_stats();
    let second = index.caller_check("src/def.rs", &symbol, &reported, |_| true);
    let (hits_after, _) = parse_cache::test_stats();
    assert_eq!(second, first);
    assert!(hits_after >= hits_before + 3, "expected >=3 cache hits: {hits_before} -> {hits_after}");
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, def_src), Some(1));
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, caller_a), Some(1));
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, caller_b_v1), Some(1));

    // Mutate `src/b.rs` so it takes the symbol as a function value: different SHA-256 must miss and re-parse.
    assert!(index.upsert_file("src/b.rs", caller_b_v2));
    let reported_v2 = index.symbol_graph(
        "src/def.rs",
        &symbol,
        super::super::graph::GraphCaps::TRACE,
        |_| true,
    );
    let third = index.caller_check("src/def.rs", &symbol, &reported_v2, |_| true);
    assert!(!third.complete, "{third:?}");
    assert!(
        third.frontier.iter().any(|s| {
            s.path == "src/b.rs" && s.reason == super::FrontierReason::FunctionValue
        }),
        "{third:?}"
    );
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, def_src), Some(2));
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, caller_a), Some(2));
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, caller_b_v2), Some(0));
}

#[test]
fn caller_check_report_cache_hits_and_invalidates_on_scope_reported_and_mutations() {
    use super::super::compiler_edges::{CompilerEdge, CompilerEdgeKind, EdgeSource};

    let mut index = CodeSearchIndex::new();
    assert!(index.upsert_file("src/def.rs", "pub fn cache_target() {}\n"));
    assert!(index.upsert_file("src/a.rs", "fn run_a() { cache_target(); }\n"));
    assert!(index.upsert_file("src/b.rs", "fn run_b() { cache_target(); }\n"));

    let symbol = index
        .symbols_in("src/def.rs")
        .iter()
        .find(|s| s.name == "cache_target")
        .cloned()
        .expect("definition");
    let reported_all = index.symbol_graph(
        "src/def.rs",
        &symbol,
        super::super::graph::GraphCaps::TRACE,
        |_| true,
    );

    assert_eq!(index.caller_check_cache_stats(), (0, 0));

    // First call misses and populates the cache.
    let first = index.caller_check("src/def.rs", &symbol, &reported_all, |_| true);
    assert!(first.complete, "{first:?}");
    assert_eq!(index.caller_check_cache_stats(), (0, 1));

    // Identical repeat call hits the cache without re-running census.
    let second = index.caller_check("src/def.rs", &symbol, &reported_all, |_| true);
    assert_eq!(second, first);
    assert_eq!(index.caller_check_cache_stats(), (1, 1));

    // Different `allow_path` predicate misses and returns the scoped verdict.
    let scoped = index.caller_check("src/def.rs", &symbol, &reported_all, |p| p != "src/b.rs");
    assert!(scoped.complete, "{scoped:?}");
    assert_eq!(scoped.scanned_files, 2);
    assert_eq!(first.scanned_files, 3);
    assert_eq!(index.caller_check_cache_stats(), (1, 2));

    // Different `reported` graph misses and reports the unaccounted callers.
    let empty_reported = super::SymbolGraph::default();
    let unreported = index.caller_check("src/def.rs", &symbol, &empty_reported, |_| true);
    assert!(!unreported.complete, "{unreported:?}");
    assert_eq!(unreported.total_open_sites, 2);
    assert_eq!(index.caller_check_cache_stats(), (1, 3));

    // `upsert_file` bumps content_version and invalidates cached reports.
    assert!(index.upsert_file("src/c.rs", "fn run_c() { cache_target(); }\n"));
    let after_upsert = index.caller_check("src/def.rs", &symbol, &reported_all, |_| true);
    assert!(!after_upsert.complete, "{after_upsert:?}");
    assert_eq!(after_upsert.scanned_files, 4);
    assert_eq!(index.caller_check_cache_stats(), (1, 4));

    // Repeat after upsert hits again.
    let after_upsert_hit = index.caller_check("src/def.rs", &symbol, &reported_all, |_| true);
    assert_eq!(after_upsert_hit, after_upsert);
    assert_eq!(index.caller_check_cache_stats(), (2, 4));

    // `remove_file` bumps content_version and invalidates cached reports.
    assert!(index.remove_file("src/c.rs"));
    let after_remove = index.caller_check("src/def.rs", &symbol, &reported_all, |_| true);
    assert!(after_remove.complete, "{after_remove:?}");
    assert_eq!(after_remove.scanned_files, 3);
    assert_eq!(index.caller_check_cache_stats(), (2, 5));

    // `record_compiler_edges` bumps content_version and invalidates cached reports.
    index.record_compiler_edges([CompilerEdge {
        caller_path: "src/a.rs".into(),
        caller_line: 1,
        caller_symbol: Some("run_a".into()),
        callee_path: "src/def.rs".into(),
        callee_line: 1,
        callee_symbol: "cache_target".into(),
        kind: CompilerEdgeKind::Calls,
        source: EdgeSource::Lsp,
        confidence: 95,
    }]);
    let after_edges = index.caller_check("src/def.rs", &symbol, &reported_all, |_| true);
    assert_eq!(after_edges, after_remove);
    assert_eq!(index.caller_check_cache_stats(), (2, 6));
}

#[test]
fn deterministic_partial_report_skips_all_tree_lookups_on_repeat() {
    use super::{AstLang, parse_cache};
    let _guard = parse_cache::test_shared_guard();
    let mut index = CodeSearchIndex::new();
    let src = "pub fn partial_cached_6521() {}\n";
    assert!(index.upsert_file("lib.rs", src));
    assert!(index.upsert_file("README.md", "partial_cached_6521\npartial_cached_6521"));
    let def = &index.symbols_in("lib.rs")[0];
    let graph = super::SymbolGraph::default();
    let first = index.caller_check("lib.rs", def, &graph, |_| true);
    assert_eq!(first.unverified_files, 1);
    assert_eq!(first.total_open_sites, 2);
    assert!(!first.complete);
    assert_eq!(index.caller_check_all("lib.rs", def, &graph), first);
    assert_eq!(index.caller_check("lib.rs", def, &graph, |_| true), first);
    assert_eq!(index.caller_check_cache_stats(), (2, 1));
    assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, src), Some(0));
}

#[test]
fn sibling_definitions_share_one_scan_but_keep_their_own_signatures() {
    use super::{AstLang, parse_cache};
    let _guard = parse_cache::test_shared_guard();
    let mut index = CodeSearchIndex::new();
    let files = [
        ("a.rs", "pub fn shared_census_428() {}"),
        ("b.rs", "pub fn shared_census_428(x: i32) {}"),
        ("calls.rs", "fn invoke() { shared_census_428(3); }"),
    ];
    for (p, src) in files {
        assert!(index.upsert_file(p, src));
    }
    let allowed = files.iter().map(|d| d.0).collect();
    for (p, _) in &files[..2] {
        let def = &index.symbols_in(p)[0];
        let graph = index.symbol_graph(p, def, super::super::GraphCaps::TRACE, |_| true);
        let got = index.caller_check(p, def, &graph, |_| true);
        assert_eq!(parse_cache::entry_hits_for_test(AstLang::Rust, files[2].1), Some(0));
        assert_eq!(got.scanned_files, 3);
    }
    assert_eq!(index.caller_check_cache_stats(), (1, 1));
    for (p, _) in &files[..2] {
        let def = &index.symbols_in(p)[0];
        let graph = index.symbol_graph(p, def, super::super::GraphCaps::TRACE, |_| true);
        let independent = super::census(index.graph_view(&Default::default()), None, p, def, &graph, &allowed, files);
        assert_eq!(index.caller_check_all(p, def, &graph), independent);
    }
}

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::shard_store::{ContentBacking, IndexShardStore, ShardBytes};

struct FlakyBacking {
    files: BTreeMap<String, String>,
    fail_caller: AtomicBool,
    reads: AtomicUsize,
}

impl ContentBacking for FlakyBacking {
    fn read_verified(&self, _root: &str, path: &str, expected: &[u8; 32]) -> Option<String> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if self.fail_caller.load(Ordering::Relaxed) && path == "src/caller.rs" {
            return None;
        }
        let text = self.files.get(path)?;
        (crate::sha256::sha256_bytes(text.as_bytes()) == *expected).then(|| text.clone())
    }
}

struct BackingStore {
    shards: InMemoryShardStore,
    backing: Arc<FlakyBacking>,
}

impl IndexShardStore for BackingStore {
    fn load_shard(&self, key: &str) -> Option<ShardBytes> {
        self.shards.load_shard(key)
    }

    fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes> {
        self.shards.store_shard(key, bytes)
    }

    fn content_backing(&self) -> Option<Arc<dyn ContentBacking>> {
        Some(self.backing.clone())
    }
}

#[test]
fn clean_mentions_skip_backing_and_share_reports_across_mounts() {
    use crate::engine::{overlay::BaseLayer, prepare_doc_with_sha256_compact};

    let files = BTreeMap::from([
        ("def.rs".into(), "pub fn census_leaf() {}\npub fn solo_leaf() {}\n".to_owned()),
        ("call.rs".into(), "fn run() { format!(\"{}\", 42); assert_eq!(1, 1); census_leaf(); solo_leaf(); }\n".to_owned()),
        ("fallback.rs".into(), "fn test() { dbg!(census_leaf()); } /*\n".to_owned()),
        ("dirty.rs".into(), "fn other() { let _f = census_leaf; }\n".to_owned()),
    ]);
    let backing = Arc::new(FlakyBacking { files, fail_caller: AtomicBool::new(false), reads: AtomicUsize::new(0) });
    let store = BackingStore { shards: InMemoryShardStore::new(), backing: backing.clone() };
    let mut raw = CodeSearchIndex::new();
    let mut index = CodeSearchIndex::new();
    for path in ["def.rs", "call.rs", "fallback.rs"] {
        assert!(raw.upsert_file(path, &backing.files[path]));
        assert!(index.upsert_file(path, &backing.files[path]));
    }
    assert!(index.seal_to_shard_in(&store, "zero-read", Some("repo")));
    let shard = index.base.as_ref().unwrap().shard.clone();
    let def = |name| raw.symbols_in("def.rs").iter().find(|s| s.name == name).unwrap().clone();
    let symbol = &def("census_leaf");
    let solo = def("solo_leaf");
    let reported = super::SymbolGraph::default();
    let full = |idx: &CodeSearchIndex| idx.caller_check_all("def.rs", &solo, &reported);
    assert_eq!(full(&index), full(&raw));
    assert_eq!(backing.reads.load(Ordering::Relaxed), 0);
    let check = |idx: &CodeSearchIndex| idx.caller_check("def.rs", symbol, &reported, |p| p != "fallback.rs");
    assert_eq!(check(&index), check(&raw));
    assert_eq!(backing.reads.load(Ordering::Relaxed), 0);
    let mut sibling = CodeSearchIndex::new();
    sibling.base = Some(BaseLayer::new_pinned(Arc::new(shard), None));
    assert_eq!(check(&sibling), check(&raw));
    assert_eq!(sibling.caller_check_cache_stats(), (1, 0));
    crate::clear_shared_caller_check_cache();
    assert_eq!(check(&sibling), check(&raw));
    assert_eq!(sibling.caller_check_cache_stats(), (1, 1));
    let all = |idx: &CodeSearchIndex| idx.caller_check_all("def.rs", symbol, &reported);
    assert_eq!(all(&index), all(&raw));
    assert_eq!(backing.reads.load(Ordering::Relaxed), 1);
    assert!(sibling.remove_file("fallback.rs"));
    assert_eq!(all(&sibling), check(&raw));
    assert_eq!(sibling.caller_check_cache_stats(), (1, 2));
    assert_eq!(backing.reads.load(Ordering::Relaxed), 1);
    sibling.set_external_content_store(&store, "repo");
    let text = &backing.files["dirty.rs"];
    assert!(raw.upsert_file("dirty.rs", text));
    assert!(sibling.upsert_prepared(prepare_doc_with_sha256_compact(
        "dirty.rs", Arc::from(text.as_str()), None, None, usize::MAX, true,
    ).unwrap()));
    assert_eq!(all(&sibling), check(&raw));
    assert_eq!(sibling.caller_check_cache_stats(), (1, 3));
    assert_eq!(backing.reads.load(Ordering::Relaxed), 2);
}

#[test]
fn bloom_and_body_misses_skip_backing_and_keep_exact_unparsed_lines() {
    let mut files = BTreeMap::from([
        ("a.rs".into(), "pub fn focuspoint() {}\n".into()),
        ("alias.rs".into(), "use crate::a::focuspoint as relay_name;".into()),
        ("alias.txt".into(), "relay_name".into()),
        ("trigrams.md".into(), "foc ocu cus usp spo poi oin int".into()),
        ("bulk.ndjson".into(), "{\"name\":\"relay_name\"}\n".into()),
        ("b.txt".into(), "xfocuspoint\nfocuspoint()\nfocuspoint2\n-focuspoint-".into()),
    ]);
    // Keep an entire block of comment-only trigram hits away from the definition.
    for i in 0..32 {
        files.insert(format!("miss{i:02}.rs"), "// focuspoint\nfn unrelated() {}".into());
    }
    let backing = Arc::new(FlakyBacking { files, fail_caller: AtomicBool::new(false), reads: AtomicUsize::new(0) });
    let store = BackingStore { shards: InMemoryShardStore::new(), backing: backing.clone() };
    let mut index = CodeSearchIndex::new();
    for (path, text) in &backing.files {
        assert!(index.upsert_file(path, text));
    }
    assert!(index.seal_to_shard_in(&store, "misses", Some("repo")));
    let shard = &index.base.as_ref().unwrap().shard;
    let id = shard.doc_id_by_path("miss17.rs").unwrap();
    let target = shard.mention_id("focuspoint").unwrap();
    assert_eq!(shard.mention_bloom_may_contain(id, &[target]), Some(false));
    let mut cache = super::super::shard::mentions::Cache::default();
    let miss = super::candidates::CensusDoc::of(
        &index, index.find("miss17.rs").unwrap(), Default::default(), &[target], &mut cache,
    );
    assert!(!cache.probed() && !miss.unreadable);
    assert_eq!(backing.reads.load(Ordering::Relaxed), 0);
    let def = index.symbols_in("a.rs")[0].clone();
    let report = index.caller_check_all("a.rs", &def, &super::SymbolGraph::default());
    assert_eq!(report.unverified_files, 1, "{report:?}");
    assert_eq!(report.frontier.iter().map(|site| (site.path.as_str(), site.line, site.reason)).collect::<Vec<_>>(), [
        ("b.txt", 2, super::FrontierReason::MacroOrUnparsed),
        ("b.txt", 4, super::FrontierReason::MacroOrUnparsed),
    ]);
    assert_eq!(backing.reads.load(Ordering::Relaxed), 1);
}

#[test]
fn caller_check_never_caches_transient_external_content_read_failure() {
    let files = BTreeMap::from([
        ("src/def.rs".to_owned(), "pub fn flaky_target() {}\n".to_owned()),
        // A parse error forces source verification; clean records never consult the backing.
        ("src/caller.rs".to_owned(), "fn run() { flaky_target(); dbg!(); } /*\n".to_owned()),
    ]);
    let backing = Arc::new(FlakyBacking { files: files.clone(), fail_caller: AtomicBool::new(false), reads: AtomicUsize::new(0) });
    let store = BackingStore { shards: InMemoryShardStore::new(), backing: backing.clone() };

    let mut index = CodeSearchIndex::new();
    for (path, text) in &files {
        assert!(index.upsert_file(path, text));
    }
    let key = content_hash_hex(b"caller-check-flaky-external");
    assert!(index.seal_to_shard_in(&store, &key, Some("/workspace")));

    let symbol = index
        .symbols_in("src/def.rs")
        .iter()
        .find(|s| s.name == "flaky_target")
        .cloned()
        .expect("definition");
    // Empty reported graph so `src/caller.rs` is an unreported caller candidate (not in must_keep).
    let reported = super::SymbolGraph::default();

    // Transient read failure on `src/caller.rs`: must mark unverified, stay incomplete, and NOT cache.
    backing.fail_caller.store(true, Ordering::Relaxed);
    let failed = index.caller_check("src/def.rs", &symbol, &reported, |_| true);
    assert!(!failed.complete, "{failed:?}");
    assert_eq!(failed.unverified_files, 1, "{failed:?}");
    assert!(
        failed.frontier.iter().any(|s| {
            s.path == "src/caller.rs" && s.reason == super::FrontierReason::UnreadableOrDrifted
        }),
        "{failed:?}"
    );
    assert_eq!(index.caller_check_cache_stats(), (0, 1));

    // Restore reads without mutating the index: repeat call must miss and detect the unaccounted caller.
    backing.fail_caller.store(false, Ordering::Relaxed);
    let recovered = index.caller_check("src/def.rs", &symbol, &reported, |_| true);
    assert!(!recovered.complete, "{recovered:?}");
    assert_eq!(recovered.unverified_files, 0, "{recovered:?}");
    assert!(
        recovered.frontier.iter().any(|s| {
            s.path == "src/caller.rs" && s.reason == super::FrontierReason::UnaccountedCall
        }),
        "{recovered:?}"
    );
    assert_eq!(index.caller_check_cache_stats(), (0, 2));

    // Now that all files read cleanly with 0 unverified files, repeating hits the report cache.
    let cached = index.caller_check("src/def.rs", &symbol, &reported, |_| true);
    assert_eq!(cached, recovered);
    assert_eq!(index.caller_check_cache_stats(), (1, 2));
}

const PROBE: &str = r#"fn macro_probe_42071() { format!("{}", 42); target(); assert_eq!(1, 1); }"#;
static PROBE_PARSES: AtomicUsize = AtomicUsize::new(0);

pub(super) fn count_probe_parse(content: &str) {
    if content == PROBE { PROBE_PARSES.fetch_add(1, Ordering::Relaxed); }
}

#[test]
fn macro_file_uses_neither_backing_nor_scan_parser() {
    let backing = Arc::new(FlakyBacking {
        files: BTreeMap::from([
            ("def.rs".into(), "fn target() {}".to_owned()),
            ("probe.rs".into(), PROBE.to_owned()),
        ]),
        fail_caller: AtomicBool::new(false),
        reads: AtomicUsize::new(0),
    });
    let store = BackingStore { shards: InMemoryShardStore::new(), backing: backing.clone() };
    let mut index = CodeSearchIndex::new();
    for (path, text) in &backing.files { assert!(index.upsert_file(path, text)); }
    assert!(index.seal_to_shard_in(&store, "probe", Some("repo")));
    let report = index.caller_check_all("def.rs", &index.symbols_in("def.rs")[0], &super::SymbolGraph::default());
    assert_eq!(report.total_open_sites, 1);
    assert_eq!(report.frontier[0].path, "probe.rs");
    assert_eq!(backing.reads.load(Ordering::Relaxed), 0);
    assert_eq!(PROBE_PARSES.load(Ordering::Relaxed), 0);
}
