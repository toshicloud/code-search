use super::*;

#[test]
fn identifier_prefilter_matches_ascii_word_boundaries() {
    for text in ["foo", "r#foo", "$foo", "#foo", "@click=\"foo\"", "{foo}", "foo-bar", "caféfoo", "fooé", "foo_bar foo"] {
        assert!(contains_ident_word(text, "foo"), "{text}");
    }
    for (text, word) in [("OtherPolicyMode", "PolicyMode"), ("re_analyze_file_header", "analyze_file"), ("foo_bar", "foo"), ("foo", "")] {
        assert!(!contains_ident_word(text, word), "{text}");
    }
}

#[test]
fn parallel_definition_and_receiver_caches_match_independent_parse() {
    let lib = "pub fn audit(x: usize) {}\nfn local() { audit(1); }\npub struct Other;";
    let call = "use crate::lib::Other as Service;\nuse crate::lib::audit as check;\n\
                fn call() { Service::audit(1); Service::audit(2);\ncheck(1);\naudit(); }";
    let unknown = "use crate::missing::Mystery as Service;\nfn call() { Service::audit(1); }";
    let mut docs = vec![("lib.rs", lib), ("a.rs", call), ("b.rs", unknown), ("c.rs", call),
                        ("d.rs", unknown), ("e.rs", call), ("f.rs", unknown), ("g.rs", call)];
    let mut index = CodeSearchIndex::new();
    for &(path, text) in &docs {
        assert!(index.upsert_file(path, text));
    }
    let symbols = index.symbols_in("lib.rs");
    let symbol = symbols.iter().find(|s| s.name == "audit").unwrap();
    let allowed = docs.iter().map(|d| d.0).collect();
    let names = Default::default();
    let graph = index.graph_view(&names);
    let parallel = census(graph, None, "lib.rs", symbol, &SymbolGraph::default(), &allowed, docs.iter().copied());
    assert!(target_names(graph, symbol, &allowed).contains(&"check".to_owned()));
    let slot = TargetSigSlot::default();
    slot.publish(set_aside::extract_target_sig("lib.rs", lib, symbol, None));
    let extra = HashMap::from(["a.rs", "c.rs", "e.rs", "g.rs"].map(|p| (p, vec!["check".to_owned()])));
    let containers = graph.method_containers(&symbol.name, &|p| allowed.contains(p));
    let mut sequential = Census {
        graph, path: "lib.rs", symbol, container: None, allowed: &allowed, reported: &HashSet::new(),
        doc_extra_targets: &extra, sig_slot: &slot, target_sig: OnceCell::new(),
        doc_imports: OnceCell::new(), known_types: KnownTypeCache::new(&containers),
        polymorphism: &Polymorphism::default(),
    };
    docs.sort_unstable_by_key(|d| d.0);
    let mut scans: Vec<_> = docs.iter().map(|_| FileScan::default()).collect();
    sequential.scan_chunk(&docs, &mut scans);
    assert_eq!(parallel, sequential.report(&docs, scans));
    assert_eq!((parallel.total_open_sites, parallel.set_aside_count), (8, 4), "{parallel:?}");
    assert_eq!(parallel.frontier[0].line, 4);
    assert!(parallel.frontier_candidates.iter().any(|s| s.path == "lib.rs" && s.line == 2));
}

#[test]
fn parallel_census_matches_sorted_sequential_scan() {
    let mut index = CodeSearchIndex::new();
    assert!(index.upsert_file("lib.rs", "pub fn audit() {}"));
    assert!(index.upsert_file("call.rs", "fn run() { audit(); }"));
    let symbols = index.symbols_in("lib.rs");
    let symbol = &symbols[0];
    let reported = index.symbol_graph("lib.rs", symbol, super::super::graph::GraphCaps::TRACE, |_| true);
    assert_eq!(reported.callers.len(), 1);
    let paths: Vec<_> = (0..20).rev().map(|i| format!("f{i}.rs")).collect();
    let mut docs: Vec<_> = paths.iter().map(|p| (p.as_str(), "fn f() { audit(); }")).collect();
    let large = "audit\n".repeat(6) + &" ".repeat(MAX_PARSE_BYTES);
    docs.extend([("a.rs", large.as_str()), ("b.txt", "audit\naudit"), ("call.rs", "fn run() { audit(); }")]);
    let allowed: HashSet<_> = docs.iter().map(|d| d.0).chain(["lib.rs"]).collect();
    let names = Default::default();
    let graph = index.graph_view(&names);
    let parallel = census(graph, None, "lib.rs", symbol, &reported, &allowed, docs.iter().copied());
    let slot = TargetSigSlot::default();
    slot.publish(TargetSig::default());
    let containers = graph.method_containers(&symbol.name, &|p| allowed.contains(p));
    let mut sequential = Census {
        graph,
        path: "lib.rs",
        symbol,
        container: None,
        sig_slot: &slot,
        target_sig: OnceCell::new(),
        reported: &HashSet::from([("call.rs", 1)]),
        doc_extra_targets: &HashMap::new(),
        allowed: &allowed,
        doc_imports: OnceCell::new(),
        known_types: KnownTypeCache::new(&containers),
        polymorphism: &Polymorphism::default(),
    };
    docs.sort_unstable_by_key(|d| d.0);
    let mut scans: Vec<_> = docs.iter().map(|_| FileScan::default()).collect();
    sequential.scan_chunk(&docs, &mut scans);
    assert_eq!(parallel, sequential.report(&docs, scans));
    assert_eq!((parallel.scanned_files, parallel.unverified_files, parallel.total_open_sites), (24, 2, 28));
    assert_eq!(parallel.frontier.len() + parallel.frontier_candidates.len(), MAX_CONFIRM_CANDIDATES);
}

fn open_n(report: &mut CallerCheckReport, count: usize) {
    for i in 0..count {
        report.open(format!("src/f{i}.rs"), i + 1, FrontierReason::UnaccountedCall);
    }
}

#[test]
fn scope_capped_suggests_narrowing_only_when_the_index_is_accounted_for() {
    let mut report = CallerCheckReport::empty();
    report.scope_capped = true;
    let plain = "caller_check: partial (d1; open frontier: scope_capped)";
    assert_eq!(report.format_line(str::to_owned), plain);
    report.scanned_files = 3;
    assert!(report.format_line(str::to_owned).contains(
        "scope_capped (0 unaccounted mentions in index; narrow with path_prefix/glob to certify complete)"
    ));
    report.total_open_sites = 1;
    assert_eq!(report.format_line(str::to_owned), plain);
    report.total_open_sites = 0;
    report.mark_unverified(None, 0);
    assert_eq!(report.format_line(str::to_owned), plain);
}

#[test]
fn scope_capped_never_reports_a_hidden_count() {
    let mut report = CallerCheckReport::empty();
    report.scanned_files = 3;
    open_n(&mut report, 9);
    assert!(report.total_open_sites > report.frontier.len());
    assert!(report.format_line(|p| p.to_owned()).contains("capped_5_more"));
    report.scope_capped = true;
    report.settle();
    assert!(!report.complete);
    let line = report.format_line(|p| p.to_owned());
    assert!(line.contains("scope_capped") && !line.contains("_more"), "{line}");
    let mut empty_capped = CallerCheckReport::empty();
    empty_capped.scanned_files = 1;
    empty_capped.scope_capped = true;
    empty_capped.settle();
    assert!(!empty_capped.complete);
}

#[test]
fn frontier_candidates_keep_distinct_paths_up_to_the_cap() {
    let mut report = CallerCheckReport::empty();
    open_n(&mut report, MAX_CONFIRM_CANDIDATES + 10);
    report.open("src/f5.rs".to_owned(), 99, FrontierReason::FunctionValue);
    assert_eq!(report.frontier.len(), MAX_FRONTIER_SITES);
    assert_eq!(report.frontier.len() + report.frontier_candidates.len(), MAX_CONFIRM_CANDIDATES);
    let sites = report.frontier.iter().chain(&report.frontier_candidates);
    let paths: HashSet<&str> = sites.map(|s| s.path.as_str()).collect();
    assert_eq!(paths.len(), MAX_CONFIRM_CANDIDATES);
    assert_eq!(report.total_open_sites, MAX_CONFIRM_CANDIDATES + 11);
}
