//! Unit tests for this module: the depth-2, file-impact and removed-symbol reports.
//!
//! One submodule per report, so one test binary covers the whole graph surface.

mod depth2 {
    use super::super::depth2::{TRANSITIVE_CALLERS_NOTE, TransitiveCallersReport, verify_call_line_fresh};
    use super::super::CallGraph;
    use crate::engine::ast::{AstFileAnalysis, IndexedSymbol, RefSite};
    use crate::engine::symbols::{SymbolDef, SymbolKind};

    fn func(name: &str, start: usize, end: usize) -> IndexedSymbol {
        IndexedSymbol {
            def: SymbolDef { name: name.to_owned(), kind: SymbolKind::Function, start_line: start, end_line: end },
            container: None,
            is_test: false,
        }
    }

    fn call(target: &str, enclosing: Option<usize>, line: usize) -> RefSite {
        RefSite {
            target_name: target.to_owned(),
            receiver: None,
            enclosing_symbol: enclosing,
            line,
            is_call: true,
            is_in_test: false,
            is_implements: false,
        }
    }

    /// A file defining `name` (lines 1-5) and calling each of `calls` from inside it.
    fn file(name: &str, calls: &[&str]) -> AstFileAnalysis {
        AstFileAnalysis {
            symbols: vec![func(name, 1, 5)],
            imports: Vec::new(),
            refs: calls.iter().enumerate().map(|(i, c)| call(c, Some(0), 2 + i)).collect(),
        }
    }

    fn graph(files: &[(&str, AstFileAnalysis)]) -> CallGraph {
        let mut g = CallGraph::default();
        for (path, analysis) in files {
            g.upsert_file(path, analysis);
        }
        g
    }

    fn def_of(g: &CallGraph, path: &str, name: &str) -> SymbolDef {
        g.test_def(path, name).unwrap()
    }

    fn chain() -> CallGraph {
        graph(&[
            ("src/leaf.rs", file("leaf", &[])),
            ("src/middle.rs", file("middle", &["leaf"])),
            ("src/main.rs", file("main_entry", &["middle"])),
        ])
    }

    #[test]
    fn chain_reports_both_hops_with_via_fields() {
        let g = chain();
        let def = def_of(&g, "src/leaf.rs", "leaf");
        let report = g.transitive_callers("src/leaf.rs", &def, 2, 10, |_| true);
        assert_eq!(report.note, "static AST depth-2 call graph");
        assert_eq!(report.truncated, 0);
        let got: Vec<_> = report
            .callers
            .iter()
            .map(|e| (e.depth, e.path.as_str(), e.symbol.as_deref(), e.via_callee.as_str(), e.via_path.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (1, "src/middle.rs", Some("middle"), "leaf", "src/leaf.rs"),
                (2, "src/main.rs", Some("main_entry"), "middle", "src/middle.rs"),
            ]
        );
    }

    #[test]
    fn depth_one_stops_before_callers_of_callers() {
        let g = chain();
        let def = def_of(&g, "src/leaf.rs", "leaf");
        let report = g.transitive_callers("src/leaf.rs", &def, 1, 10, |_| true);
        assert_eq!(report.callers.len(), 1);
        assert_eq!(report.callers[0].depth, 1);
        assert!(g.transitive_callers("src/leaf.rs", &def, 0, 10, |_| true).callers.is_empty());
        assert_eq!(g.transitive_callers("src/leaf.rs", &def, 9, 10, |_| true).callers.len(), 2);
    }

    #[test]
    fn mutual_recursion_terminates_without_repeats() {
        let g = graph(&[("src/a.rs", file("alpha", &["beta"])), ("src/b.rs", file("beta", &["alpha"]))]);
        let def = def_of(&g, "src/a.rs", "alpha");
        let report = g.transitive_callers("src/a.rs", &def, 2, 10, |_| true);
        let got: Vec<_> = report.callers.iter().map(|e| (e.depth, e.path.as_str(), e.via_callee.as_str())).collect();
        assert_eq!(got, vec![(1, "src/b.rs", "alpha")]);
    }

    #[test]
    fn blocked_intermediate_file_hides_its_callers() {
        let g = chain();
        let def = def_of(&g, "src/leaf.rs", "leaf");
        let report = g.transitive_callers("src/leaf.rs", &def, 2, 10, |p| p != "src/middle.rs");
        assert!(report.callers.is_empty(), "{:?}", report.callers);
        let report = g.transitive_callers("src/leaf.rs", &def, 2, 10, |p| p != "src/main.rs");
        assert_eq!(report.callers.len(), 1);
        assert!(g.transitive_callers("src/leaf.rs", &def, 2, 10, |p| p != "src/leaf.rs").callers.is_empty());
    }

    #[test]
    fn cap_truncates_and_counts_the_rest() {
        let g = graph(&[
            ("src/leaf.rs", file("leaf", &[])),
            ("src/c1.rs", file("caller_one", &["leaf"])),
            ("src/c2.rs", file("caller_two", &["leaf"])),
            ("src/c3.rs", file("caller_three", &["leaf"])),
        ]);
        let def = def_of(&g, "src/leaf.rs", "leaf");
        let report = g.transitive_callers("src/leaf.rs", &def, 2, 2, |_| true);
        assert_eq!(report.callers.len(), 2);
        assert_eq!(report.truncated, 1);
        assert_eq!(report.note, TRANSITIVE_CALLERS_NOTE);
        let paths: Vec<_> = report.callers.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["src/c1.rs", "src/c2.rs"]);
    }

    #[test]
    fn unknown_definition_path_is_empty() {
        let g = chain();
        let def = def_of(&g, "src/leaf.rs", "leaf");
        let report = g.transitive_callers("src/missing.rs", &def, 2, 10, |_| true);
        assert_eq!(report, TransitiveCallersReport::default());
    }

    #[test]
    fn freshness_check_matches_whole_identifiers_only() {
        let g = chain();
        let def = def_of(&g, "src/leaf.rs", "leaf");
        let report = g.transitive_callers("src/leaf.rs", &def, 2, 10, |_| true);
        let main_edge = report.callers.iter().find(|e| e.depth == 2).unwrap();
        let main_line = "    middle();";
        assert!(verify_call_line_fresh(main_line, &main_edge.via_callee));
        assert!(!verify_call_line_fresh("    my_middle_fn();", &main_edge.via_callee));
        assert!(!verify_call_line_fresh("    middle_two();", &main_edge.via_callee));
        assert!(!verify_call_line_fresh(main_line, "leaf"));
        assert!(!verify_call_line_fresh(main_line, ""));
        assert!(verify_call_line_fresh("let x = a.middle(1) + middle2();", "middle"));
    }

}

mod file_impact {
    use super::super::CallGraph;
    use super::super::file_impact::FileImpactReport;
    use crate::engine::ast::{AstFileAnalysis, ImportEntry, IndexedSymbol, RefSite};
    use crate::engine::symbols::{SymbolDef, SymbolKind};

    fn sym(name: &str, kind: SymbolKind, start: usize, container: Option<&str>) -> IndexedSymbol {
        IndexedSymbol {
            def: SymbolDef { name: name.to_owned(), kind, start_line: start, end_line: start + 2 },
            container: container.map(str::to_owned),
            is_test: false,
        }
    }

    fn call(name: &str, line: usize) -> RefSite {
        RefSite {
            target_name: name.to_owned(),
            receiver: None,
            enclosing_symbol: Some(0),
            line,
            is_call: true,
            is_in_test: false,
            is_implements: false,
        }
    }

    fn import(name: &str, module: &str) -> ImportEntry {
        ImportEntry {
            local_name: name.to_owned(),
            imported_name: name.to_owned(),
            module_path: module.to_owned(),
            is_reexport: false,
            line: 1,
        }
    }

    /// A file holding one function `fn_name`, the given imports, and a call of `parse` on each of `lines`.
    fn caller(fn_name: &str, imports: Vec<ImportEntry>, lines: &[usize]) -> AstFileAnalysis {
        AstFileAnalysis {
            symbols: vec![sym(fn_name, SymbolKind::Function, 1, None)],
            imports,
            refs: lines.iter().map(|l| call("parse", *l)).collect(),
        }
    }

    fn graph() -> CallGraph {
        let mut g = CallGraph::default();
        g.upsert_file(
            "src/parser.rs",
            &AstFileAnalysis {
                symbols: vec![
                    sym("Token", SymbolKind::Impl, 1, Some("Token")),
                    sym("parse", SymbolKind::Function, 5, None),
                    sym("Token", SymbolKind::Struct, 1, None),
                    sym("kind", SymbolKind::Function, 2, Some("Token")),
                ],
                imports: Vec::new(),
                refs: Vec::new(),
            },
        );
        // Imports and calls.
        g.upsert_file("src/app.rs", &caller("main", vec![import("parse", "crate::parser")], &[5, 8, 9]));
        // Import only.
        g.upsert_file("src/lexer.rs", &caller("lex", vec![import("Token", "crate::parser")], &[]));
        // Calls only, through no import, from the same folder.
        g.upsert_file("src/cli.rs", &caller("run", Vec::new(), &[3, 4]));
        // Tests.
        g.upsert_file(
            "tests/parser_test.rs",
            &caller("parses", vec![import("parse", "toshi::parser")], &[2, 3, 4, 5, 6, 7, 8]),
        );
        g.upsert_file("tests/smoke.rs", &caller("smoke", Vec::new(), &[1]));
        // Reaches something else.
        g.upsert_file(
            "src/other.rs",
            &AstFileAnalysis {
                symbols: vec![sym("work", SymbolKind::Function, 1, None)],
                imports: Vec::new(),
                refs: vec![call("unrelated", 2)],
            },
        );
        g
    }

    fn paths(report: &FileImpactReport) -> Vec<&str> {
        report.dependent_files.iter().map(|d| d.path.as_str()).collect()
    }

    #[test]
    fn lists_importing_and_calling_files() {
        let report = graph().file_impact("src/parser.rs", 50, |_| true);
        assert_eq!(report.target_path, "src/parser.rs");
        assert_eq!(report.defined_symbols, ["Token", "parse"]);
        assert_eq!(report.total_dependents, 5);
        assert_eq!(
            paths(&report),
            ["tests/parser_test.rs", "src/app.rs", "src/cli.rs", "tests/smoke.rs", "src/lexer.rs"]
        );

        let app = report.dependent_files.iter().find(|d| d.path == "src/app.rs").expect("app dependent");
        assert_eq!(app.imported_names, ["parse"]);
        assert_eq!(app.call_count, 3);
        assert_eq!(app.sample_lines, [5, 8, 9]);
        assert!(!app.is_test);

        let lexer = report.dependent_files.iter().find(|d| d.path == "src/lexer.rs").expect("import-only dependent");
        assert_eq!(lexer.imported_names, ["Token"]);
        assert_eq!(lexer.call_count, 0);
        assert!(lexer.sample_lines.is_empty());

        let cli = report.dependent_files.iter().find(|d| d.path == "src/cli.rs").expect("call-only dependent");
        assert!(cli.imported_names.is_empty());
        assert_eq!(cli.call_count, 2);
    }

    #[test]
    fn caps_sample_lines_at_five() {
        let report = graph().file_impact("src/parser.rs", 50, |_| true);
        let test = &report.dependent_files[0];
        assert_eq!(test.path, "tests/parser_test.rs");
        assert_eq!(test.call_count, 7);
        assert_eq!(test.sample_lines, [2, 3, 4, 5, 6]);
    }

    #[test]
    fn splits_out_related_tests_by_reference_count() {
        let report = graph().file_impact("src/parser.rs", 50, |_| true);
        assert_eq!(report.related_tests, ["tests/parser_test.rs", "tests/smoke.rs"]);
        assert_eq!(report.dependent_files.iter().filter(|d| d.is_test).count(), 2);
    }

    #[test]
    fn cap_cuts_files_but_not_the_total_or_the_tests() {
        let report = graph().file_impact("src/parser.rs", 2, |_| true);
        assert_eq!(paths(&report), ["tests/parser_test.rs", "src/app.rs"]);
        assert_eq!(report.total_dependents, 5);
        assert_eq!(report.related_tests, ["tests/parser_test.rs", "tests/smoke.rs"]);
    }

    #[test]
    fn omits_files_allow_path_rejects() {
        let report = graph().file_impact("src/parser.rs", 50, |p| !p.starts_with("tests/"));
        assert_eq!(paths(&report), ["src/app.rs", "src/cli.rs", "src/lexer.rs"]);
        assert_eq!(report.total_dependents, 3);
        assert!(report.related_tests.is_empty());
    }

    #[test]
    fn rejected_target_gives_an_empty_report() {
        let report = graph().file_impact("src/parser.rs", 50, |p| p != "src/parser.rs");
        assert_eq!(report, FileImpactReport { target_path: "src/parser.rs".to_owned(), ..FileImpactReport::default() });
    }

    #[test]
    fn unknown_target_gives_an_empty_report() {
        let report = graph().file_impact("src/missing.rs", 50, |_| true);
        assert_eq!(report.target_path, "src/missing.rs");
        assert!(report.dependent_files.is_empty());
        assert_eq!(report.total_dependents, 0);
    }

}

mod removed_symbols {
    use super::super::CallGraph;
    use super::super::removed_symbols::{FileDiff, RemovedSymbolImpact, RemovedSymbolsReport, SurvivingSiteKind};
    use crate::engine::ast::analyze_file;

    const ALL: fn(&str) -> bool = |_| true;

    fn graph(files: &[(&str, &str)]) -> CallGraph {
        let mut g = CallGraph::default();
        for (path, src) in files {
            g.upsert_file(path, &analyze_file(path, src));
        }
        g
    }

    fn diff(path: &str, before: Option<&str>, after: Option<&str>) -> FileDiff {
        FileDiff { path: path.to_owned(), before: before.map(str::to_owned), after: after.map(str::to_owned) }
    }

    fn impact<'r>(report: &'r RemovedSymbolsReport, name: &str) -> &'r RemovedSymbolImpact {
        report.removed.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("{name} not reported: {report:?}"))
    }

    fn has_site(imp: &RemovedSymbolImpact, path: &str, kind: SurvivingSiteKind) -> bool {
        imp.used_by.iter().any(|s| s.path == path && s.kind == kind)
    }

    fn has_test_call(imp: &RemovedSymbolImpact, path: &str) -> bool {
        imp.used_by.iter().any(|s| s.path == path && s.kind == SurvivingSiteKind::Call && s.is_test)
    }

    #[test]
    fn deleting_a_rust_module_finds_callers_imports_and_tests() {
        let util = "pub fn legacy_parse(s: &str) -> usize {\n    s.len()\n}\n";
        let caller = "use crate::util::legacy_parse;\n\npub fn run() -> usize {\n    legacy_parse(\"x\")\n}\n";
        let test = concat!(
            "use crate::util::legacy_parse;\n\n#[test]\nfn parses() {\n",
            "    assert_eq!(legacy_parse(\"x\"), 1);\n}\n",
        );
        let g = graph(&[("src/util.rs", util), ("src/app.rs", caller), ("tests/parse.rs", test)]);
        let report = g.removed_symbols(&[diff("src/util.rs", Some(util), None)], 10, ALL);
        let imp = impact(&report, "legacy_parse");
        assert!(imp.file_deleted);
        assert_eq!(imp.old_line, 1);
        assert!(has_site(imp, "src/app.rs", SurvivingSiteKind::Call), "{imp:?}");
        assert!(has_site(imp, "src/app.rs", SurvivingSiteKind::Import), "{imp:?}");
        assert!(has_test_call(imp, "tests/parse.rs"), "{imp:?}");
        // Production sites sort before test sites.
        let first_test = imp.used_by.iter().position(|s| s.is_test).unwrap_or(imp.used_by.len());
        assert!(imp.used_by[..first_test].iter().all(|s| !s.is_test));
        assert!(imp.used_by[first_test..].iter().all(|s| s.is_test));
        assert_eq!(imp.used_by.len(), imp.used_by_total);
        assert_eq!(report.still_used_total, 1);
        assert_eq!(report.removed_total, 1);
    }

    #[test]
    fn removing_a_function_from_a_modified_file_catches_callers() {
        let before = "pub fn legacy_parse() {}\npub fn keep() {}\n";
        let after = "pub fn keep() {}\n";
        let caller = "use crate::util::legacy_parse;\npub fn run() {\n    legacy_parse();\n}\n";
        let g = graph(&[("src/util.rs", before), ("src/app.rs", caller)]);
        let report = g.removed_symbols(&[diff("src/util.rs", Some(before), Some(after))], 5, ALL);
        assert_eq!(report.removed_total, 1, "{report:?}");
        let imp = impact(&report, "legacy_parse");
        assert!(!imp.file_deleted);
        assert!(has_site(imp, "src/app.rs", SurvivingSiteKind::Call));
        assert!(imp.used_by.iter().any(|s| s.symbol.as_deref() == Some("run")));
    }

    #[test]
    fn typescript_python_and_go_callers_are_found() {
        let ts = "export function legacyParse(s: string): number {\n  return s.length;\n}\n";
        let ts_caller =
            "import { legacyParse } from './parser';\nexport function run() {\n  return legacyParse('x');\n}\n";
        let ts_test = concat!(
            "import { legacyParse } from './parser';\n",
            "test('parses', () => {\n  expect(legacyParse('x')).toBe(1);\n});\n",
        );
        let py = "def legacy_parse(s):\n    return len(s)\n";
        let py_caller = "from pkg.parser import legacy_parse\n\ndef run():\n    return legacy_parse('x')\n";
        let go = "package parser\n\nfunc LegacyParse(s string) int {\n\treturn len(s)\n}\n";
        let go_caller = concat!(
            "package app\n\nimport \"example.com/app/parser\"\n\nfunc Run() int {\n",
            "\treturn parser.LegacyParse(\"x\")\n}\n",
        );
        let g = graph(&[
            ("web/parser.ts", ts),
            ("web/app.ts", ts_caller),
            ("web/app.test.ts", ts_test),
            ("pkg/parser.py", py),
            ("pkg/app.py", py_caller),
            ("parser/parser.go", go),
            ("app/app.go", go_caller),
        ]);
        let diffs = [
            diff("web/parser.ts", Some(ts), None),
            diff("pkg/parser.py", Some(py), None),
            diff("parser/parser.go", Some(go), None),
        ];
        let report = g.removed_symbols(&diffs, 5, ALL);
        assert_eq!(report.removed_total, 3, "{report:?}");
        assert_eq!(report.still_used_total, 3, "{report:?}");
        assert!(has_site(impact(&report, "legacyParse"), "web/app.ts", SurvivingSiteKind::Call));
        assert!(has_test_call(impact(&report, "legacyParse"), "web/app.test.ts"), "{report:?}");
        assert!(has_site(impact(&report, "legacy_parse"), "pkg/app.py", SurvivingSiteKind::Call));
        assert!(has_site(impact(&report, "LegacyParse"), "app/app.go", SurvivingSiteKind::Call));
    }

    #[test]
    fn a_barrel_import_is_a_reexport() {
        let util = "pub fn legacy_parse() {}\n";
        let barrel = "pub use crate::util::legacy_parse;\n";
        let g = graph(&[("src/util.rs", util), ("src/lib.rs", barrel)]);
        let report = g.removed_symbols(&[diff("src/util.rs", Some(util), None)], 5, ALL);
        assert!(has_site(impact(&report, "legacy_parse"), "src/lib.rs", SurvivingSiteKind::Reexport));
    }

    #[test]
    fn an_unrelated_type_with_the_same_method_is_not_a_hit() {
        let before = "pub struct Foo;\nimpl Foo {\n    pub fn new() -> Self { Foo }\n}\n";
        let after = "pub struct Foo;\n";
        let other = "pub struct Other;\nimpl Other {\n    pub fn new() -> Self { Other }\n}\n";
        let uses_other = "use crate::other::Other;\npub fn make() -> Other {\n    Other::new()\n}\n";
        let uses_foo = "use crate::foo::Foo;\npub fn make() -> Foo {\n    Foo::new()\n}\n";
        let g = graph(&[
            ("src/foo.rs", before),
            ("src/other.rs", other),
            ("src/a.rs", uses_other),
            ("src/b.rs", uses_foo),
        ]);
        let report = g.removed_symbols(&[diff("src/foo.rs", Some(before), Some(after))], 5, ALL);
        let imp = impact(&report, "new");
        assert!(has_site(imp, "src/b.rs", SurvivingSiteKind::Call), "{imp:?}");
        assert!(imp.used_by.iter().all(|s| s.path != "src/a.rs" && s.path != "src/other.rs"), "{imp:?}");
    }

    #[test]
    fn a_conflicting_rust_import_of_the_same_type_name_is_not_a_hit() {
        let before = "pub struct Client;\nimpl Client {\n    pub fn new() -> Self { Client }\n}\n";
        let after = "pub struct Client;\n";
        let other = "pub struct Client;\nimpl Client {\n    pub fn new() -> Self { Client }\n}\n";
        let uses_b = "use crate::b::Client;\npub fn make() -> Client {\n    Client::new()\n}\n";
        let uses_a = "use crate::a::Client;\npub fn make() -> Client {\n    Client::new()\n}\n";
        let g = graph(&[("src/a.rs", before), ("src/b.rs", other), ("src/c.rs", uses_b), ("src/d.rs", uses_a)]);
        let report = g.removed_symbols(&[diff("src/a.rs", Some(before), Some(after))], 5, ALL);
        let imp = impact(&report, "new");
        assert!(has_site(imp, "src/d.rs", SurvivingSiteKind::Call), "{imp:?}");
        assert!(imp.used_by.iter().all(|s| s.path != "src/c.rs"), "{imp:?}");
    }

    #[test]
    fn unqualified_common_names_need_a_receiver_or_import() {
        let before = "pub struct Conn;\nimpl Conn {\n    pub fn close(&self) {}\n    pub fn get(&self) {}\n}\n";
        let after = "pub struct Conn;\n";
        let unrelated = "pub fn run(x: &Thing) {\n    x.close();\n    x.get();\n}\n";
        let related = "use crate::conn::Conn;\npub fn run() {\n    Conn::close(&Conn);\n    Conn::get(&Conn);\n}\n";
        let g = graph(&[("src/conn.rs", before), ("src/x.rs", unrelated), ("src/y.rs", related)]);
        let report = g.removed_symbols(&[diff("src/conn.rs", Some(before), Some(after))], 5, ALL);
        for name in ["close", "get"] {
            let imp = impact(&report, name);
            assert!(imp.used_by.iter().all(|s| s.path != "src/x.rs"), "{name}: {imp:?}");
            assert!(has_site(imp, "src/y.rs", SurvivingSiteKind::Call), "{name}: {imp:?}");
        }
    }

    #[test]
    fn a_local_definition_of_the_same_name_is_not_a_hit() {
        let util = "pub fn helper() {}\n";
        let local = "fn helper() {}\npub fn run() {\n    helper();\n}\n";
        let g = graph(&[("src/util.rs", util), ("src/local.rs", local)]);
        let report = g.removed_symbols(&[diff("src/util.rs", Some(util), None)], 5, ALL);
        assert_eq!(impact(&report, "helper").used_by_total, 0);
        assert_eq!(report.still_used_total, 0);
    }

    #[test]
    fn a_caller_updated_in_the_same_diff_is_not_stale() {
        let util = "pub fn legacy_parse() {}\npub fn modern() {}\n";
        let util_after = "pub fn modern() {}\n";
        let caller = "use crate::util::legacy_parse;\npub fn run() {\n    legacy_parse();\n}\n";
        let caller_after = "use crate::util::modern;\npub fn run() {\n    modern();\n}\n";
        let g = graph(&[("src/util.rs", util), ("src/app.rs", caller)]);
        let diffs = [
            diff("src/util.rs", Some(util), Some(util_after)),
            diff("src/app.rs", Some(caller), Some(caller_after)),
        ];
        let report = g.removed_symbols(&diffs, 5, ALL);
        assert_eq!(impact(&report, "legacy_parse").used_by_total, 0, "{report:?}");
        assert_eq!(report.still_used_total, 0);
    }

    #[test]
    fn a_caller_in_the_same_modified_file_still_counts() {
        let before = "pub fn legacy_parse() {}\npub fn keep() {}\n";
        let after = "pub fn keep() {\n    legacy_parse();\n}\n";
        let g = graph(&[("src/util.rs", before)]);
        let report = g.removed_symbols(&[diff("src/util.rs", Some(before), Some(after))], 5, ALL);
        let imp = impact(&report, "legacy_parse");
        assert!(has_site(imp, "src/util.rs", SurvivingSiteKind::Call), "{imp:?}");
        assert_eq!(imp.used_by[0].symbol.as_deref(), Some("keep"));
    }

    #[test]
    fn a_new_caller_added_by_the_diff_counts() {
        let util = "pub fn legacy_parse() {}\npub fn keep() {}\n";
        let util_after = "pub fn keep() {}\n";
        let added = "use crate::util::legacy_parse;\npub fn fresh() {\n    legacy_parse();\n}\n";
        let g = graph(&[("src/util.rs", util)]);
        let diffs = [diff("src/util.rs", Some(util), Some(util_after)), diff("src/fresh.rs", None, Some(added))];
        let report = g.removed_symbols(&diffs, 5, ALL);
        assert!(has_site(impact(&report, "legacy_parse"), "src/fresh.rs", SurvivingSiteKind::Call));
    }

    #[test]
    fn identical_or_empty_before_diffs_are_skipped() {
        let src = "pub fn legacy_parse() {}\n";
        let g = graph(&[("src/util.rs", src)]);
        let diffs = [
            diff("src/util.rs", Some(src), Some(src)),
            diff("src/new.rs", None, Some(src)),
            diff("src/empty.rs", Some(""), None),
            diff("src/none.rs", None, None),
        ];
        assert_eq!(g.removed_symbols(&diffs, 5, ALL), RemovedSymbolsReport::default());
    }

    #[test]
    fn allow_path_filters_diffs_and_surviving_files() {
        let util = "pub fn legacy_parse() {}\n";
        let app = "use crate::util::legacy_parse;\npub fn run() {\n    legacy_parse();\n}\n";
        let vendored = "use crate::util::legacy_parse;\npub fn run() {\n    legacy_parse();\n}\n";
        let g = graph(&[("src/util.rs", util), ("src/app.rs", app), ("vendor/dep.rs", vendored)]);
        let diffs = [diff("src/util.rs", Some(util), None)];
        let report = g.removed_symbols(&diffs, 5, |p| !p.starts_with("vendor/"));
        let imp = impact(&report, "legacy_parse");
        assert!(imp.used_by.iter().all(|s| s.path == "src/app.rs"), "{imp:?}");
        assert_eq!(imp.used_by_total, 2);
        // A diff in a rejected path removes nothing.
        let none = g.removed_symbols(&diffs, 5, |p| !p.starts_with("src/util"));
        assert_eq!(none, RemovedSymbolsReport::default());
    }

    #[test]
    fn broken_symbols_sort_first_and_sites_are_capped_with_an_exact_total() {
        let util = "pub fn aaa_unused() {}\npub fn zzz_used() {}\n";
        let mut files = vec![("src/util.rs".to_owned(), util.to_owned())];
        for i in 0..4 {
            let caller = format!("use crate::util::zzz_used;\npub fn run{i}() {{\n    zzz_used();\n}}\n");
            files.push((format!("src/c{i}.rs"), caller));
        }
        let refs: Vec<(&str, &str)> = files.iter().map(|(p, s)| (p.as_str(), s.as_str())).collect();
        let g = graph(&refs);
        let report = g.removed_symbols(&[diff("src/util.rs", Some(util), None)], 2, ALL);
        assert_eq!(report.removed_total, 2);
        assert_eq!(report.still_used_total, 1);
        assert_eq!(report.removed[0].name, "zzz_used");
        assert_eq!(report.removed[0].used_by.len(), 2);
        // Four calls and four imports.
        assert_eq!(report.removed[0].used_by_total, 8);
        assert!(report.removed[0].used_by.iter().all(|s| s.kind == SurvivingSiteKind::Call));
        assert_eq!(report.removed[1].name, "aaa_unused");
        assert_eq!(report.removed[1].used_by_total, 0);
    }

}

mod callers {
    use super::super::{CallGraph, GraphCaps, GraphEdge, SymbolGraph, module_evidence};
    use crate::engine::ast::analyze_file;

    const ALL: fn(&str) -> bool = |_| true;

    fn graph(files: &[(&str, &str)]) -> CallGraph {
        let mut g = CallGraph::default();
        for (path, src) in files {
            g.upsert_file(path, &analyze_file(path, src));
        }
        g
    }

    fn graph_of(g: &CallGraph, path: &str, name: &str) -> SymbolGraph {
        let def = g.find_defs(name, ALL).into_iter().find(|l| l.path == path).expect("definition").def;
        g.symbol_graph(path, &def, GraphCaps::TRACE, ALL)
    }

    fn paths(edges: &[GraphEdge]) -> Vec<&str> {
        edges.iter().map(|e| e.path.as_str()).collect()
    }

    const MODE: &str = "pub enum PolicyMode {\n    Normal,\n}\n";

    #[test]
    fn type_paths_and_public_reexports_are_callers_of_the_type() {
        let g = graph(&[
            ("src/rule_ir.rs", MODE),
            ("src/parse.rs", "fn read() {\n    PolicyMode::parse(\"x\");\n}\n"),
            ("src/variant.rs", "fn normal() {\n    let _m = PolicyMode::Normal;\n}\n"),
            ("src/qualified.rs", "fn long() {\n    crate::rule_ir::PolicyMode::parse(\"x\");\n}\n"),
            ("src/lib.rs", "pub use acme_policy::rule_ir::PolicyMode;\n"),
            ("src/private.rs", "use acme_policy::rule_ir::PolicyMode;\n"),
            ("tests/mode.rs", "#[test]\nfn parses() {\n    PolicyMode::parse(\"x\");\n}\n"),
        ]);
        let found = graph_of(&g, "src/rule_ir.rs", "PolicyMode");
        let mut callers = paths(&found.callers);
        callers.sort_unstable();
        assert_eq!(callers, ["src/lib.rs", "src/parse.rs", "src/qualified.rs", "src/variant.rs"]);
        assert_eq!(paths(&found.tests), ["tests/mode.rs"]);
    }

    #[test]
    fn public_reexports_are_edges_only_where_the_module_may_name_the_file() {
        let target = "crates/policy/src/rule_ir.rs";
        let mut g = graph(&[
            (target, MODE),
            ("crates/app/src/direct.rs", "\npub use foo_policy::rule_ir::PolicyMode as Mode;\n"),
            ("crates/app/src/root.rs", "pub(crate) use foo_policy::PolicyMode;\n"),
            ("crates/app/src/other.rs", "pub use other::PolicyMode;\n"),
        ]);
        let edges = graph_of(&g, target, "PolicyMode").callers;
        let rows: Vec<_> = edges.iter().map(|e| (e.path.as_str(), e.line, e.confidence)).collect();
        assert_eq!(rows, [("crates/app/src/direct.rs", 2, 65), ("crates/app/src/root.rs", 1, 45)]);
        g.remove_file("crates/app/src/direct.rs");
        assert_eq!(paths(&graph_of(&g, target, "PolicyMode").callers), ["crates/app/src/root.rs"]);
    }

    #[test]
    fn another_crates_import_matches_below_src_and_a_crate_root_import_is_neutral() {
        let target = "crates/policy/src/gate/call_eval.rs";
        assert_eq!(module_evidence("crates/app/src/run.rs", "foo_policy::gate::call_eval", target), Some(true));
        assert_eq!(module_evidence("crates/app/src/run.rs", "foo_other::gate::call_eval", target), Some(false));
        assert_eq!(module_evidence("crates/app/src/run.rs", "foo_policy", "crates/policy/src/rule_ir.rs"), None);
        assert_eq!(module_evidence("crates/app/src/run.rs", "other", "crates/policy/src/rule_ir.rs"), Some(false));
        assert_eq!(module_evidence("src/run.rs", "std::collections", "src/collections.rs"), Some(false));
        assert_eq!(module_evidence("src/run.rs", "foo::collections", "src/collections.rs"), Some(true));

        let g = graph(&[
            (target, "pub fn evaluate_call() {}\n"),
            ("crates/policy/src/rule_ir.rs", MODE),
            (
                "crates/app/src/run.rs",
                "use foo_policy::gate::call_eval;\nuse foo_policy::PolicyMode;\nfn run() {\n    \
                 call_eval::evaluate_call();\n    PolicyMode::parse(\"x\");\n}\n",
            ),
        ]);
        // 50, +25 for the matched module.
        assert_eq!(graph_of(&g, target, "evaluate_call").callers[0].confidence, 75);
        // 50, -5 for a reference that is no call; the crate-root import costs nothing.
        assert_eq!(graph_of(&g, "crates/policy/src/rule_ir.rs", "PolicyMode").callers[0].confidence, 45);
    }

    #[test]
    fn one_files_many_sites_do_not_starve_other_files() {
        let busy = |prefix: &str| -> String {
            (0..20).map(|i| format!("fn {prefix}{i}() {{\n    target();\n}}\n")).collect()
        };
        let own = format!(
            "pub fn target() {{}}\n{}#[cfg(test)]\nmod tests {{\n{}}}\n",
            busy("local"),
            busy("check")
        );
        let caller = "fn outside() {\n    target();\n}\n";
        let test = "#[test]\nfn outside_test() {\n    target();\n}\n";
        let g = graph(&[("src/own.rs", &own), ("lib/caller.rs", caller), ("tests/outside.rs", test)]);
        let found = graph_of(&g, "src/own.rs", "target");
        assert_eq!(found.callers.len(), GraphCaps::TRACE.callers);
        assert_eq!(paths(&found.callers)[..3], ["src/own.rs", "lib/caller.rs", "src/own.rs"]);
        assert_eq!(found.tests.len(), GraphCaps::TRACE.tests);
        assert_eq!(paths(&found.tests)[..3], ["src/own.rs", "tests/outside.rs", "src/own.rs"]);
    }

    #[test]
    fn definitions_more_files_call_rank_first() {
        let def = "pub fn evaluate() {}\n";
        let uses = |module: &str| format!("use crate::{module}::evaluate;\nfn run() {{\n    evaluate();\n}}\n");
        let (one, two) = (uses("b"), uses("c"));
        let g = graph(&[
            ("src/a.rs", def),
            ("src/b.rs", def),
            ("src/c.rs", def),
            ("src/x.rs", &two),
            ("src/y.rs", &two),
            ("src/z.rs", &one),
        ]);
        let order: Vec<_> = g.find_defs("evaluate", ALL).into_iter().map(|l| l.path).collect();
        assert_eq!(order, ["src/c.rs", "src/b.rs", "src/a.rs"]);
    }

    #[test]
    fn a_local_unqualified_call_casts_no_vote_for_another_files_definition() {
        let def = "pub fn normalize_policy() {}\n";
        let used = format!("{def}fn run() {{\n    normalize_policy();\n}}\n");
        let g = graph(&[("src/a.rs", &used), ("src/b.rs", def)]);
        let order: Vec<_> = g.find_defs("normalize_policy", ALL).into_iter().map(|l| l.path).collect();
        assert_eq!(order, ["src/a.rs", "src/b.rs"]);
    }

    #[test]
    fn a_reexport_does_not_name_a_child_of_the_imported_module() {
        let def = "pub struct Gate;\n";
        let (module, child) = ("crates/policy/src/gate/mod.rs", "crates/policy/src/gate/internal.rs");
        let g = graph(&[
            (module, def),
            (child, def),
            ("crates/app/src/lib.rs", "pub use toshi_policy::gate::Gate;\n"),
        ]);
        let reexported = |target: &str| {
            let edges = graph_of(&g, target, "Gate").callers;
            edges.iter().any(|e| e.path == "crates/app/src/lib.rs" && e.confidence == 65)
        };
        assert!(reexported(module));
        assert!(!reexported(child));
    }
}

mod file_ids {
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
        let def = g.find_defs("target_symbol", ALL).into_iter().next().expect("definition").def;
        let mut paths: Vec<String> =
            g.symbol_graph("src/a.rs", &def, GraphCaps::TRACE, ALL).callers.into_iter().map(|e| e.path).collect();
        paths.sort();
        paths
    }

    fn dependents(g: &CallGraph) -> Vec<String> {
        let mut paths: Vec<String> =
            g.file_impact("src/a.rs", 50, ALL).dependent_files.into_iter().map(|d| d.path).collect();
        paths.sort();
        paths
    }

    fn transitive(g: &CallGraph) -> Vec<String> {
        let def = g.find_defs("target_symbol", ALL).into_iter().next().expect("definition").def;
        let mut paths: Vec<String> =
            g.transitive_callers("src/a.rs", &def, 1, 20, ALL).callers.into_iter().map(|e| e.path).collect();
        paths.sort();
        paths
    }

    fn removed_users(g: &CallGraph) -> Vec<String> {
        let diff = FileDiff { path: "src/a.rs".to_owned(), before: Some(DEF.to_owned()), after: None };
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
        put(&mut g, "crates/app/src/lib.rs", "pub use toshi_policy::gate::Gate;\n");
        let edges = |g: &CallGraph| {
            let def = g.find_defs("Gate", ALL).into_iter().next().expect("definition").def;
            g.symbol_graph("crates/policy/src/gate.rs", &def, GraphCaps::TRACE, ALL).callers.len()
        };
        assert_eq!(edges(&g), 1);
        g.remove_file("crates/app/src/lib.rs");
        assert_eq!(edges(&g), 0);
        assert!(g.reexports_by_name.is_empty());
        put(&mut g, "crates/other/src/lib.rs", "pub fn unrelated() {}\n");
        assert_eq!(edges(&g), 0);
    }
}
