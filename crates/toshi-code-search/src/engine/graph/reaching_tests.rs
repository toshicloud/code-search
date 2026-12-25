//! Tests found two and three calls away, hubs that stop the walk, and the tests beside a file.

use crate::engine::{CodeSearchIndex, ReachingTests, SymbolDef};

fn indexed(files: &[(String, String)]) -> CodeSearchIndex {
    let mut index = CodeSearchIndex::new();
    for (path, text) in files {
        assert!(index.upsert_file(path.clone(), text), "{path}");
    }
    index
}

fn owned(files: &[(&str, &str)]) -> Vec<(String, String)> {
    files.iter().map(|(p, t)| ((*p).to_owned(), (*t).to_owned())).collect()
}

fn seed(index: &CodeSearchIndex, path: &str, name: &str) -> Vec<(String, SymbolDef)> {
    let def = index.symbols_in(path).iter().find(|s| s.name == name).cloned().expect(name);
    vec![(path.to_owned(), def)]
}

fn all_read_back(paths: &[&str]) -> Vec<bool> {
    vec![true; paths.len()]
}

/// Each test as `hop:symbol<via<...`.
fn summary(report: &ReachingTests) -> Vec<String> {
    let line = |t: &crate::engine::ReachingTest| {
        let via: String = t.via.iter().map(|h| format!("<{}", h.symbol)).collect();
        format!("{}:{}{via}", t.hop, t.symbol.as_deref().unwrap_or("?"))
    };
    report.tests.iter().map(line).collect()
}

const CHAIN: &[(&str, &str)] = &[
    ("src/core.rs", "pub fn leaf_step() {}\n"),
    ("src/mid.rs", "use crate::core::leaf_step;\npub fn mid_step() {\n    leaf_step();\n}\n"),
    ("src/top.rs", "use crate::mid::mid_step;\npub fn top_step() {\n    mid_step();\n}\n"),
    ("src/peak.rs", "use crate::top::top_step;\npub fn peak_step() {\n    top_step();\n}\n"),
    ("tests/two.rs", "use app::mid::mid_step;\n#[test]\nfn two_away() {\n    mid_step();\n}\n"),
    ("tests/three.rs", "use app::top::top_step;\n#[test]\nfn three_away() {\n    top_step();\n}\n"),
    ("tests/four.rs", "use app::peak::peak_step;\n#[test]\nfn four_away() {\n    peak_step();\n}\n"),
];

#[test]
fn tests_are_found_up_to_three_calls_away_with_the_whole_way_there() {
    let index = indexed(&owned(CHAIN));
    let seeds = seed(&index, "src/core.rs", "leaf_step");
    let report = index.reaching_tests(&seeds, 8, |_| true, all_read_back);
    assert_eq!(summary(&report), ["2:two_away<mid_step", "3:three_away<mid_step<top_step"]);
    let via: Vec<_> = report.tests[1].via.iter().map(|h| (h.path.as_str(), h.line)).collect();
    assert_eq!(via, [("src/mid.rs", 3), ("src/top.rs", 3)]);
    assert!(report.stopped_hubs.is_empty());

    assert_eq!(summary(&index.reaching_tests(&seeds, 1, |_| true, all_read_back)), ["2:two_away<mid_step"], "nearest first");
    let direct = index.reaching_tests(&seed(&index, "src/mid.rs", "mid_step"), 1, |_| true, all_read_back);
    assert_eq!(summary(&direct), ["1:two_away"], "a direct test has no way there to show");
    // With the only way there refused, nothing past it is found and nothing says so.
    assert_eq!(index.reaching_tests(&seeds, 8, |p| p != "src/mid.rs", all_read_back), ReachingTests::default());
}

#[test]
fn a_hub_is_stopped_at_and_never_starves_the_callers_beside_it() {
    let mut files = owned(&CHAIN[..2]);
    files.extend(owned(&[
        ("src/hub.rs", "use crate::core::leaf_step;\npub fn hub_step() {\n    leaf_step();\n}\n"),
        ("tests/quiet.rs", "use app::mid::mid_step;\n#[test]\nfn quiet_test() {\n    mid_step();\n}\n"),
    ]));
    let hub_callers = |n: usize| {
        (0..n).map(|i| {
            let text = format!("use app::hub::hub_step;\n#[test]\nfn hub_test_{i}() {{\n    hub_step();\n}}\n");
            (format!("tests/hub_{i:02}.rs"), text)
        })
    };
    let run = |n: usize| {
        let mut files = files.clone();
        files.extend(hub_callers(n));
        let index = indexed(&files);
        index.reaching_tests(&seed(&index, "src/core.rs", "leaf_step"), 8, |_| true, all_read_back)
    };
    let stopped = run(21);
    assert_eq!(summary(&stopped), ["2:quiet_test<mid_step"]);
    let hubs: Vec<_> = stopped.stopped_hubs.iter().map(|h| (h.path.as_str(), h.symbol.as_str())).collect();
    assert_eq!(hubs, [("src/hub.rs", "hub_step")]);
    let followed = run(20);
    assert!(followed.stopped_hubs.is_empty() && followed.tests.len() == 8, "{followed:?}");
    assert_eq!(summary(&followed)[0], "2:quiet_test<mid_step", "the least widely called way comes first");
}

#[test]
fn a_caller_that_does_not_read_back_makes_no_hub_and_hides_no_other() {
    let users = |from: &str, n: usize| -> Vec<(String, String)> {
        let user = |i| format!("use crate::mid::mid_step;\npub fn {from}_{i}() {{\n    mid_step();\n}}\n");
        (0..n).map(|i| (format!("src/{from}_{i:02}.rs"), user(i))).collect()
    };
    let mut chain = owned(CHAIN);
    chain.retain(|(path, _)| path != "tests/two.rs");
    // With `top_step`, twenty readable callers of `mid_step`: one short of a hub.
    chain.extend(users("user", 19));
    let absent = indexed(&chain);
    // Refused ones come first by path, so under any cap they would take the readable ones' places.
    for refused in [1, 21, 90] {
        let mut files = chain.clone();
        files.extend(users("aaa", refused));
        let index = indexed(&files);
        let seeds = seed(&index, "src/core.rs", "leaf_step");
        let readable = |paths: &[&str]| paths.iter().map(|p| !p.starts_with("src/aaa_")).collect::<Vec<_>>();
        let report = index.reaching_tests(&seeds, 8, |_| true, readable);
        assert_eq!(summary(&report), ["3:three_away<mid_step<top_step"], "{refused} refused");
        assert_eq!(report, absent.reaching_tests(&seeds, 8, |_| true, all_read_back), "{refused} refused");
    }
    // Nor is one that doesn't read back followed from, asked for or on the way.
    let seeds = seed(&absent, "src/core.rs", "leaf_step");
    for hidden in ["src/core.rs", "src/mid.rs"] {
        let report = absent.reaching_tests(&seeds, 8, |_| true, |paths| paths.iter().map(|p| *p != hidden).collect());
        assert_eq!(report, ReachingTests::default(), "{hidden}");
    }
    let mut hub = chain.clone();
    hub.extend(users("zzz", 5));
    let stopped = indexed(&hub).reaching_tests(&seeds, 8, |_| true, all_read_back).stopped_hubs;
    assert_eq!(stopped.len(), 1);
    assert_eq!(stopped[0].called_from.len(), 21, "just enough to prove it: {stopped:?}");
    assert!(stopped[0].via.is_empty(), "it calls what was asked for itself: {stopped:?}");
}

#[test]
fn what_was_asked_for_is_followed_however_widely_it_is_called() {
    let mut files = owned(CHAIN);
    files.extend((0..40).map(|i| {
        (format!("src/z{i:02}.rs"), format!("use crate::core::leaf_step;\npub fn user_{i}() {{\n    leaf_step();\n}}\n"))
    }));
    let index = indexed(&files);
    let report = index.reaching_tests(&seed(&index, "src/core.rs", "leaf_step"), 8, |_| true, all_read_back);
    assert_eq!(summary(&report)[0], "2:two_away<mid_step", "{report:?}");
}

#[test]
fn nearby_tests_go_by_name_and_place_alone() {
    let files = [
        "src/parse.rs", "src/parse_tests.rs", "src/parse/tests.rs", "tests/parse.rs", "tests/other.rs", "crates/b/tests/parse.rs",
        "web/app.ts", "web/app.test.ts", "py/tool.py", "py/tests/test_tool.py", "src/lib.rs", "tests/lib.rs",
        "crates/b/src/parse.rs", "src/plugin.json", "tests/plugin.json", "src/plugin.rs",
    ];
    let index = indexed(&files.map(|p| (p.to_owned(), "x\n".to_owned())));
    let near = |path: &str| index.nearby_tests(path, 8, |_| true);
    assert_eq!(near("src/parse.rs"), ["src/parse/tests.rs", "src/parse_tests.rs", "tests/parse.rs"]);
    assert_eq!(near("crates/b/src/parse.rs"), ["crates/b/tests/parse.rs", "tests/parse.rs"], "its own package's first");
    assert_eq!(near("web/app.ts"), ["web/app.test.ts"]);
    assert_eq!(near("py/tool.py"), ["py/tests/test_tool.py"]);
    assert!(near("src/plugin.json").is_empty() && near("src/plugin.rs").is_empty(), "data is no test");
    assert!(near("src/lib.rs").is_empty() && near("tests/parse.rs").is_empty());
    assert_eq!(index.nearby_tests("src/parse.rs", 8, |p| p != "tests/parse.rs").len(), 2);
}
