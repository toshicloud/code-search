use crate::engine::{CodeSearchIndex, GraphCaps};
use crate::shard_store::InMemoryShardStore;

fn index(files: &[(&str, &str)]) -> CodeSearchIndex {
    let mut index = CodeSearchIndex::new();
    for &(path, body) in files {
        assert!(index.upsert_file(path, body));
    }
    index
}

fn top(index: &CodeSearchIndex, query: &str, path: &str) {
    let hits = index.search(query, 1);
    assert_eq!(
        hits.first().map(|h| h.path.as_str()),
        Some(path),
        "{query}: {hits:?}"
    );
}

#[test]
fn type_declaration_beats_extensions_and_reexports_even_in_a_late_block() {
    let methods: String = (0..30)
        .map(|i| format!("fn m{i}(&self) -> Layout {{ Layout }}\n"))
        .collect();
    let mut idx = index(&[
        (
            "src/layout/shrink.rs",
            &format!("impl Layout {{\n{methods}}}\n"),
        ),
        ("src/layout/mod.rs", "pub struct Layout;\n"),
        ("src/lib.rs", "pub use layout::Layout;\n"),
    ]);
    for i in 0..300 {
        idx.upsert_file(format!("a/layout{i}.rs"), "fn show() { Layout::new(); }\n");
    }
    top(&idx, "Layout", "src/layout/mod.rs");
    assert!(idx.seal_to_shard(&InMemoryShardStore::new(), "layout"));
    top(&idx, "Layout", "src/layout/mod.rs");
}

#[test]
fn distinct_production_files_then_exports_decide_namesakes() {
    let mut idx = index(&[
        ("src/adapter.rs", "fn evaluate() {}\n"),
        ("src/core.rs", "pub fn evaluate() {}\n"),
    ]);
    let both = |idx: &CodeSearchIndex, expected: &str| {
        top(idx, "evaluate", expected);
        assert_eq!(idx.find_defs("evaluate", |_| true)[0].path, expected);
    };
    both(&idx, "src/core.rs");
    idx.upsert_file(
        "src/one.rs",
        "use crate::adapter::evaluate;\nfn call() { evaluate(); evaluate(); }\n",
    );
    both(&idx, "src/adapter.rs");
    for i in 0..5 {
        idx.upsert_file(
            format!("src/c{i}.rs"),
            "use crate::core::evaluate;\nfn call() { evaluate(); }\n",
        );
        idx.upsert_file(
            format!("tests/t{i}.rs"),
            "use crate::adapter::evaluate;\n#[test]\nfn check() { evaluate(); }\n",
        );
    }
    both(&idx, "src/core.rs");
    assert!(idx.seal_to_shard(&InMemoryShardStore::new(), "calls"));
    both(&idx, "src/core.rs");
}

#[test]
fn python_function_beats_importing_helper() {
    let idx = index(&[
        ("lib/cache.py", "def memo_on(key):\n    return key\n"),
        (
            "lib/memo_on.py",
            "from cache import memo_on\ndef helper():\n    return memo_on(memo_on(0))\n",
        ),
    ]);
    top(&idx, "memo_on", "lib/cache.py");
}

#[test]
fn dedicated_test_survives_the_trace_cap_without_leaking_inline_calls() {
    let mut idx = index(&[
        ("src/api.rs", "pub fn lookup() {}\n"),
        ("src/client.rs", "fn read() { lookup(); }\n"),
        (
            "tests/integration/foo.rs",
            "#[test]\nfn check() { lookup(); }\n",
        ),
    ]);
    for i in 0..10 {
        idx.upsert_file(
            format!("src/m{i}.rs"),
            "fn other() {}\n#[cfg(test)]\nmod tests {\nfn inline() { lookup(); }\n}\n",
        );
    }
    let loc = &idx.find_defs("lookup", |_| true)[0];
    let graph = idx.symbol_graph(&loc.path, &loc.def, GraphCaps::TRACE, |_| true);
    assert_eq!(graph.tests.len(), GraphCaps::TRACE.tests);
    assert_eq!(graph.tests[0].path, "tests/integration/foo.rs");
    assert!(
        graph.tests[1..]
            .iter()
            .all(|e| e.symbol.as_deref() == Some("inline"))
    );
    assert_eq!(graph.callers.len(), 1);
    assert_eq!(graph.callers[0].path, "src/client.rs");
}

#[test]
fn multi_segment_leaf_and_distinct_terms_beat_repetition() {
    let mut idx = index(&[
        (
            "src/outbound/http/egress.rs",
            "pub fn filter() { check_rules(); }\n",
        ),
        (
            "src/outbound/http.rs",
            "pub fn http() { http(); http(); http(); }\n",
        ),
        ("src/command_group.rs", "pub fn fold_commands() {}\n"),
        (
            "src/shell.rs",
            "pub fn shell() { shell(); shell(); shell(); }\n",
        ),
        (
            "src/assembler/tier.rs",
            "pub fn prompt_cache_prefix_stability() {}\n",
        ),
        (
            "tools/checks/cache.py",
            "def check_spec():\n    prompt(cache, cache, cache)\n",
        ),
    ]);
    let check = |idx: &CodeSearchIndex| {
        top(
            idx,
            "enforce outbound http egress allow deny rules",
            "src/outbound/http/egress.rs",
        );
        top(
            idx,
            "collapse consecutive shell commands into group",
            "src/command_group.rs",
        );
        top(
            idx,
            "prompt cache prefix stability",
            "src/assembler/tier.rs",
        );
        top(idx, "spec check prompt cache", "tools/checks/cache.py");
    };
    check(&idx);
    assert!(idx.seal_to_shard(&InMemoryShardStore::new(), "concepts"));
    check(&idx);
    idx.upsert_file("src/shell.rs", "pub fn shell() { shell(); }\n");
    check(&idx);
}

#[test]
fn conceptual_breadth_beats_short_filename_matches() {
    let long = format!(
        "fn assemble() {{\n{}    // prompt cache prefix stabilize\n}}\n",
        "    work();\n".repeat(792)
    );
    let short = format!("fn prompt() {{\n{}}}\n", "    cache();\n".repeat(186));
    let mut idx = index(&[
        ("src/assemble.rs", &long),
        ("src/prompt.rs", &short),
        ("src/wire_cache.rs", &short),
    ]);
    let check = |idx: &CodeSearchIndex| {
        for query in [
            "prompt cache prefix stability",
            "prompt cache prefix stable",
            "prompt cache prefix renewal",
        ] {
            top(idx, query, "src/assemble.rs");
        }
    };
    check(&idx);
    assert!(idx.seal_to_shard(&InMemoryShardStore::new(), "breadth"));
    check(&idx);
    assert!(idx.upsert_file("src/assemble.rs", &long.replace("stabilize", "stable")));
    check(&idx);
    top(&idx, "prompt cache prefix stabilize", "src/assemble.rs");
}

#[test]
fn stability_variants_share_one_concept_on_existing_postings() {
    for query in [
        "cache prefix stable",
        "cache prefix stabilize",
        "cache prefix stability stabilized",
    ] {
        let plan = super::plan_query(query);
        assert_eq!(plan.concepts.len(), 3);
        for key in ["~stabl", "~stabiliz"] {
            assert!(
                plan.terms
                    .iter()
                    .any(|term| term.key == key && term.concept == 2)
            );
        }
    }
}

#[test]
fn path_demotions_respect_scope_and_single_identifiers() {
    use crate::engine::DocClass;
    for (path, factor, keyword) in [
        ("spec/changes/old.md", 0.45, "migration"),
        ("docs/changes/history.md", 0.45, "changes"),
        ("CHANGELOG-v2.md", 0.45, "changelog"),
        ("spec/chapters/intro.md", 0.65, "chapter"),
        ("specs/intro.md", 0.65, "doc"),
        ("rfcs/intro.md", 0.65, "rfc"),
        ("docs/rfc/intro.md", 0.65, "requirement"),
        ("tools/spec/checks/rule.py", 0.60, "guard"),
        ("checks/rule.py", 0.60, "spec"),
        ("linters/rule.py", 0.60, "lint"),
    ] {
        let idx = index(&[(path, "def refresh_token():\n    pass\n")]);
        let score = |query, asked| idx.search_scoped(query, 1, asked, |_| true)[0].score;
        let plain = DocClass::default();
        let prefix = DocClass::asked_by_scope(Some(path), []);
        let glob = DocClass::asked_by_scope(None, [format!("**/{path}").as_str()]);
        let excluded = DocClass::asked_by_scope(None, [format!("!{path}").as_str()]);
        let raw = score("refresh token", prefix);
        assert!(raw > 0.0);
        assert_eq!(raw, score("refresh token", glob));
        assert_eq!(
            score("refresh token", plain),
            score("refresh token", excluded)
        );
        assert!(
            (score("refresh token", plain) / raw - factor).abs() < 1e-10,
            "{path}"
        );
        for query in [
            "refresh_token",
            "refresh",
            &format!("{keyword} refresh token"),
        ] {
            assert_eq!(score(query, plain), score(query, prefix), "{path}: {query}");
        }
    }
}

#[test]
fn synonym_is_weak_bidirectional_evidence_not_an_extra_concept() {
    let idx = index(&[("a.rs", "fn scrub() {}\n"), ("z.rs", "fn redact() {}\n")]);
    for (query, expected) in [
        ("redact private fields", "z.rs"),
        ("scrub private fields", "a.rs"),
    ] {
        let hits = idx.search(query, 2);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].path, expected);
        assert!(hits[0].score > hits[1].score);
    }
    assert_eq!(idx.search("redact", 2).len(), 1);
}
