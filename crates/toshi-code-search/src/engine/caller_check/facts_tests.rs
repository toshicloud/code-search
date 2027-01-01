use super::*;
use crate::engine::{CodeSearchIndex, GraphCaps};
use crate::shard_store::InMemoryShardStore;

#[test]
fn sealed_reports_match_tree_sitter_for_every_grammar() {
    let cases = [
        (
            "rs",
            "fn focus() {}\nfn run(){ focus(); let other = focus; }",
        ),
        (
            "ts",
            "function focus() {}\nfunction run(){ focus(); return focus; }",
        ),
        (
            "tsx",
            "function focus() {}\nfunction run(){ focus(); return <p>{focus}</p>; }",
        ),
        (
            "js",
            "function focus() {}\nfunction run(){ focus(); return focus; }",
        ),
        (
            "py",
            "def focus(): pass\ndef run():\n    focus()\n    return focus\n",
        ),
        ("go", "package p\nfunc focus() {}\nfunc run(){ focus() }\n"),
        ("c", "void focus(void) {}\nvoid run(void){ focus(); }"),
        (
            "java",
            "class Sample { void focus() {}\nvoid run(){ focus(); } }",
        ),
        ("cpp", "void focus() {}\nvoid run(){ focus(); }"),
        (
            "cs",
            "class Example { void focus() {}\nvoid run(){ focus(); } }",
        ),
        (
            "php",
            "<?php function focus() {}\nfunction run(){ focus(); }",
        ),
        ("rb", "def focus\nend\ndef run\n  focus()\nend\n"),
        ("kt", "fun focus() {}\nfun run() { focus() }\n"),
        ("swift", "func focus() {}\nfunc run() { focus() }\n"),
    ];
    let mut langs = HashSet::new();
    let _guard = parse_cache::test_shared_guard();
    for (ext, src) in cases {
        let path = format!("sample.{ext}");
        let lang = AstLang::from_path(&path).unwrap();
        langs.insert(lang);
        let mut index = CodeSearchIndex::new();
        assert!(index.upsert_file(&path, src));
        let sym = index
            .symbols_in(&path)
            .iter()
            .find(|s| s.name == "focus")
            .unwrap_or_else(|| panic!("{ext}"))
            .clone();
        let graph = index.symbol_graph(&path, &sym, GraphCaps::TRACE, |_| true);
        assert!(index.seal_to_shard(&InMemoryShardStore::new(), "sealed"));
        let shard = &index.base.as_ref().unwrap().shard;
        let bytes = shard.mentions(0).unwrap();
        assert!(File::open(bytes).is_some(), "{ext}: expected clean facts");
        assert_eq!(
            index.symbol_graph(&path, &sym, GraphCaps::TRACE, |_| true),
            graph,
            "{ext}"
        );
        for reported in [&SymbolGraph::default(), &graph] {
            let hits = parse_cache::entry_hits_for_test(lang, src);
            let actual = index.caller_check_all(&path, &sym, reported);
            assert_eq!(
                parse_cache::entry_hits_for_test(lang, src),
                hits,
                "{ext}: CST reused or retained"
            );
            let expected = census(
                index.graph_view(&Default::default()),
                None,
                &path,
                &sym,
                reported,
                &HashSet::from([path.as_str()]),
                [(path.as_str(), src)],
            );
            assert_eq!(expected, actual, "{ext}");
        }
    }
    assert_eq!(langs.len(), AstLang::ALL.len());
}

#[test]
fn corrupt_records_and_ambiguous_sources() {
    use crate::engine::ast::analyze_file;
    let src = "fn sample() { one(); two(); }";
    let bytes = analyze_file("a.rs", src).mentions;
    assert!(valid(&bytes, src.len(), 1));
    assert!(!valid(&bytes[..bytes.len() - 1], src.len(), 1));
    assert!(!valid(&bytes, 1, 1));
    assert_eq!(analyze_file("a.rs", "fn bad(").mentions, [ERROR]);
    assert_eq!(
        analyze_file("a.rs", "fn run(){ invoke!(one()); }").mentions,
        [MACRO]
    );
}
