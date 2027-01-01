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
        ("c", "#define INVOKE(x) x()\nvoid focus(void) {}\nvoid run(void){ INVOKE(focus); focus(); }"),
        (
            "java",
            "class Sample { void focus() {}\nvoid run(){ focus(); } }",
        ),
        ("cpp", "#define WRAP(x) x\nvoid focus() {}\nvoid run(){ WRAP(focus()); focus(); }"),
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
        assert!(File::open(&bytes).is_some(), "{ext}: expected clean facts");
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
    let mut index = CodeSearchIndex::new();
    assert!(index.upsert_file("a.rs", src));
    assert!(index.seal_to_shard(&InMemoryShardStore::new(), "corrupt"));
    let bytes = index.base.as_ref().unwrap().shard.mentions(0).unwrap();
    let names = 3;
    assert!(valid(&bytes, src.len(), 1, names));
    assert!(!valid(&bytes[..bytes.len() - 1], src.len(), 1, names));
    assert!(!valid(&bytes, 1, 1, names));
    assert_eq!(analyze_file("a.rs", "fn bad(").mentions, [ERROR]);
    assert!(File::open(&analyze_file("a.rs", "fn run(){ invoke!(one()); }").mentions).is_some());
}

fn parsed<'a>(lang: AstLang, src: &'a str) -> (Ctx<'a>, Tree) {
    let mut parser = Parser::new();
    parser.set_language(&lang.grammar()).unwrap();
    let tree = parser.parse(src, None).unwrap();
    assert!(
        !tree.root_node().has_error(),
        "{}",
        tree.root_node().to_sexp()
    );
    (
        Ctx {
            src: src.as_bytes(),
            lang,
            header: false,
        },
        tree,
    )
}

// Compare each persisted decision, including declarations and references that
// happen to share a line (and would be coalesced by a report comparison).
fn compare_sites(ctx: &Ctx<'_>, tree: &Tree, bytes: &[u8]) {
    let mut count = 0;
    let file = File::open(bytes).unwrap();
    // Pair records in source order with the live walker, independently
    // excluding the always-accounted import and definition nodes.
    let mut nodes = Vec::new();
    let mut stack = vec![tree.root_node()];
    let mut cursor = tree.walk();
    while let Some(node) = stack.pop() {
        let mut children = Vec::new();
        if ast_langs::is_opaque(node.kind()) {
            interpolations(node, &mut children);
        } else {
            if NAME_KINDS.contains(&node.kind()) && !has_ancestor(node, IMPORT_KINDS)
                && !defines_other(ctx, node)
            {
                nodes.push(node);
            }
            children.extend(node.children(&mut cursor));
        }
        stack.extend(children.into_iter().rev());
    }
    file.visit(|site| {
            let name = Reader::resolve(file.pool, site.name).unwrap();
            let n = nodes[count];
            assert_eq!(site.line, start_line(n));
            assert_eq!(ctx.text(n), name);
            let (access, expr) = access(n);
            let call = is_call(n, expr);
            let mut flags = 0;
            if set_aside::is_local_binding_decl(ctx, n) {
                flags |= LOCAL;
            }
            let facts = CallFacts::of(ctx, n, expr, &access, call);
            if facts.shadow {
                flags |= SHADOW;
            }
            if facts.rewrites {
                flags |= REWRITE;
            }
            if facts.bare_impossible {
                flags |= BARE_IMPOSSIBLE;
            }
            let mask = LOCAL | SHADOW | REWRITE | BARE_IMPOSSIBLE;
            assert_eq!(
                site.flags & mask,
                flags,
                "{:?} {} at {:?}",
                ctx.lang,
                site.name,
                n.start_position()
            );
            assert_eq!(site.argc, facts.argc);
            count += 1;
        })
        .unwrap();
    assert_eq!(count, nodes.len());
    assert!(count > 0);
}

#[test]
fn scoped_bindings_match_single_mention_rules() {
    for (lang, src) in [
        (
            AstLang::Rust,
            "#[rewrite] // comment\nfn decorated(x: F) { x(); }\nfn clean(x: F) { x(); }",
        ),
        (
            AstLang::TypeScript,
            "class C { @wrap method(x: F) { x(); } }",
        ),
        (
            AstLang::Rust,
            r#"fn run(target: F, r#other: G) {
            { use crate::m::{target, r#other as alias}; target(); other(); alias(); }
            { use crate::m::*; target(); let target = target; target(); }
            { before(); fn before() { target(); } }
            let (a, S { x: b, c }) = tuple; a(); b(); c();
            let f = |(target, x)| { x(); target(); };
            for target in list { target(); }
            if let Some(z) = v { z(); } else { z(); }
            match item { Some(z) if z() => z(), _ => other() }
            let x = [target(); target()]; const { target(); }
        }"#,
        ),
        (
            AstLang::TypeScript,
            r#"function run(target: F) {
            before(); function before() { target(); }
            let {a, b: c} = source; a(); c();
            { const z = z(); z(); } z();
            for (const x of list) x();
            for (let i = 0; i < n; i++) i();
            try { target() } catch (e) { e() }
            const f = (a = target()) => a();
        }"#,
        ),
        (
            AstLang::JavaScript,
            "function f(x) { const g = y => x(y); { g(); let g = g; g(); } }",
        ),
        (
            AstLang::Python,
            "def run(target, other):\n    global other\n    a, b = target, other\n    def inner(x=target()):\n        import target\n        return target(x)\n    for z in items:\n        z()\n    with open(path) as file:\n        file()\n    try:\n        a(b)\n    except Error as e:\n        e()\n    class C:\n        target()\n        def method(self, x=target()):\n            target()\n    return lambda other: other()\n",
        ),
        (
            AstLang::Go,
            "package p\nfunc (r R) run(target F) (out F) {\n x := x(); x(); var a, b F; a(b); if y := x(); ok { y() } else { y() }; for _, z := range items { z() }; return func(){ out(); r(); target() }\n}\n",
        ),
    ] {
        let (ctx, tree) = parsed(lang, src);
        compare_sites(&ctx, &tree, &extract(&ctx, &tree));
    }
}

#[test]
fn pool_miss_never_reads_the_site_stream() {
    let (ctx, tree) = parsed(AstLang::Rust, "fn run() { present(); }");
    let bytes = extract(&ctx, &tree);
    let mut file = File::open(&bytes).unwrap();
    // Reading even the first varint must fail. A miss still succeeds.
    file.sites = Reader(&[0x80]);
    assert!(
        file.visit_targets(&[], |_| unreachable!())
            .is_some()
    );
    assert!(
        file.visit_targets(&[1], |_| unreachable!())
            .is_none()
    );
    assert!(file.visit(|_| unreachable!()).is_none());
}

#[test]
fn filtered_scan_matches_full_scan_with_aliases_and_optional_fields() {
    let src = format!(
        "fn run() {{\n obj.{}(1,2);\n focus();\n pkg::alias();\n let focus = alias;\n focus();\n}}",
        "x".repeat(150)
    );
    let mut sealed = CodeSearchIndex::new();
    assert!(sealed.upsert_file("run.rs", &src));
    assert!(sealed.seal_to_shard(&InMemoryShardStore::new(), "ids"));
    let shard = &sealed.base.as_ref().unwrap().shard;
    let bytes = shard.mentions(0).unwrap();
    let file = File::open(&bytes).unwrap();
    let mut index = CodeSearchIndex::new();
    assert!(index.upsert_file("lib.rs", "fn focus() {}"));
    let sig_slot = TargetSigSlot::default();
    sig_slot.publish(TargetSig::default());
    let names = Default::default();
    let containers = HashSet::new();
    let c = Census {
        graph: index.graph_view(&names),
        path: "lib.rs",
        symbol: &index.symbols_in("lib.rs")[0],
        container: None,
        sig_slot: &sig_slot,
        target_sig: OnceCell::new(),
        reported: &HashSet::new(),
        allowed: &HashSet::from(["run.rs", "lib.rs"]),
        doc_extra_targets: &HashMap::new(),
        doc_imports: OnceCell::new(),
        known_types: KnownTypeCache::new(&containers),
        polymorphism: &Polymorphism::default(),
    };
    for targets in [&["absent"][..], &["focus"], &["focus", "alias", "focus"]] {
        let targets = targets.iter().filter_map(|t| shard.mention_id(t)).collect::<Vec<_>>();
        let mut actual = FileScan::default();
        file.scan(
            AstLang::Rust,
            "run.rs",
            &targets,
            shard,
            std::slice::from_ref(&c),
            std::slice::from_mut(&mut actual),
        );
        let mut expected = FileScan::default();
        let members = file.members().collect::<Vec<_>>();
        file.visit(|mut site| {
            site.qualifier = site.qualifier.map(|id| members[id as usize]);
            if targets.contains(&members[site.name as usize])
                && expected
                    .sites
                    .last()
                    .is_none_or(|(line, _)| *line != site.line)
            {
                match site.classify(&c, AstLang::Rust, "run.rs", shard) {
                    MentionStatus::Accounted => {}
                    MentionStatus::SetAside => expected.set_aside_count += 1,
                    MentionStatus::Open(reason) => expected.open(site.line, reason),
                }
            }
        })
        .unwrap();
        assert_eq!(actual.sites, expected.sites);
        assert_eq!(actual.set_aside_count, expected.set_aside_count);
        assert_eq!(actual.omitted, expected.omitted);
        assert_eq!(actual.transient, expected.transient);
        assert_eq!(actual.unverified_files, expected.unverified_files);
    }
}

#[test]
fn wide_blocks_do_not_rescan_preceding_declarations() {
    for (lang, header) in [
        (AstLang::Rust, "fn run() {"),
        (AstLang::TypeScript, "function run() {"),
    ] {
        let mut src = String::from(header);
        for i in 0..500 {
            src.push_str(&format!("\nlet x{i} = source(); x{i}();"));
        }
        src.push_str("\n}");
        let (ctx, tree) = parsed(lang, &src);
        let start = std::time::Instant::now();
        let bytes = extract(&ctx, &tree);
        let elapsed = start.elapsed();
        eprintln!("{lang:?}: 500 statements in {elapsed:?}");
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "{lang:?}: {elapsed:?}"
        );
        compare_sites(&ctx, &tree, &bytes);
    }
}

#[test]
fn rust_macro_facts_match_live_census_including_transcriber_exceptions() {
    let _guard = parse_cache::test_shared_guard();
    for body in [
        r#"fn run(){ format!("{}", 42); focus(); assert_eq!(1, 1); }"#,
        r#"fn run(){ format!("{}", focus()); println!("{:?}", focus); }"#,
        "fn run(){ let _ = vec![focus(), focus()]; }",
        "fn run(){ assert_eq!(focus(), 1); }",
        "fn run(){ invoke!(focus()); }",
        "fn run(){ focus();\n invoke!(focus);\n focus(1);\n invoke!(focus()); }",
        "fn run(){ invoke!(focus(), focus); focus(); }",
        "fn run(focus: F){ inject! { use crate::focus; } focus(); }",
        "#[derive(focus)] struct Thing;\nfn run(){ focus(); }",
        "macro_rules! gen { () => { fn focus() {}\n #[focus] fn attr() {}\n obj.focus();\n focus(); }; }",
        "macro_rules! nested { () => { invoke!(focus()); }; }",
    ] {
        let path = "macro_sites.rs";
        let src = format!("fn focus() {{}}\n{body}\n");
        let mut index = CodeSearchIndex::new();
        assert!(index.upsert_file(path, &src));
        let target = index.symbols_in(path).iter().find(|s| s.name == "focus").unwrap().clone();
        let graph = index.symbol_graph(path, &target, GraphCaps::TRACE, |_| true);
        assert!(index.seal_to_shard(&InMemoryShardStore::new(), "macro"));
        let shard = &index.base.as_ref().unwrap().shard;
        assert!(File::open(&shard.mentions(0).unwrap()).is_some(), "{body}");
        for reported in [&SymbolGraph::default(), &graph] {
            let expected = census(index.graph_view(&Default::default()), None, path, &target,
                reported, &HashSet::from([path]), [(path, src.as_str())]);
            assert_eq!(index.caller_check_all(path, &target, reported), expected, "{body}");
        }
    }
}

#[test]
fn resealing_remaps_existing_and_new_names_into_one_sorted_pool() {
    let mut index = CodeSearchIndex::new();
    let store = InMemoryShardStore::new();
    assert!(index.upsert_file("a.rs", "fn target() {}"));
    assert!(index.upsert_file("b.rs", "fn work() { target(); }"));
    assert!(index.seal_to_shard(&store, "base"));
    assert!(index.upsert_file("c.rs", "fn ahead() { target(); }"));
    assert!(index.seal_to_shard(&store, "merged"));
    let shard = &index.base.as_ref().unwrap().shard;
    assert_eq!(shard.mention_id("target"), Some(2));
    assert_eq!(shard.mention_name(4), None);
    for id in 0..3 {
        assert!(File::open(&shard.mentions(id).unwrap()).unwrap().contains_any(&[2]));
    }
    let report = index.caller_check_all("a.rs", &index.symbols_in("a.rs")[0], &SymbolGraph::default());
    assert_eq!(report.total_open_sites, 2);
}
