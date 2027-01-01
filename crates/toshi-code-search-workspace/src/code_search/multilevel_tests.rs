//! Tests for multi-level (`d1` -> `d2` -> `d3`) `caller_check` verdicts, Rust nested
//! `fn`-inside-`fn` resolution/display, and unified cache schema v3 / shard v5 invalidation.

use std::collections::BTreeMap;
use std::sync::RwLock;

use crate::ReadPolicy;

use super::{
    CallerResolve, CallerTarget, CodeSearchCache, CodeSearchIndex, GraphCaps, WorkspaceCodeSearch,
    is_docs_path, run_multilevel,
};
use crate::pack::code_search::{CodeSearchArgs, CodeSearchServices, run_code_search_with};
use crate::pack::fs::Fs;
use crate::pack::fs::test_fs::MemFs;
use crate::parse_cache::{
    BlobKey, InMemoryParseBlobStore, PARSE_SCHEMA_VERSION, ParseBlobStore, ParsedFileBlob,
    content_hash_hex,
};
use crate::shard_store::InMemoryShardStore;

fn indexed(files: &[(&str, &str)]) -> (MemFs, RwLock<WorkspaceCodeSearch>) {
    let owned: Vec<(String, String)> = files
        .iter()
        .map(|(p, s)| (format!("/ws/{p}"), (*s).to_owned()))
        .collect();
    let fs = MemFs::from_owned(&owned);
    let mut search = WorkspaceCodeSearch::new("/ws").expect("workspace root");
    search.index_workspace(&fs, None).expect("index workspace");
    (fs, RwLock::new(search))
}

fn run_query(
    search: &RwLock<WorkspaceCodeSearch>,
    fs: &dyn Fs,
    query: &str,
    mode: Option<&str>,
    policy: Option<&ReadPolicy>,
) -> String {
    let cache = CodeSearchCache::default();
    let services = CodeSearchServices::indexes(search, &cache);
    let args = CodeSearchArgs {
        query: query.to_owned(),
        mode: mode.map(str::to_owned),
        ..CodeSearchArgs::default()
    };
    run_code_search_with(services, &args, fs, "s", policy, Some("/ws"))
        .expect("code_search answered")
        .text
}

fn trace_full(
    search: &RwLock<WorkspaceCodeSearch>,
    fs: &dyn Fs,
    query: &str,
    policy: Option<&ReadPolicy>,
) -> String {
    run_query(search, fs, query, Some("trace"), policy)
}

fn deny_read_policy(pattern: &str) -> ReadPolicy {
    ReadPolicy {
        read_denies: vec![pattern.to_owned()],
        ..ReadPolicy::default()
    }
}

#[test]
fn multilevel_certifies_complete_to_depth_2_and_depth_3() {
    // Depth-3 chain: leaf <- mid <- entry <- top (all lexically proved).
    let (fs, search) = indexed(&[
        ("src/leaf.rs", "pub fn leaf() -> i32 { 1 }\n"),
        (
            "src/mid.rs",
            "use crate::leaf::leaf;\npub fn mid() -> i32 { leaf() }\n",
        ),
        (
            "src/entry.rs",
            "use crate::mid::mid;\npub fn entry() -> i32 { mid() }\n",
        ),
        (
            "src/top.rs",
            "use crate::entry::entry;\npub fn top() -> i32 { entry() }\n",
        ),
    ]);
    let out = trace_full(&search, &fs, "leaf", None);
    assert!(
        out.contains("caller_check: complete to depth 3 (d1+d2+d3 lexical proof across 4 files; 3 functions checked)"),
        "expected depth-3 proof, got:\n{out}"
    );

    // Depth-2 certification capped by d3 fan-out (> 8 callers of mid -> stops after certifying d2).
    let mut files: Vec<(&str, String)> = vec![
        ("src/leaf.rs", "pub fn leaf() -> i32 { 1 }\n".to_owned()),
        (
            "src/mid.rs",
            "use crate::leaf::leaf;\npub fn mid() -> i32 { leaf() }\n".to_owned(),
        ),
    ];
    let callers: Vec<(String, String)> = (0..9)
        .map(|i| {
            (
                format!("src/c{i}.rs"),
                format!("use crate::mid::mid;\npub fn caller_{i}() -> i32 {{ mid() }}\n"),
            )
        })
        .collect();
    for (p, s) in &callers {
        files.push((p.as_str(), s.clone()));
    }
    let refs: Vec<(&str, &str)> = files.iter().map(|(p, s)| (*p, s.as_str())).collect();
    let (fs2, search2) = indexed(&refs);
    let out2 = trace_full(&search2, &fs2, "leaf", None);
    assert!(
        out2.contains("caller_check: complete to depth 2 (d1+d2 lexical proof across 11 files; 2 functions checked)"),
        "expected depth-2 proof when d3 fan-out hits cap, got:\n{out2}"
    );
}

#[test]
fn multilevel_deeper_open_preserves_shallower_certification_and_feeds_frontier() {
    // d1 (leaf <- mid) is complete, d2 (mid has unaccounted value_ref in src/dyn_ref.rs) is open.
    let (fs, search) = indexed(&[
        ("src/leaf.rs", "pub fn leaf() -> i32 { 1 }\n"),
        (
            "src/mid.rs",
            "use crate::leaf::leaf;\npub fn mid() -> i32 { leaf() }\n",
        ),
        (
            "src/dyn_ref.rs",
            "use crate::mid::mid;\npub fn dispatch() -> fn() -> i32 { mid }\n",
        ),
    ]);
    let out = trace_full(&search, &fs, "leaf", None);
    assert!(
        out.contains(
            "caller_check: not shown complete to depth 2; complete to depth 1 (d2 open in mid:"
        ),
        "d2 open must not hide d1 certification:\n{out}"
    );
    assert!(
        out.contains("src/dyn_ref.rs:2"),
        "d2 open site must appear in headline/frontier:\n{out}"
    );
    assert!(
        out.contains("open_frontier ("),
        "d2 open site must feed Wave 2b structured frontier:\n{out}"
    );
    assert!(
        out.contains("open_frontier_context:"),
        "d2 open site must feed uncertainty-first trace snippets:\n{out}"
    );

    // d1 + d2 (leaf <- mid <- entry) complete, d3 (entry has unaccounted mention in src/reg.rs) open.
    let (fs3, search3) = indexed(&[
        ("src/leaf.rs", "pub fn leaf() -> i32 { 1 }\n"),
        (
            "src/mid.rs",
            "use crate::leaf::leaf;\npub fn mid() -> i32 { leaf() }\n",
        ),
        (
            "src/entry.rs",
            "use crate::mid::mid;\npub fn entry() -> i32 { mid() }\n",
        ),
        (
            "src/reg.rs",
            "use crate::entry::entry;\npub fn hook() -> fn() -> i32 { entry }\n",
        ),
    ]);
    let out3 = trace_full(&search3, &fs3, "leaf", None);
    assert!(
        out3.contains(
            "caller_check: not shown complete to depth 3; complete to depth 2 (d3 open in entry:"
        ),
        "d3 open must not hide d2 certification:\n{out3}"
    );
    assert!(
        out3.contains("src/reg.rs:2"),
        "d3 open site must appear in headline/frontier:\n{out3}"
    );
}

#[test]
fn multilevel_skips_docs_callers_without_following_or_blocking() {
    let doc_file = |sub: &str| ["docs", sub].join("/");
    let pkg_doc_file = |sub: &str| ["pkg", "docs", sub].join("/");
    assert!(is_docs_path(&doc_file("example.rs")));
    assert!(is_docs_path(&pkg_doc_file("guide.rs")));
    assert!(!is_docs_path("src/documents.rs"));

    // A caller under a docs folder calls leaf(), and doc_demo() has an open mention in another
    // doc file. Because docs callers are skipped, leaf's proof only follows src/mid.rs cleanly.
    let demo_path = doc_file("demo.rs");
    let other_path = doc_file("other.rs");
    let (_fs, search_lock) = indexed(&[
        ("src/leaf.rs", "pub fn leaf() -> i32 { 1 }\n"),
        (
            "src/mid.rs",
            "use crate::leaf::leaf;\npub fn mid() -> i32 { leaf() }\n",
        ),
        (
            "src/entry.rs",
            "use crate::mid::mid;\npub fn entry() -> i32 { mid() }\n",
        ),
        (
            &demo_path,
            "use crate::leaf::leaf;\npub fn doc_demo() -> i32 { leaf() }\n",
        ),
        (
            &other_path,
            "use crate::doc_demo;\npub fn broken_doc_ref() -> fn() -> i32 { doc_demo }\n",
        ),
    ]);
    let search = search_lock.read().expect("lock");
    let leaf = search.find_defs("leaf", |_| true).remove(0);
    let d1_graph = search.symbol_graph(&leaf.path, &leaf.def, GraphCaps::TRACE, |_| true);
    let d1_report = search.caller_check(&leaf.path, &leaf.def, &d1_graph, |_| true);
    let multi = run_multilevel(
        &leaf.path,
        &leaf.def,
        d1_report,
        &d1_graph,
        |edge| {
            let Some(name) = edge.symbol.as_deref() else {
                return CallerResolve::Skip;
            };
            search
                .find_defs(name, |rel| rel == edge.path)
                .into_iter()
                .find(|loc| !loc.is_test)
                .map(|loc| {
                    CallerResolve::Target(CallerTarget {
                        path: loc.path,
                        def: loc.def,
                    })
                })
                .unwrap_or(CallerResolve::Skip)
        },
        |path, sym| search.symbol_graph(path, sym, GraphCaps::TRACE, |_| true),
        |path, sym, g| search.caller_check(path, sym, g, |_| true),
    );
    assert_eq!(multi.skipped_docs_callers, 1, "docs caller must be skipped");
    assert_eq!(
        multi.failed_depth, None,
        "docs caller must not cause failure: {multi:?}"
    );
    assert_eq!(multi.certified_depth, 3);
    let line = multi.format_line(|p| p.to_owned());
    assert!(line.contains("complete to depth 3"), "got: {line}");
}

#[test]
fn multilevel_cycle_terminates_cleanly_without_infinite_recursion() {
    let (fs, search) = indexed(&[
        (
            "src/a.rs",
            "use crate::b::beta;\npub fn alpha(n: i32) -> i32 { if n > 0 { beta(n - 1) } else { 0 } }\n",
        ),
        (
            "src/b.rs",
            "use crate::a::alpha;\npub fn beta(n: i32) -> i32 { if n > 0 { alpha(n - 1) } else { 0 } }\n",
        ),
    ]);
    let out = trace_full(&search, &fs, "alpha", None);
    assert!(
        out.contains("caller_check: complete to depth 2 (d1+d2 lexical proof across 2 files; 2 functions checked)"),
        "mutual recursion cycle must terminate cleanly at depth 2:\n{out}"
    );
}

#[test]
fn multilevel_reuses_scope_readbacks_and_never_leaks_policy_denied_or_unreadable_paths() {
    let files = [
        ("src/leaf.rs", "pub fn leaf() -> i32 { 1 }\n"),
        (
            "src/mid.rs",
            "use crate::leaf::leaf;\npub fn mid() -> i32 { leaf() }\n",
        ),
        (
            "src/entry.rs",
            "use crate::mid::mid;\npub fn entry() -> i32 { mid() }\n",
        ),
        (
            "secrets/hidden.rs",
            "use crate::mid::mid;\npub fn secret_use() -> fn() -> i32 { mid }\n",
        ),
    ];
    let (_fs, search) = indexed(&files);
    let owned: Vec<(String, String)> = files
        .iter()
        .map(|(p, s)| (format!("/ws/{p}"), (*s).to_owned()))
        .collect();

    // 1. Policy denies secrets/** — must never leak "secrets/hidden.rs", and reuses read-backs across d1..d3!
    let policy = deny_read_policy("/ws/secrets/**");
    let fresh_fs = MemFs::from_owned(&owned);
    let out = trace_full(&search, &fresh_fs, "leaf", Some(&policy));
    assert!(
        !out.contains("secrets/hidden.rs"),
        "policy-denied path leaked:\n{out}"
    );
    assert!(
        !out.contains("secret_use"),
        "policy-denied symbol leaked:\n{out}"
    );
    // The denied file does name `mid`, so no proof may be claimed; that it exists is not said either.
    assert!(
        out.contains("caller_check: partial") && out.contains("scope_capped"),
        "a policy that may hide a caller leaves the check partial:\n{out}"
    );
    // Only 3 allowed source files exist (leaf.rs, mid.rs, entry.rs): Scope caches read-backs so each is read once.
    let src_reads: Vec<String> = fresh_fs
        .reads()
        .into_iter()
        .filter(|p| p.starts_with("/ws/src/"))
        .collect();
    assert_eq!(
        src_reads.len(),
        3,
        "expected exactly 3 source reads (1 per allowed file reused across d1..d3), got {src_reads:?}"
    );

    // 2. Backend refuses src/entry.rs at read-back: fails open cleanly without leaking the refused path.
    let refusing_fs = MemFs::from_owned(&owned).refusing_paths(&["/ws/src/entry.rs"]);
    let refused_out = trace_full(&search, &refusing_fs, "leaf", Some(&policy));
    assert!(
        refused_out.contains("caller_check: partial") && refused_out.contains("scope_capped"),
        "refused file must fail open:\n{refused_out}"
    );
    assert!(
        !refused_out.contains("src/entry.rs"),
        "refused path must never leak in output:\n{refused_out}"
    );
    assert!(
        !refused_out.contains("complete to depth"),
        "must never certify complete when a file failed read-back:\n{refused_out}"
    );
}

#[test]
fn rust_nested_fn_resolves_short_and_qualified_including_across_base_shard_and_delta() {
    let base_src = concat!(
        "pub fn outer(x: i32) -> i32 {\n",
        "    fn cached(v: i32) -> i32 {\n",
        "        v + 1\n",
        "    }\n",
        "    cached(x)\n",
        "}\n",
    );
    let delta_src = concat!(
        "pub fn runner(v: i32) -> i32 {\n",
        "    fn local_step(n: i32) -> i32 { n * 2 }\n",
        "    local_step(v)\n",
        "}\n",
    );

    // 1. Seal src/lib.rs into a v5 base shard, reopen it, and upsert src/delta.rs into the live delta.
    let store = InMemoryShardStore::default();
    let key = content_hash_hex(b"wave3-nested-fn-base");
    let mut base_idx = CodeSearchIndex::new();
    base_idx.upsert_file("src/lib.rs", base_src);
    assert!(base_idx.seal_to_shard(&store, &key), "v5 shard must seal");

    let mut files_map = BTreeMap::new();
    files_map.insert(
        "src/lib.rs".to_owned(),
        content_hash_hex(base_src.as_bytes()),
    );
    let mut overlay = CodeSearchIndex::new();
    assert!(
        overlay.reopen_shard(&store, &key, &files_map),
        "v5 shard must reopen"
    );
    overlay.upsert_file("src/delta.rs", delta_src);

    for query in [
        "cached",
        "outer::cached",
        "lib::cached",
        "src/lib.rs::cached",
        "src/lib.rs::outer::cached",
    ] {
        let defs = overlay.find_defs(query, |_| true);
        assert_eq!(
            defs.len(),
            1,
            "query {query:?} must resolve to outer::cached in base shard, got {defs:?}"
        );
        assert_eq!(defs[0].path, "src/lib.rs");
        assert_eq!(defs[0].def.name, "cached");
        assert_eq!(defs[0].container.as_deref(), Some("outer"));
    }
    let delta_defs = overlay.find_defs("runner::local_step", |_| true);
    assert_eq!(
        delta_defs.len(),
        1,
        "delta nested fn must resolve: {delta_defs:?}"
    );
    assert_eq!(delta_defs[0].def.name, "local_step");

    // 2. End-to-end trace: unique in file -> displays short name `cached`, NOT `outer::cached`,
    //    and caller_check proves `outer` cleanly (even when a method call `.cached()` exists elsewhere!).
    let method_src = "pub struct S;\nimpl S { pub fn cached(&self) -> i32 { 0 } }\npub fn use_s(s: &S) -> i32 { s.cached() }\n";
    let (fs, search) = indexed(&[("src/lib.rs", base_src), ("src/other.rs", method_src)]);
    let out = trace_full(&search, &fs, "outer::cached", None);
    assert!(
        out.contains("[function cached]"),
        "unique nested fn must print short name:\n{out}"
    );
    assert!(
        !out.contains("[function outer::cached]"),
        "must not over-qualify unique nested fn:\n{out}"
    );
    assert!(
        out.contains("callers: src/lib.rs:5 outer"),
        "outer must be a Direct caller:\n{out}"
    );
    assert!(
        out.contains("caller_check: complete (d1, lexical proof: 0 unaccounted mentions"),
        "caller_check must account for call inside outer and set aside unrelated .cached() method:\n{out}"
    );
}

#[test]
fn rust_nested_fn_disambiguates_only_on_same_file_collision_and_isolates_callers() {
    let src = concat!(
        "pub fn alpha(x: i32) -> i32 {\n",
        "    fn helper(v: i32) -> i32 { leaf(v) }\n",
        "    helper(x)\n",
        "}\n",
        "pub fn beta(x: i32) -> i32 {\n",
        "    fn helper(v: i32) -> i32 { v + 2 }\n",
        "    helper(x)\n",
        "}\n",
        "pub fn leaf(v: i32) -> i32 { v + 1 }\n",
    );
    let (fs, search_lock) = indexed(&[("src/lib.rs", src)]);

    {
        let search = search_lock.read().expect("lock");
        let alpha_h = search.find_defs("alpha::helper", |_| true);
        let beta_h = search.find_defs("beta::helper", |_| true);
        assert_eq!(alpha_h.len(), 1, "{alpha_h:?}");
        assert_eq!(beta_h.len(), 1, "{beta_h:?}");
        assert_eq!(alpha_h[0].def.start_line, 2);
        assert_eq!(beta_h[0].def.start_line, 6);
    }

    // Colliding names in src/lib.rs display as `alpha::helper` and `beta::helper` in trace header & footer.
    let trace_alpha = trace_full(&search_lock, &fs, "alpha::helper", None);
    assert!(
        trace_alpha.contains("[function alpha::helper]"),
        "colliding nested fn must disambiguate in trace header:\n{trace_alpha}"
    );
    assert!(
        trace_alpha.contains("callers: src/lib.rs:3 alpha"),
        "alpha::helper callers must include alpha:\n{trace_alpha}"
    );
    assert!(
        !trace_alpha.contains("src/lib.rs:7 beta"),
        "alpha::helper callers must NOT include beta:\n{trace_alpha}"
    );

    // Leaf's caller is `alpha::helper` -> footer disambiguates colliding caller name.
    let trace_leaf = trace_full(&search_lock, &fs, "leaf", None);
    assert!(
        trace_leaf.contains("src/lib.rs:2 alpha::helper"),
        "footer must disambiguate colliding nested fn caller:\n{trace_leaf}"
    );

    // Search output header also disambiguates colliding nested fns.
    let search_out = run_query(&search_lock, &fs, "helper", Some("search"), None);
    assert!(
        search_out.contains("alpha::helper") && search_out.contains("beta::helper"),
        "search output must disambiguate colliding nested fns:\n{search_out}"
    );
}

#[test]
fn rust_nested_fn_isolates_callers_between_same_named_enclosing_methods() {
    // Two distinct `fn run()` methods in the same file, each with its own nested `fn cached()`.
    let src = concat!(
        "pub struct A;\n",
        "impl A {\n",
        "    pub fn run(&self, x: i32) -> i32 {\n",
        "        fn cached(v: i32) -> i32 { v + 1 }\n",
        "        cached(x)\n",
        "    }\n",
        "}\n",
        "pub struct B;\n",
        "impl B {\n",
        "    pub fn run(&self, x: i32) -> i32 {\n",
        "        fn cached(v: i32) -> i32 { v + 2 }\n",
        "        cached(x)\n",
        "    }\n",
        "}\n",
    );
    let (_fs, search_lock) = indexed(&[("src/lib.rs", src)]);
    let search = search_lock.read().expect("lock");
    let defs = search.find_defs("run::cached", |_| true);
    assert_eq!(
        defs.len(),
        2,
        "expected both A::run::cached and B::run::cached: {defs:?}"
    );
    let (a_cached, b_cached) = (&defs[0], &defs[1]);
    assert_eq!(a_cached.def.start_line, 4);
    assert_eq!(b_cached.def.start_line, 11);

    let g_a = search.symbol_graph(&a_cached.path, &a_cached.def, GraphCaps::TRACE, |_| true);
    assert_eq!(
        g_a.callers.len(),
        1,
        "A's cached must credit ONLY A::run's call: {g_a:?}"
    );
    assert_eq!(
        g_a.callers[0].line, 5,
        "A's cached caller must be line 5: {g_a:?}"
    );

    let g_b = search.symbol_graph(&b_cached.path, &b_cached.def, GraphCaps::TRACE, |_| true);
    assert_eq!(
        g_b.callers.len(),
        1,
        "B's cached must credit ONLY B::run's call: {g_b:?}"
    );
    assert_eq!(
        g_b.callers[0].line, 12,
        "B's cached caller must be line 12: {g_b:?}"
    );

    // caller_check on A's cached proves complete via Wave 1 local-shadowing set-aside of B::run's
    // line 12 call (set_aside_count == 1), NOT by falsely crediting B::run as a caller of A::cached.
    let rep_a = search.caller_check(&a_cached.path, &a_cached.def, &g_a, |_| true);
    assert!(
        rep_a.complete,
        "A::cached should prove complete once B::run's local fn is set aside: {rep_a:?}"
    );
    assert_eq!(
        rep_a.set_aside_count, 1,
        "B::run's line 12 call must be set aside as shadowed, not credited as a caller of A::cached: {rep_a:?}"
    );
}

#[test]
fn parse_schema_version_v7_rejects_v6_blob() {
    assert_eq!(PARSE_SCHEMA_VERSION, 7);
    let store = InMemoryParseBlobStore::new();
    let sha = "a".repeat(64);
    let v6_key = BlobKey {
        parser_version: 6,
        lang: crate::code_search::AstLang::Rust,
        content_sha256: sha.clone(),
        is_test: false,
        is_header: false,
    };
    let v6_blob = ParsedFileBlob {
        schema_version: 6,
        analysis: crate::code_search::analyze_file("src/lib.rs", "pub fn a() {}\n"),
    };
    store.put_raw_blob(&v6_key, v6_blob);
    let current_key = BlobKey::new(crate::code_search::AstLang::Rust, sha);
    assert_eq!(current_key.parser_version, 7);
    assert!(
        store.get_blob(&current_key).is_none(),
        "v7 lookup must not read v6 cached blob"
    );
}
