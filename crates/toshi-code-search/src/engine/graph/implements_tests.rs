//! The `Implements` relation from source and from a compiler index, and what it does to a caller check.

use std::collections::BTreeMap;

use crate::engine::{
    CallerCheckReport, CodeSearchIndex, CompilerEdge, CompilerEdgeKind, EdgeSource, FrontierReason, GraphCaps, SymbolDef,
};
use crate::sha256::sha256_hex;
use crate::shard_store::InMemoryShardStore;

fn indexed(files: &[(&str, &str)]) -> CodeSearchIndex {
    let mut index = CodeSearchIndex::new();
    for (path, text) in files {
        assert!(index.upsert_file(*path, text), "{path}");
    }
    index
}

/// `files` sealed into a shard and reopened from it.
fn sealed(files: &[(&str, &str)]) -> CodeSearchIndex {
    let store = InMemoryShardStore::default();
    let hashes: BTreeMap<_, _> = files.iter().map(|(p, t)| ((*p).to_owned(), sha256_hex(t.as_bytes()))).collect();
    assert!(indexed(files).seal_to_shard(&store, "key"));
    let mut index = CodeSearchIndex::new();
    assert!(index.reopen_shard(&store, "key", &hashes));
    index
}

fn def(index: &CodeSearchIndex, path: &str, query: &str) -> SymbolDef {
    index.find_defs(query, |p| p == path).first().unwrap_or_else(|| panic!("{query} in {path}")).def.clone()
}

fn check(index: &CodeSearchIndex, path: &str, query: &str) -> CallerCheckReport {
    let symbol = def(index, path, query);
    let graph = index.symbol_graph(path, &symbol, GraphCaps::TRACE, |_| true);
    index.caller_check(path, &symbol, &graph, |_| true)
}

fn implementers(index: &CodeSearchIndex, name: &str, path: &str) -> Vec<String> {
    index.implementers(name, Some(path), |_| true).into_iter().map(|i| format!("{}:{}", i.path, i.type_name)).collect()
}

const TRAIT: &str = "pub trait Handler {\n    fn handle(&self, x: u32);\n}\n";
const FOO: &str = "use crate::handler::Handler;\npub struct Foo;\nimpl Handler for Foo {\n    fn handle(&self, x: u32) {}\n}\nimpl Foo {\n    pub fn inherent(&self) {}\n}\n";

#[test]
fn a_trait_knows_its_implementers_and_a_call_through_it_never_certifies_one_of_them() {
    let through_trait = "use crate::handler::Handler;\nuse crate::foo::Foo;\npub fn run(foo: &Foo) {\n    Handler::handle(foo, 1);\n}\n";
    let through_dyn = "use crate::handler::Handler;\npub fn run(h: &dyn Handler) {\n    h.handle(1);\n}\n";
    for make in [indexed, sealed] {
        for caller in [through_trait, through_dyn] {
            let index = make(&[("src/handler.rs", TRAIT), ("src/foo.rs", FOO), ("src/run.rs", caller)]);
            assert_eq!(implementers(&index, "Handler", "src/handler.rs"), ["src/foo.rs:Foo"]);
            let report = check(&index, "src/foo.rs", "Foo::handle");
            assert!(!report.complete, "{caller}: {report:?}");
            let site = report.frontier.iter().find(|s| s.path == "src/run.rs").expect("the call through the trait");
            assert_eq!(site.reason, FrontierReason::DynamicReceiver);

            let seams = index.trait_dispatch("src/foo.rs", &def(&index, "src/foo.rs", "Foo::handle"), GraphCaps::TRACE, |_| true);
            let [seam] = seams.as_slice() else { panic!("{seams:?}") };
            assert_eq!((seam.trait_name.as_str(), seam.path.as_str(), seam.method.start_line), ("Handler", "src/handler.rs", 2));
            assert_eq!(seam.graph.callers.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["src/run.rs"]);
        }
    }
}

#[test]
fn calls_that_cannot_dispatch_to_the_method_still_leave_its_check_complete() {
    let other = "pub struct Bar;\nimpl Bar {\n    pub fn handle(&self, x: u32) {}\n    pub fn inherent(&self) {}\n}\npub fn go(b: &Bar) {\n    Bar::handle(b, 1);\n    Bar::inherent(b);\n}\n";
    let index = indexed(&[("src/handler.rs", TRAIT), ("src/foo.rs", FOO), ("src/bar.rs", other)]);
    let report = check(&index, "src/foo.rs", "Foo::handle");
    assert!(report.complete, "an unrelated type's method is another definition: {report:?}");
    let user = "use crate::foo::Foo;\npub fn go(foo: &Foo) {\n    foo.inherent();\n}\n";
    let index = indexed(&[("src/handler.rs", TRAIT), ("src/foo.rs", FOO), ("src/user.rs", user)]);
    let report = check(&index, "src/foo.rs", "Foo::inherent");
    assert!(report.complete, "an inherent method has no trait to be reached through: {report:?}");
}

#[test]
fn a_call_on_a_subtype_that_inherits_a_default_method_stays_open() {
    let base = "pub trait Handler {\n    fn ready(&self) -> bool {\n        true\n    }\n}\n";
    let user = "use crate::handler::Handler;\npub struct Foo;\nimpl Handler for Foo {}\npub fn go(foo: &Foo) {\n    Foo::ready(foo);\n}\n";
    let report = check(&indexed(&[("src/handler.rs", base), ("src/foo.rs", user)]), "src/handler.rs", "Handler::ready");
    assert!(!report.complete, "{report:?}");
}

#[test]
fn ubiquitous_traits_and_inherent_methods_dispatch_through_nothing_and_a_foreign_trait_stays_unproven() {
    let display = "use std::fmt::Display;\npub trait Display {\n    fn fmt(&self);\n}\npub struct Foo;\nimpl Display for Foo {\n    fn fmt(&self) {}\n}\n";
    let index = indexed(&[("src/foo.rs", display)]);
    let method = index.symbols_in("src/foo.rs").iter().rfind(|s| s.name == "fmt").cloned().expect("fmt");
    assert!(index.trait_dispatch("src/foo.rs", &method, GraphCaps::TRACE, |_| true).is_empty());

    let foreign = "use other_crate::Service;\npub struct Foo;\nimpl Service for Foo {\n    fn poll_ready(&self) {}\n}\n";
    let caller = "pub fn drive(s: &impl Sized) {\n    s.poll_ready();\n}\n";
    let index = indexed(&[("src/foo.rs", foreign), ("src/drive.rs", caller)]);
    assert!(!check(&index, "src/foo.rs", "Foo::poll_ready").complete);
}

#[test]
fn declared_supertypes_are_read_in_every_language_that_names_them() {
    let cases = [
        ("a.rs", "trait Base<T> {}\nstruct Foo;\nimpl Base<Bar> for Foo {}\nstruct Bar;\n"),
        ("a.rs", "trait Base {}\nstruct Foo;\nimpl crate::Base for Foo {}\n"),
        ("a.ts", "interface Base { go(): void }\nclass Foo implements Base { go() {} }\n"),
        ("a.ts", "class Base<T> { go() {} }\nclass Foo extends Base<string> { go() {} }\n"),
        ("a.ts", "interface Base { go(): void }\ninterface Foo extends Base { stop(): void }\n"),
        ("a.js", "class Base { go() {} }\nclass Foo extends Base { go() {} }\n"),
        ("A.java", "interface Base { void go(); }\nclass Foo implements Base { public void go() {} }\n"),
        ("A.java", "class Base { void go() {} }\nclass Foo extends Base { void go() {} }\n"),
        ("a.py", "class Base:\n    def go(self): pass\n\nclass Foo(Base):\n    def go(self): pass\n"),
    ];
    for (path, text) in cases {
        for make in [indexed, sealed] {
            let index = make(&[(path, text)]);
            assert_eq!(implementers(&index, "Base", path), [format!("{path}:Foo")], "{text}");
        }
    }
    for (path, text) in [
        ("a.rs", "trait Base {}\nstruct Foo;\nimpl !Base for Foo {}\n"),
        ("a.rs", "trait Base {}\nstruct Foo;\nimpl Foo { fn a(b: &dyn Base) {} }\n"),
        ("a.ts", "class Base {}\nclass Foo { make() { return class extends Base {}; } }\n"),
    ] {
        assert_eq!(implementers(&indexed(&[(path, text)]), "Base", path), [""; 0], "{text}");
    }
}

#[test]
fn a_class_method_is_reached_through_every_interface_above_it() {
    let text = "interface Base { go(): void }\nclass Mid implements Base { go() {} }\nclass Foo extends Mid { go() {} }\nfunction run(b: Base) {\n  Mid.go();\n}\n";
    let index = indexed(&[("src/a.ts", text)]);
    let go = index.symbols_in("src/a.ts").iter().rfind(|s| s.name == "go").cloned().expect("Foo's go");
    let seams = index.trait_dispatch("src/a.ts", &go, GraphCaps::TRACE, |_| true);
    let mut names: Vec<_> = seams.iter().map(|s| s.trait_name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["Base", "Mid"]);
}

#[test]
fn an_import_tells_two_traits_of_one_name_apart() {
    let impl_of = |module: &str, ty: &str| format!("use crate::{module}::Handler;\npub struct {ty};\nimpl Handler for {ty} {{\n    fn handle(&self, x: u32) {{}}\n}}\n");
    let (one, two) = (impl_of("a", "One"), impl_of("b", "Two"));
    let index = indexed(&[("src/a.rs", TRAIT), ("src/b.rs", TRAIT), ("src/one.rs", &one), ("src/two.rs", &two)]);
    assert_eq!(implementers(&index, "Handler", "src/a.rs"), ["src/one.rs:One"]);
    assert_eq!(implementers(&index, "Handler", "src/b.rs"), ["src/two.rs:Two"]);
}

#[test]
fn compiled_implements_edges_are_a_relation_of_their_own_and_only_from_admitted_files() {
    let iface = "package p\n\ntype Handler interface {\n\tHandle(x int)\n}\n";
    let foo = "package p\n\ntype Foo struct{}\n\nfunc (f Foo) Handle(x int) {}\n";
    let files = [("p/iface.go", iface), ("p/foo.go", foo)];
    let edge = |from: (usize, &str), to: (usize, &str)| CompilerEdge {
        caller_path: "p/foo.go".into(),
        caller_line: from.0,
        caller_symbol: Some(from.1.into()),
        callee_path: "p/iface.go".into(),
        callee_line: to.0,
        callee_symbol: to.1.into(),
        kind: CompilerEdgeKind::Implements,
        source: EdgeSource::Scip,
        confidence: 85,
    };
    let index = indexed(&files);
    assert!(implementers(&index, "Handler", "p/iface.go").is_empty(), "Go names no interface it implements");
    index.record_compiler_edges([edge((3, "Foo"), (3, "Handler")), edge((5, "Handle"), (4, "Handle"))]);
    assert_eq!(implementers(&index, "Handler", "p/iface.go"), ["p/foo.go:Foo"]);

    // Never a call, in either direction or through any depth.
    let handler = def(&index, "p/iface.go", "Handler");
    let foo = def(&index, "p/foo.go", "Foo");
    let graph = index.symbol_graph("p/iface.go", &handler, GraphCaps::TRACE, |_| true);
    assert!(graph.callers.is_empty(), "{graph:?}");
    assert!(index.symbol_graph("p/foo.go", &foo, GraphCaps::TRACE, |_| true).callees.is_empty());
    assert!(index.transitive_callers("p/iface.go", &handler, 3, 10, |_| true).callers.is_empty());

    // A file the caller may not see is neither named nor told of.
    assert!(index.implementers("Handler", Some("p/iface.go"), |p| p != "p/foo.go").is_empty());
}
