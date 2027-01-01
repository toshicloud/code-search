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
fn a_trait_with_a_one_letter_name_holds_its_caller_check_open_like_any_other() {
    let base = "pub trait H {\n    fn ready(&self) -> bool {\n        true\n    }\n}\n";
    let user = "use crate::h::H;\npub struct Foo;\nimpl H for Foo {}\npub fn go(foo: &Foo) {\n    Foo::ready(foo);\n}\n";
    let index = indexed(&[("src/h.rs", base), ("src/foo.rs", user)]);
    assert_eq!(implementers(&index, "H", "src/h.rs"), ["src/foo.rs:Foo"]);
    let report = check(&index, "src/h.rs", "H::ready");
    assert!(!report.complete, "{report:?}");
}

#[test]
fn a_rust_supertrait_is_implemented_by_the_trait_that_names_it() {
    let parent = "pub trait Parent {\n    fn run(&self) {}\n}\npub trait Other<'a> {}\n";
    let user = "pub fn call(c: &dyn Child) {\n    Child::run(c);\n}\n";
    for child in [
        "pub trait Child: Parent {}\n",
        "pub trait Child: Parent + 'static + ?Sized {}\n",
        "pub trait Child: for<'a> Other<'a> + crate::parent::Parent {}\n",
        "pub trait Child where Self: Parent {}\n",
    ] {
        for make in [indexed, sealed] {
            let child = format!("use crate::parent::{{Other, Parent}};\n{child}{user}");
            let index = make(&[("src/parent.rs", parent), ("src/child.rs", &child)]);
            assert_eq!(implementers(&index, "Parent", "src/parent.rs"), ["src/child.rs:Child"], "{child}");
            let of_other = implementers(&index, "Other", "src/parent.rs");
            assert_eq!(of_other.len(), usize::from(child.contains("for<'a>")), "{child}");
            let report = check(&index, "src/parent.rs", "Parent::run");
            assert!(!report.complete, "{child}: {report:?}");
            for bogus in ["static", "'static", "Sized", "a", "'a"] {
                assert!(index.implementers(bogus, None, |_| true).is_empty(), "{bogus}: {child}");
            }
        }
    }
    // Another type's bound says nothing of the trait, and a method of its own by the same name is another method.
    let bound = "use crate::parent::Parent;\npub trait Child<T> where T: Parent {}\n";
    let index = indexed(&[("src/parent.rs", parent), ("src/child.rs", bound)]);
    assert_eq!(implementers(&index, "Parent", "src/parent.rs"), [""; 0]);
    let own = "use crate::parent::Parent;\npub trait Child: Parent {\n    fn run(&self) {}\n}\n";
    let index = indexed(&[("src/parent.rs", parent), ("src/child.rs", own)]);
    let method = def(&index, "src/child.rs", "Child::run");
    assert!(index.trait_dispatch("src/child.rs", &method, GraphCaps::TRACE, |_| true).is_empty());
}

#[test]
fn a_hierarchy_too_deep_to_walk_whole_proves_nothing() {
    let chain = |classes: usize| {
        let top = classes - 1;
        let mut text = "class C0 extends C1 { go() {} }\n".to_owned();
        text.extend((1..top).map(|i| format!("class C{i} extends C{} {{}}\n", i + 1)));
        text + &format!("class C{top} {{ go() {{}} }}\nfunction run() {{\n  C{top}.go();\n}}\n")
    };
    let text = chain(81);
    let index = indexed(&[("a.ts", &text)]);
    let above = |index: &CodeSearchIndex| {
        let names = index.graph_view(&Default::default()).supertype_names(None, "C0", &|_| true);
        (names.may_include("C1"), names.may_include("Unrelated"))
    };
    assert_eq!(above(&index), (true, true), "past the cap any type may be above it");
    let go = |index: &CodeSearchIndex| index.symbols_in("a.ts").iter().find(|s| s.name == "go").cloned().expect("C0's go");
    let checked = |index: &CodeSearchIndex| {
        let graph = index.symbol_graph("a.ts", &go(index), GraphCaps::TRACE, |_| true);
        index.caller_check("a.ts", &go(index), &graph, |_| true)
    };
    let report = checked(&index);
    assert!(!report.complete, "{report:?}");
    // One that is walked whole is told exactly.
    let index = indexed(&[("a.ts", &chain(64))]);
    assert_eq!(above(&index), (true, false));
    assert!(!checked(&index).complete, "C63 is above C0");
}

#[test]
fn a_supertype_of_too_many_declarations_is_looked_into_only_so_far_and_proves_nothing() {
    let seams = |bases: usize, body: &str| {
        let mut text = String::from("class Foo extends Base { go() {} }\n");
        text.extend((0..bases).map(|i| format!("function f{i}() {{ class Base {{ {body} }} }}\n")));
        let index = indexed(&[("a.ts", &text)]);
        let go = def(&index, "a.ts", "Foo::go");
        let open = index.graph_view(&Default::default()).seams(None, "a.ts", &go, &|_| true).is_open();
        (open, index.trait_dispatch("a.ts", &go, GraphCaps::TRACE, |_| true).len())
    };
    // With no `go` of their own, only the ones left unread leave it open.
    assert_eq!(seams(64, "stop() {}"), (false, 0));
    assert_eq!(seams(65, "stop() {}"), (true, 0));
    assert_eq!(seams(200, "go() {}"), (true, 64), "none past the cap is looked into");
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
    // A name too short or too common to guess a type from is still one where it is declared a supertype.
    for name in ["Base", "H", "Result"] {
        for (path, text) in cases {
            let text = text.replace("Base", name);
            for make in [indexed, sealed] {
                let index = make(&[(path, &text)]);
                assert_eq!(implementers(&index, name, path), [format!("{path}:Foo")], "{text}");
            }
        }
    }
    let generic = indexed(&[("a.rs", "trait H {}\ntrait T {}\nstruct Foo<T>(T);\nimpl<T> H for Foo<T> {}\n")]);
    assert_eq!(implementers(&generic, "H", "a.rs"), ["a.rs:Foo"]);
    assert_eq!(implementers(&generic, "T", "a.rs"), [""; 0], "a type parameter is no supertype");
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
    assert!(seams.iter().all(|s| s.via_paths.is_empty()), "one file holds them all: {seams:?}");

    // Across files, each on the way is told of, and the shortest way is the one taken.
    let base = "export interface Base { go(): void }\n";
    let mid = "import { Base } from './base';\nexport class Mid implements Base { stop() {} }\n";
    let low = "import { Mid } from './mid';\nexport class Low extends Mid {}\n";
    let foo = "import { Low } from './low';\nexport class Foo extends Low { go() {} }\n";
    let index = indexed(&[("base.ts", base), ("mid.ts", mid), ("low.ts", low), ("foo.ts", foo)]);
    let seams = |allow: fn(&str) -> bool| index.trait_dispatch("foo.ts", &def(&index, "foo.ts", "Foo::go"), GraphCaps::TRACE, allow);
    let found = seams(|_| true);
    let [seam] = found.as_slice() else { panic!("{found:?}") };
    assert_eq!((seam.path.as_str(), seam.via_paths.as_slice()), ("base.ts", &["low.ts".to_owned(), "mid.ts".to_owned()][..]));
    assert!(seams(|p| p != "mid.ts").is_empty());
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
