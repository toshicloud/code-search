//! Additional language coverage for AST search, graph edges and automatic outlines.

use toshi_code_search::engine::{CodeSearchIndex, GraphCaps, SymbolKind as K, analyze_file};
use toshi_code_search_outline::{OUTLINE_MAX_BYTES, PREVIEW_LINES, lines_iter, render_with};
use toshi_code_search_workspace::render_ast_outline;

fn render(path: &str, text: &str, total_lines: usize, total_bytes: usize) -> Option<String> {
    render_with(path, text, total_lines, total_bytes, |max_bytes| {
        render_ast_outline(path, text, max_bytes)
    })
}

fn outline(path: &str, src: &str) -> String {
    let long = format!("{src}\n{}", "\n".repeat(405));
    render(path, &long, lines_iter(&long).count(), long.len()).expect("ast outline")
}

fn check(path: &str, src: &str, import: &str, peer: &str, range: (usize, usize)) {
    let file = analyze_file(path, src);
    let at = |name: &str| {
        file.symbols
            .iter()
            .position(|s| s.def.name == name)
            .unwrap_or_else(|| panic!("{path}: missing {name} in {file:?}"))
    };
    let bridge = &file.symbols[at("bridge")];
    assert_eq!(
        bridge.container.as_deref(),
        Some("Runner"),
        "{path}: {file:?}"
    );
    assert_eq!(bridge.def.kind, K::Function);
    assert_eq!((bridge.def.start_line, bridge.def.end_line), range);
    assert!(
        file.imports
            .iter()
            .any(|i| i.module_path == import && i.local_name == "Toolkit"),
        "{path}: {file:?}"
    );
    assert!(
        file.refs
            .iter()
            .any(|r| r.target_name == "Base" && !r.is_call),
        "{path}: {file:?}"
    );
    for (target, receiver) in [("sink", None), ("send", Some(peer)), ("log", Some("Tools"))] {
        assert!(
            file.refs.iter().any(|r| r.target_name == target
                && r.is_call
                && r.receiver.as_deref() == receiver
                && r.enclosing_symbol == Some(at("bridge"))),
            "{path}: missing {target}: {file:?}"
        );
    }
    for fake in ["CommentGhost", "commentCall", "StringGhost", "stringCall"] {
        assert!(
            file.symbols.iter().all(|s| s.def.name != fake),
            "{path}: {file:?}"
        );
        assert!(
            file.refs.iter().all(|r| r.target_name != fake),
            "{path}: {file:?}"
        );
    }

    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file(path, src));
    let graph = idx.symbol_graph(path, &bridge.def, GraphCaps::TRACE, |_| true);
    assert!(
        graph
            .callers
            .iter()
            .any(|e| e.symbol.as_deref() == Some("launch")),
        "{path}: {graph:?}"
    );
    assert!(
        graph
            .callees
            .iter()
            .any(|e| e.symbol.as_deref() == Some("sink")),
        "{path}: {graph:?}"
    );
    let rendered = outline(path, src);
    assert!(rendered.starts_with("[outline of "), "{path}: {rendered}");
    let lines = format!("[L{}-{}]", range.0, range.1);
    assert!(
        rendered
            .lines()
            .any(|l| l.contains("bridge") && l.ends_with(&lines)),
        "{path}: {rendered}"
    );
}

#[test]
fn cpp_analysis_graph_outline_and_prototypes() {
    check(
        "runner.cpp",
        r#"#include "lib/Toolkit.hpp"
class Runner : public Base {
public:
    void sink() {}
    void bridge() {
        sink(); peer.send(); Tools::log(); ptr->invoke();
        // class CommentGhost {}; commentCall();
        auto s = R"(class StringGhost {}; stringCall();)";
    }
    void launch() { bridge(); }
};
"#,
        "lib/Toolkit.hpp",
        "peer",
        (5, 9),
    );
    for ext in ["hh", "hpp", "hxx"] {
        let header = analyze_file(
            &format!("lib.{ext}"),
            "namespace Lib { void start(); struct A { void go(); }; }",
        );
        assert!(
            header
                .symbols
                .iter()
                .any(|s| s.def.name == "start" && s.container.as_deref() == Some("Lib"))
        );
        assert!(
            header
                .symbols
                .iter()
                .any(|s| s.def.name == "go" && s.container.as_deref() == Some("A"))
        );
    }
    let file = analyze_file("lib.cc", "void A::go() { ptr->invoke(); this->step(); }");
    assert_eq!(file.symbols[0].container.as_deref(), Some("A"));
    assert!(
        file.refs
            .iter()
            .any(|r| r.target_name == "step" && r.receiver.as_deref() == Some("A"))
    );
    assert!(
        file.refs
            .iter()
            .any(|r| r.target_name == "invoke" && r.receiver.as_deref() == Some("ptr"))
    );
}

#[test]
fn csharp_analysis_graph_outline_and_namespace() {
    check(
        "Runner.cs",
        r#"using Lib.Toolkit;
namespace App;
class Runner : Base {
    void sink() {}
    void bridge() {
        sink(); peer.send(); Tools.log(); var x = new Gadget();
        // class CommentGhost {} commentCall();
        var s = $"class StringGhost {{}} {stringCall()}";
    }
    void launch() { bridge(); }
}
"#,
        "Lib.Toolkit",
        "peer",
        (5, 9),
    );
    let file = analyze_file(
        "App.cs",
        "namespace App; record Item { Gadget Make() => new Gadget(); }",
    );
    assert_eq!(file.symbols[1].container.as_deref(), Some("App"));
    assert!(
        file.refs
            .iter()
            .any(|r| r.target_name == "Gadget" && r.is_call)
    );
    assert_eq!(
        file.refs
            .iter()
            .filter(|r| r.target_name == "Gadget" && !r.is_call)
            .count(),
        1
    );
}

#[test]
fn php_analysis_graph_outline_and_includes() {
    check(
        "runner.php",
        r#"<?php
use Lib\Toolkit;
function sink() {}
class Runner extends Base {
    function bridge() {
        sink(); $peer?->send(); Tools::log(); $this->more();
        // class CommentGhost {} commentCall();
        $s = "class StringGhost {} stringCall();";
    }
    function launch() { $this->bridge(); }
}
"#,
        r"Lib\Toolkit",
        "$peer",
        (5, 9),
    );
    let file = analyze_file(
        "app.php",
        r#"<?php
use Lib\{One, Two as Other};
include 'a.php'; include_once "b.php"; require('c.php'); require_once "d.php";
function build(): Item { return new Item(); }
"#,
    );
    let names: Vec<_> = file.imports.iter().map(|i| i.local_name.as_str()).collect();
    assert_eq!(names, ["One", "Other", "a", "b", "c", "d"], "{file:?}");
    assert!(
        file.refs
            .iter()
            .any(|r| r.target_name == "Item" && r.is_call)
    );
    assert!(
        file.refs
            .iter()
            .any(|r| r.target_name == "Item" && !r.is_call)
    );
}

#[test]
fn ruby_analysis_graph_outline_and_constants() {
    check(
        "runner.rb",
        r#"require_relative 'lib/Toolkit'
module App
  class Runner < Base
    def sink; end
    def bridge
      sink(); peer.send(); Tools.log()
      # class CommentGhost; end; commentCall()
      s = "class StringGhost; end; #{stringCall()}"
    end
    def self.launch; bridge(); end
  end
end
"#,
        "lib/Toolkit",
        "peer",
        (5, 9),
    );
    let shell = analyze_file("shell.rb", "`echo #{ghost()}`");
    assert!(
        shell.refs.iter().all(|r| r.target_name != "ghost"),
        "{shell:?}"
    );
    let file = analyze_file("app.rb", "require 'json'\nApp::Builder.run()\n");
    assert_eq!(file.imports[0].module_path, "json");
    assert!(
        file.refs.iter().any(|r| r.target_name == "Builder"
            && r.receiver.as_deref() == Some("App")
            && !r.is_call)
    );
}

#[test]
fn kotlin_analysis_graph_outline_and_modifiers() {
    check(
        "Runner.kt",
        r#"import lib.Toolkit
class Runner : Base() {
    fun sink() {}
    fun bridge() {
        sink(); peer.send(); Tools.log()
        // class CommentGhost {} commentCall()
        val s = "class StringGhost {} ${stringCall()}"
    }
    fun launch() { bridge() }
}
"#,
        "lib.Toolkit",
        "peer",
        (4, 8),
    );
    kinds(
        "Shapes.kt",
        "interface Shape\npublic enum class Color { RED }\nobject Hub {\n val key = 1\n}\ntypealias Id = String\nval top = 2\n",
        &[
            ("Shape", K::Interface),
            ("Color", K::Enum),
            ("Hub", K::Class),
            ("key", K::Const),
            ("Id", K::Type),
            ("top", K::Const),
        ],
    );
}

#[test]
fn swift_analysis_graph_outline_and_declaration_kinds() {
    check(
        "Runner.swift",
        r#"import Toolkit
class Runner: Base {
    func sink() {}
    func bridge() {
        sink(); peer.send(); Tools.log()
        // class CommentGhost {} commentCall()
        let s = "class StringGhost {} \(stringCall())"
    }
    func launch() { bridge() }
}
"#,
        "Toolkit",
        "peer",
        (4, 8),
    );
    kinds(
        "Shapes.swift",
        "protocol Shape { func draw() }\nstruct Point { init() {} }\nenum Color { case red }\nextension Point {}\nactor Hub {}\ntypealias Id = String\n",
        &[
            ("Shape", K::Interface),
            ("draw", K::Function),
            ("Point", K::Struct),
            ("init", K::Function),
            ("Color", K::Enum),
            ("Point", K::Impl),
            ("Hub", K::Class),
            ("Id", K::Type),
        ],
    );
}

fn kinds(path: &str, src: &str, expected: &[(&str, K)]) {
    let file = analyze_file(path, src);
    let got: Vec<_> = file
        .symbols
        .iter()
        .map(|s| (s.def.name.as_str(), s.def.kind))
        .collect();
    assert_eq!(got, expected, "{path}");
}

#[test]
fn long_utf8_lines_and_excess_symbols_leave_the_footer_intact() {
    let mut text = format!("//{}\n", "界".repeat(300)).repeat(PREVIEW_LINES);
    for i in 0..300 {
        text.push_str(&format!("fn function_{i}() {{}}\n"));
    }
    let outline = render("a.rs", &text, 325, text.len()).expect("Rust symbols");
    assert!(outline.len() <= OUTLINE_MAX_BYTES);
    assert!(outline.contains("fn function_0() {} [L26-26]"));
    assert!(outline.contains(" more symbols)\n[truncated;"));
    assert!(outline.ends_with("(showing outline of 325 lines)]"));
}

#[test]
fn function_signatures_include_source_ranges() {
    for (path, source) in [
        ("example.rs", "fn sample() {}"),
        ("example.ts", "function sample() {}"),
        ("example.py", "def sample(): pass"),
        ("example.go", "func sample() {}"),
        ("Example.java", "class Example { void sample() {} }"),
    ] {
        let rendered = outline(path, source);
        assert!(
            rendered
                .lines()
                .any(|line| line.contains("sample") && line.ends_with("[L1-1]")),
            "{path}: {rendered}"
        );
    }
}
