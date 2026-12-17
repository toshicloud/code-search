//! Additional language coverage for AST search and graph edges.

use super::super::{AstLang, CodeSearchIndex, SymbolKind as K, analyze_file, is_test_path};

#[test]
fn extensions_names_and_test_paths() {
    use AstLang::*;
    for (lang, name, extensions, tests) in [
        (
            Cpp,
            "cpp",
            "cc cpp cxx hpp hxx hh",
            "a_test.cpp a_test.cc a_test.cxx a_tests.cpp a_tests.cc tests/a.cc test/a.hpp",
        ),
        (CSharp, "csharp", "cs", "ATest.cs ATests.cs Tests/A.cs tests/A.cs"),
        (Php, "php", "php", "ATest.php ATests.php tests/A.php"),
        (Ruby, "ruby", "rb", "a_spec.rb a_test.rb spec/item.rb test/a.rb"),
        (Kotlin, "kotlin", "kt kts", "ATest.kt ATests.kt test/A.kt tests/A.kts"),
        (
            Swift,
            "swift",
            "swift",
            "ATest.swift ATests.swift Tests/A.swift tests/A.swift",
        ),
        (C, "c", "c h", "a_test.c"),
    ] {
        assert_eq!(lang.as_str(), name);
        for ext in extensions.split_whitespace() {
            let path = format!("src/Contest.{ext}");
            assert_eq!(AstLang::from_path(&path), Some(lang));
            assert_eq!(AstLang::from_path(&path.to_uppercase()), Some(lang));
            assert!(!is_test_path(lang, &path));
        }
        for path in tests.split_whitespace() {
            assert!(is_test_path(lang, path), "{path}");
        }
    }
}

#[test]
fn qualified_namespaces_scope_handlers_by_the_last_segment() {
    for (path, src, namespace, query) in [
        (
            "App.php",
            r"<?php namespace App\Services; class Handler {}",
            "Services",
            "App.Services.Handler",
        ),
        (
            "App.php",
            r"<?php namespace App\Services { class Handler {} }",
            "Services",
            "App.Services.Handler",
        ),
        (
            "App.cs",
            "namespace Acme.Tools; class Handler {}",
            "Tools",
            "Acme.Tools.Handler",
        ),
        (
            "App.cs",
            "namespace Acme.Tools { class Handler {} }",
            "Tools",
            "Acme.Tools.Handler",
        ),
        ("app.cpp", "namespace a::b { class Handler {}; }", "b", "a::b::Handler"),
    ] {
        let file = analyze_file(path, src);
        assert!(
            file.symbols
                .iter()
                .any(|s| s.def.kind == K::Module && s.def.name == namespace),
            "{src}: {file:?}"
        );
        assert!(
            file.symbols
                .iter()
                .any(|s| s.def.name == "Handler" && s.container.as_deref() == Some(namespace)),
            "{src}: {file:?}"
        );
        let mut idx = CodeSearchIndex::new();
        assert!(idx.upsert_file(path, src));
        assert_eq!(idx.find_defs(query, |_| true).len(), 1, "{query}");
    }
    let file = analyze_file(
        "App.php",
        "<?php namespace First; class A {} namespace Second; class B {}",
    );
    let scopes: Vec<_> = file.symbols.iter().map(|s| s.container.as_deref()).collect();
    assert_eq!(scopes, [None, Some("First"), None, Some("Second")]);
}

#[test]
fn swift_generic_constructor_has_call_and_type_refs() {
    let file = analyze_file("App.swift", "let box = Box<Int>()");
    assert!(
        file.refs.iter().any(|r| r.target_name == "Box" && r.is_call),
        "{file:?}"
    );
    assert!(file.refs.iter().any(|r| r.target_name == "Box" && !r.is_call));
    assert!(!file.refs.iter().any(|r| r.target_name == "Int" && r.is_call));
}
