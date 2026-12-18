use super::*;

#[test]
fn tokenize_camel_pascal_acronyms_snake_kebab_and_paths() {
    assert_eq!(
        tokenize_code("parseUserId"),
        vec!["parseuserid", "parse", "user", "id"]
    );
    assert_eq!(
        tokenize_code("PascalCase"),
        vec!["pascalcase", "pascal", "case"]
    );
    assert_eq!(
        tokenize_code("HTMLParser"),
        vec!["htmlparser", "html", "parser"]
    );
    assert_eq!(
        tokenize_code("getHTTPUrl"),
        vec!["gethttpurl", "get", "http", "url"]
    );
    assert_eq!(
        tokenize_code("parse_user_id"),
        vec!["parseuserid", "parse", "user", "id"]
    );
    assert_eq!(
        tokenize_code("kebab-case-name"),
        vec!["kebabcasename", "kebab", "case", "name"]
    );
    assert_eq!(
        tokenize_code("std::collections::HashMap"),
        vec!["std", "collections", "hashmap", "hash", "map"]
    );
    assert_eq!(
        tokenize_code("agent/libs/match/src/code_search.rs"),
        vec![
            "agent",
            "libs",
            "match",
            "src",
            "codesearch",
            "code",
            "search",
            "rs"
        ]
    );
}

#[test]
fn tokenize_bounds_oversized_blobs() {
    let blob = "a".repeat(512);
    let input = format!("ok_name {blob} after");
    let toks = tokenize_code(&input);
    assert_eq!(toks, vec!["okname", "ok", "name", "after"]);
}

#[test]
fn extract_rust_symbols() {
    let src = r#"
// pub fn commented_out() {}
pub mod submod;

pub const MAX_ITEMS: usize = 64;
pub static COUNTER: u32 = 0;
pub type Score = f64;

pub struct IndexEngine<T> {
    inner: T,
}

pub enum State {
    Ready,
    Closed,
}

pub trait Searchable {
    fn query(&self, text: &str) -> usize;
}

impl<T> Searchable for IndexEngine<T> {
    pub(crate) async unsafe fn query(&self, text: &str) -> usize {
        text.len()
    }
}

macro_rules! define_rule {
    () => {};
}
"#;
    let syms = extract_symbols("src/engine.rs", src);
    let summary: Vec<(&str, SymbolKind)> = syms.iter().map(|s| (s.name.as_str(), s.kind)).collect();
    assert_eq!(
        summary,
        vec![
            ("submod", SymbolKind::Module),
            ("MAX_ITEMS", SymbolKind::Const),
            ("COUNTER", SymbolKind::Const),
            ("Score", SymbolKind::Type),
            ("IndexEngine", SymbolKind::Struct),
            ("State", SymbolKind::Enum),
            ("Ready", SymbolKind::Variant),
            ("Closed", SymbolKind::Variant),
            ("Searchable", SymbolKind::Trait),
            ("query", SymbolKind::Function),
            ("IndexEngine", SymbolKind::Impl),
            ("query", SymbolKind::Function),
            ("define_rule", SymbolKind::Function),
        ]
    );

    let struct_sym = syms
        .iter()
        .find(|s| s.kind == SymbolKind::Struct && s.name == "IndexEngine")
        .unwrap();
    assert!(struct_sym.start_line < struct_sym.end_line);
    let impl_sym = syms
        .iter()
        .find(|s| s.kind == SymbolKind::Impl && s.name == "IndexEngine")
        .unwrap();
    assert!(impl_sym.start_line < impl_sym.end_line);
}

#[test]
fn extract_typescript_and_js_symbols() {
    let src = r#"
export interface SearchOptions {
    limit: number;
}

export type ScoreMap = Record<string, number>;

export const enum Mode {
    Fast,
    Full,
}

export class CodeIndexer {
    private count = 0;
}

export default async function runSearch(q: string) {
    return q.length;
}

export const formatHit = (path: string) => {
    return path;
};

const helperFn = async function(x: number) {
    return x + 1;
};

const NOT_A_FN = 42;
"#;
    let syms = extract_symbols("web/search.ts", src);
    let summary: Vec<(&str, SymbolKind)> = syms.iter().map(|s| (s.name.as_str(), s.kind)).collect();
    assert_eq!(
        summary,
        vec![
            ("SearchOptions", SymbolKind::Interface),
            ("ScoreMap", SymbolKind::Type),
            ("Mode", SymbolKind::Enum),
            ("Fast", SymbolKind::Variant),
            ("Full", SymbolKind::Variant),
            ("CodeIndexer", SymbolKind::Class),
            ("runSearch", SymbolKind::Function),
            ("formatHit", SymbolKind::Function),
            ("helperFn", SymbolKind::Function),
        ]
    );
    for sym in &syms {
        assert!(sym.start_line >= 1 && sym.end_line >= sym.start_line);
    }
}

#[test]
fn extract_python_symbols_with_indent_ranges() {
    let src = "\
# def ignored():
class Searcher:
    \"\"\"
    def also_ignored():
    \"\"\"
    def index(self, text):
        return len(text)

    async def query(self, q):
        return q

def top_level():
    return 1
";
    let syms = extract_symbols("pkg/search.py", src);
    assert_eq!(
        syms,
        vec![
            SymbolDef {
                name: "Searcher".to_string(),
                kind: SymbolKind::Class,
                start_line: 2,
                end_line: 10,
            },
            SymbolDef {
                name: "index".to_string(),
                kind: SymbolKind::Function,
                start_line: 6,
                end_line: 7,
            },
            SymbolDef {
                name: "query".to_string(),
                kind: SymbolKind::Function,
                start_line: 9,
                end_line: 10,
            },
            SymbolDef {
                name: "top_level".to_string(),
                kind: SymbolKind::Function,
                start_line: 12,
                end_line: 13,
            },
        ]
    );
}

#[test]
fn extract_go_symbols() {
    let src = r#"
package search

type Index struct {
    size int
}

type Runner interface {
    Run() error
}

type DocID uint64

func NewIndex() *Index {
    return &Index{}
}

func (idx *Index) Add(id DocID) {
    idx.size++
}
"#;
    let syms = extract_symbols("pkg/search.go", src);
    let summary: Vec<(&str, SymbolKind)> = syms.iter().map(|s| (s.name.as_str(), s.kind)).collect();
    assert_eq!(
        summary,
        vec![
            ("Index", SymbolKind::Struct),
            ("Runner", SymbolKind::Interface),
            ("DocID", SymbolKind::Type),
            ("NewIndex", SymbolKind::Function),
            ("Add", SymbolKind::Function),
        ]
    );
}

#[test]
fn extract_protobuf_symbols() {
    let src = r#"
syntax = "proto3";

enum Status {
    STATUS_UNSPECIFIED = 0;
}

message SearchRequest {
    string query = 1;
}

service CodeSearch {
    rpc Query(SearchRequest) returns (SearchResponse);
}
"#;
    let syms = extract_symbols("proto/search.proto", src);
    let summary: Vec<(&str, SymbolKind)> = syms.iter().map(|s| (s.name.as_str(), s.kind)).collect();
    assert_eq!(
        summary,
        vec![
            ("Status", SymbolKind::Enum),
            ("SearchRequest", SymbolKind::Message),
            ("CodeSearch", SymbolKind::Service),
            ("Query", SymbolKind::Rpc),
        ]
    );
}

#[test]
fn symbol_definition_strictly_outranks_noisy_comments_and_callsites() {
    let mut idx = CodeSearchIndex::new();

    idx.upsert_file(
        "src/def.rs",
        "pub fn compute_bm25_score(tf: f64, df: f64) -> f64 {\n    tf / (df + 1.0)\n}\n",
    );

    idx.upsert_file(
        "src/noisy.rs",
        "// compute_bm25_score is called below\n\
             // compute_bm25_score handles ranking\n\
             // compute_bm25_score again\n\
             fn caller() {\n\
                 let _ = compute_bm25_score(1.0, 2.0);\n\
                 let _ = compute_bm25_score(2.0, 3.0);\n\
                 let _ = compute_bm25_score(3.0, 4.0);\n\
                 let _ = compute_bm25_score(4.0, 5.0);\n\
             }\n",
    );

    let hits = idx.search("compute_bm25_score", 5);
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].path, "src/def.rs");
    assert!(hits[0].score > hits[1].score);
    assert_eq!(hits[0].matched_symbols.len(), 1);
    assert_eq!(hits[0].matched_symbols[0].name, "compute_bm25_score");
    assert!(hits[0].snippet.contains("L1: pub fn compute_bm25_score"));
}

#[test]
fn identifier_style_queries_match_cleanly() {
    let mut idx = CodeSearchIndex::new();
    idx.upsert_file(
        "src/html_parser.rs",
        "pub struct HTMLParser;\nimpl HTMLParser {\n    pub fn getHTTPUrl(&self) {}\n}\n",
    );
    idx.upsert_file(
        "src/user.ts",
        "export function parseUserId(raw: string) { return raw; }\n",
    );

    let hits = idx.search("html parser", 5);
    assert_eq!(hits[0].path, "src/html_parser.rs");

    let hits = idx.search("get_http_url", 5);
    assert_eq!(hits[0].path, "src/html_parser.rs");

    let hits = idx.search("parse-user-id", 5);
    assert_eq!(hits[0].path, "src/user.ts");

    let hits = idx.search("src::html_parser::HTMLParser", 5);
    assert_eq!(hits[0].path, "src/html_parser.rs");
}

#[test]
fn incremental_upsert_and_remove_leave_no_ghost_hits() {
    let mut idx = CodeSearchIndex::new();
    assert!(idx.is_empty());
    assert_eq!(idx.len(), 0);

    assert!(idx.upsert_file("src/a.rs", "pub fn alpha_one() {}\n"));
    assert!(idx.upsert_file("src/b.rs", "pub fn beta_two() {}\n"));
    assert_eq!(idx.len(), 2);
    assert_eq!(idx.symbols_in("src/a.rs").len(), 1);

    // Overwrite src/a.rs with gamma_three; alpha_one must vanish completely.
    assert!(idx.upsert_file("src/a.rs", "pub fn gamma_three() {}\n"));
    assert_eq!(idx.len(), 2);
    assert!(idx.search("alpha_one", 5).is_empty());
    let gamma_hits = idx.search("gamma_three", 5);
    assert_eq!(gamma_hits.len(), 1);
    assert_eq!(gamma_hits[0].path, "src/a.rs");
    assert_eq!(idx.symbols_in("src/a.rs")[0].name, "gamma_three");

    // Remove src/b.rs; beta_two must vanish completely.
    assert!(idx.remove_file("src/b.rs"));
    assert!(!idx.remove_file("src/b.rs"));
    assert_eq!(idx.len(), 1);
    assert!(idx.search("beta_two", 5).is_empty());
    assert!(idx.symbols_in("src/b.rs").is_empty());
}

#[test]
fn deterministic_tie_breaking_by_path() {
    let mut idx = CodeSearchIndex::new();
    idx.upsert_file("z.rs", "pub fn twin_symbol() {}\n");
    idx.upsert_file("a.rs", "pub fn twin_symbol() {}\n");
    idx.upsert_file("m.rs", "pub fn twin_symbol() {}\n");

    let hits = idx.search("twin_symbol", 10);
    let paths: Vec<&str> = hits.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(paths, vec!["a.rs", "m.rs", "z.rs"]);
}

#[test]
fn handles_binary_oversized_huge_line_malformed_utf8_and_empty_queries() {
    let mut idx = CodeSearchIndex::with_config(CodeSearchConfig {
        max_file_bytes: 512,
        max_line_bytes: 32,
        max_snippet_bytes: 64,
        ..CodeSearchConfig::default()
    });

    // Binary (NUL byte) rejected.
    assert!(!idx.upsert_file("bin.rs", "pub fn bad() {}\0binary"));
    assert_eq!(idx.len(), 0);

    // Oversized (> 512 bytes) rejected.
    let huge = "a".repeat(600);
    assert!(!idx.upsert_file("huge.rs", &huge));
    assert_eq!(idx.len(), 0);

    // Multi-byte UTF-8 + long single line + malformed unclosed braces.
    let tricky = format!(
        "pub fn café_handler() {{ let s = \"{}\"; // unclosed",
        "🦀".repeat(40)
    );
    assert!(idx.upsert_file("utf8.rs", &tricky));
    assert_eq!(idx.len(), 1);

    let hits = idx.search("café", 5);
    assert_eq!(hits.len(), 1);
    assert!(hits[0].snippet.len() <= 64);
    assert!(hits[0].snippet.starts_with("L1: "));

    // Empty and punctuation-only queries return empty without panicking.
    assert!(idx.search("", 5).is_empty());
    assert!(idx.search("   ::: --- () {} ", 5).is_empty());
    assert!(idx.search("café", 0).is_empty());

    // Overwriting an existing file with binary removes the prior entry cleanly.
    assert!(!idx.upsert_file("utf8.rs", "bad\0data"));
    assert_eq!(idx.len(), 0);
    assert!(idx.search("café", 5).is_empty());
}

#[test]
fn file_content_tracks_upsert_update_remove_and_missing() {
    let mut idx = CodeSearchIndex::new();
    assert_eq!(idx.file_content("src/a.rs"), None);

    let v1 = "pub fn alpha_one() {}\n";
    assert!(idx.upsert_file("src/a.rs", v1));
    assert_eq!(idx.file_content("src/a.rs").as_deref(), Some(v1));
    assert_eq!(idx.file_content("src/missing.rs"), None);

    let v2 = "pub fn gamma_three() {}\n";
    assert!(idx.upsert_file("src/a.rs", v2));
    assert_eq!(idx.file_content("src/a.rs").as_deref(), Some(v2));

    assert!(idx.remove_file("src/a.rs"));
    assert_eq!(idx.file_content("src/a.rs"), None);
}

#[test]
fn comment_and_string_stripping_fast_path_matches_slow_path() {
    // No comment, quote or block comment: the line comes back untouched and borrowed.
    let mut in_block = false;
    let plain = strip_comments_and_strings("pub fn plain(a: u32) -> u32 { a + 1 }", &mut in_block);
    assert!(matches!(plain, std::borrow::Cow::Borrowed(_)));
    assert_eq!(plain, "pub fn plain(a: u32) -> u32 { a + 1 }");
    assert!(!in_block);

    // Comment, string and char literal lines take the owned path and drop the interiors.
    for line in [
        "let s = \"fn hidden() {}\"; // fn also_hidden() {}",
        "let c = '{'; let t = `fn tmpl`;",
        "fn real() { /* fn hidden() {} */ }",
    ] {
        let mut fast = false;
        let mut slow = false;
        let got = strip_comments_and_strings(line, &mut fast);
        let want = strip_comments_and_strings_owned(line, &mut slow);
        assert_eq!(got, want.as_str(), "line: {line}");
        assert_eq!(fast, slow, "line: {line}");
        assert!(!got.contains("hidden"), "line: {line}");
    }

    // A block comment in progress disables the fast path even for a line with no markers.
    let mut in_block = true;
    let out = strip_comments_and_strings("fn hidden_in_block() {}", &mut in_block);
    assert!(!out.contains("hidden_in_block"));
    assert!(in_block);
}

#[test]
fn for_each_token_matches_tokenize_code_for_unicode_and_mixed_input() {
    let text = "parseUserId ÉcoleNormale HTTPServer_v2 a-b_cD 日本語Name 🦀crab";
    let mut streamed = Vec::new();
    for_each_token(text, &mut |t| streamed.push(t.to_owned()));
    let expected = [
        "parseuserid", "parse", "user", "id", "écolenormale", "école", "normale", "httpserverv2", "http", "server",
        "v2", "abcd", "a", "b", "c", "d", "日本語name", "crab",
    ];
    assert_eq!(streamed, expected);
    assert_eq!(tokenize_code(text), expected);
}

// --- Tree-sitter AST extraction (code_search graph, stage 1) ---

use super::ast::{AstFileAnalysis, AstLang, RefSite, analyze_file};

type SymRow<'a> = (&'a str, SymbolKind, usize, usize, Option<&'a str>, bool);

fn sym_rows(a: &AstFileAnalysis) -> Vec<SymRow<'_>> {
    a.symbols
        .iter()
        .map(|s| {
            let d = &s.def;
            (d.name.as_str(), d.kind, d.start_line, d.end_line, s.container.as_deref(), s.is_test)
        })
        .collect()
}

fn import_rows(a: &AstFileAnalysis) -> Vec<(&str, &str, &str)> {
    a.imports
        .iter()
        .map(|i| (i.local_name.as_str(), i.imported_name.as_str(), i.module_path.as_str()))
        .collect()
}

fn refs_to<'a>(a: &'a AstFileAnalysis, target: &str) -> Vec<&'a RefSite> {
    a.refs.iter().filter(|r| r.target_name == target).collect()
}

/// The one reference to `target` as (receiver, enclosing symbol, line, is_call, is_in_test).
fn one_ref<'a>(a: &'a AstFileAnalysis, target: &str) -> (Option<&'a str>, Option<usize>, usize, bool, bool) {
    let hits = refs_to(a, target);
    assert_eq!(hits.len(), 1, "refs to {target}: {hits:?}");
    let r = hits[0];
    (r.receiver.as_deref(), r.enclosing_symbol, r.line, r.is_call, r.is_in_test)
}

#[test]
fn every_tree_sitter_grammar_loads_against_the_pinned_runtime() {
    assert_eq!(AstLang::ALL.len(), 14);
    for lang in AstLang::ALL {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&lang.grammar())
            .unwrap_or_else(|e| panic!("{lang:?} grammar: {e}"));
        assert!(parser.parse("x", None).is_some(), "{lang:?} parses");
    }
    for (path, lang) in [
        ("a.rs", AstLang::Rust),
        ("a.ts", AstLang::TypeScript),
        ("a.tsx", AstLang::Tsx),
        ("a.mjs", AstLang::JavaScript),
        ("a.pyi", AstLang::Python),
        ("a.go", AstLang::Go),
        ("a.h", AstLang::C),
        ("A.java", AstLang::Java),
    ] {
        assert_eq!(AstLang::from_path(path), Some(lang), "{path}");
    }
    assert_eq!(AstLang::from_path("a.proto"), None);
}

#[test]
fn ast_analysis_is_empty_for_unknown_empty_or_binary_and_survives_malformed_input() {
    assert!(analyze_file("notes.txt", "fn main() {}").symbols.is_empty());
    assert!(analyze_file("a.rs", "").symbols.is_empty());
    assert!(analyze_file("a.rs", "fn a() {}\0").symbols.is_empty());
    for (path, src) in [
        ("a.rs", "fn (( impl { struct"),
        ("a.ts", "class { import from ;; =>"),
        ("a.py", "def (:\n  class"),
        ("a.go", "func ( { type"),
        ("a.c", "int ( { struct"),
        ("A.java", "class { void ("),
    ] {
        let _ = analyze_file(path, src);
    }
}

#[test]
fn ast_rust_symbols_imports_and_refs() {
    let src = r#"use crate::engine::{Index as Idx, tokenize};
use std::collections::HashMap;

pub struct Parser;

impl Parser {
    pub fn parse(&self) -> Idx {
        // helper() in a comment
        let s = "helper()";
        self.prepare();
        let idx = Idx::new();
        tokenize(s);
        idx
    }

    fn prepare(&self) {}
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses() {
        let p = Parser {};
        assert_eq!(p.parse().len(), 0);
    }
}
"#;
    let a = analyze_file("src/parser.rs", src);
    assert_eq!(
        sym_rows(&a),
        vec![
            ("Parser", SymbolKind::Struct, 4, 4, None, false),
            ("Parser", SymbolKind::Impl, 6, 17, None, false),
            ("parse", SymbolKind::Function, 7, 14, Some("Parser"), false),
            ("prepare", SymbolKind::Function, 16, 16, Some("Parser"), false),
            ("tests", SymbolKind::Module, 20, 26, None, true),
            ("parses", SymbolKind::Function, 22, 25, None, true),
        ]
    );
    assert_eq!(
        import_rows(&a),
        vec![
            ("Idx", "Index", "crate::engine"),
            ("tokenize", "tokenize", "crate::engine"),
            ("HashMap", "HashMap", "std::collections"),
        ]
    );
    assert!(refs_to(&a, "helper").is_empty(), "comments and strings are no refs");
    assert_eq!(one_ref(&a, "prepare"), (Some("Parser"), Some(2), 10, true, false));
    assert_eq!(one_ref(&a, "new"), (Some("Idx"), Some(2), 11, true, false));
    assert_eq!(one_ref(&a, "tokenize"), (None, Some(2), 12, true, false));
    let idx_type = refs_to(&a, "Idx");
    assert!(idx_type.iter().any(|r| r.line == 7 && !r.is_call && r.enclosing_symbol == Some(2)));
    // `Parser {}` instantiates, and the call inside `assert_eq!` is still read from its token tree.
    let made = refs_to(&a, "Parser");
    assert!(made.iter().any(|r| r.line == 23 && r.is_call && r.is_in_test && r.enclosing_symbol == Some(5)));
    assert_eq!(one_ref(&a, "parse"), (Some("p"), Some(5), 24, true, true));
}

#[test]
fn ast_typescript_symbols_imports_and_refs() {
    let src = r#"import Default, { helper as h, other } from './util';
import * as ns from '../ns';

export class Service extends Base implements Runner {
    run(): Result {
        // h() in a comment
        const s = "h()";
        const t = `${h()}`;
        this.prepare();
        const w = new Widget();
        return ns.compute(h(s));
    }
    prepare() {}
}

describe('Service', () => {
    it('runs', () => {
        new Service().run();
    });
});
"#;
    let a = analyze_file("src/service.ts", src);
    assert_eq!(
        sym_rows(&a),
        vec![
            ("Service", SymbolKind::Class, 4, 14, None, false),
            ("run", SymbolKind::Function, 5, 12, Some("Service"), false),
            ("prepare", SymbolKind::Function, 13, 13, Some("Service"), false),
        ]
    );
    assert_eq!(
        import_rows(&a),
        vec![
            ("Default", "default", "./util"),
            ("h", "helper", "./util"),
            ("other", "other", "./util"),
            ("ns", "*", "../ns"),
        ]
    );
    assert_eq!(one_ref(&a, "h"), (None, Some(1), 11, true, false));
    assert_eq!(one_ref(&a, "prepare"), (Some("Service"), Some(1), 9, true, false));
    assert_eq!(one_ref(&a, "Widget"), (None, Some(1), 10, true, false));
    assert_eq!(one_ref(&a, "compute"), (Some("ns"), Some(1), 11, true, false));
    assert_eq!(one_ref(&a, "Base"), (None, Some(0), 4, false, false));
    assert_eq!(one_ref(&a, "Runner"), (None, Some(0), 4, false, false));
    assert_eq!(one_ref(&a, "Result"), (None, Some(1), 5, false, false));
    assert_eq!(one_ref(&a, "Service"), (None, None, 18, true, true));
    assert_eq!(one_ref(&a, "run"), (None, None, 18, true, true));

    // A JavaScript test file is test code as a whole, and a const arrow function is a symbol.
    let js = analyze_file("web/util.test.js", "const helper = (x) => run(x);\n// run()\n");
    assert_eq!(sym_rows(&js), vec![("helper", SymbolKind::Function, 1, 1, None, true)]);
    assert_eq!(one_ref(&js, "run"), (None, Some(0), 1, true, true));
}

#[test]
fn ast_python_symbols_imports_and_refs() {
    let src = r#"from pkg.util import helper as h, other
import os.path as osp
import json

class Service(Base):
    def run(self) -> Result:
        # h() in a comment
        s = "h()"
        self.prepare()
        return osp.join(h(s))

    def prepare(self):
        pass

def test_run():
    Service().run()
"#;
    let a = analyze_file("pkg/service.py", src);
    assert_eq!(
        sym_rows(&a),
        vec![
            ("Service", SymbolKind::Class, 5, 13, None, false),
            ("run", SymbolKind::Function, 6, 10, Some("Service"), false),
            ("prepare", SymbolKind::Function, 12, 13, Some("Service"), false),
            ("test_run", SymbolKind::Function, 15, 16, None, true),
        ]
    );
    assert_eq!(
        import_rows(&a),
        vec![
            ("h", "helper", "pkg.util"),
            ("other", "other", "pkg.util"),
            ("osp", "os.path", "os.path"),
            ("json", "json", "json"),
        ]
    );
    assert_eq!(one_ref(&a, "h"), (None, Some(1), 10, true, false));
    assert_eq!(one_ref(&a, "prepare"), (Some("Service"), Some(1), 9, true, false));
    assert_eq!(one_ref(&a, "join"), (Some("osp"), Some(1), 10, true, false));
    assert_eq!(one_ref(&a, "Base"), (None, Some(0), 5, false, false));
    assert_eq!(one_ref(&a, "Result"), (None, Some(1), 6, false, false));
    assert_eq!(one_ref(&a, "Service"), (None, Some(3), 16, true, true));
    assert_eq!(one_ref(&a, "run"), (None, Some(3), 16, true, true));
}

#[test]
fn ast_go_symbols_imports_and_refs() {
    let src = r#"package search

import (
	"fmt"
	str "strings"
)

type Index struct {
	size int
}

func (idx *Index) Add(doc Doc) {
	// grow() in a comment
	s := "grow()"
	idx.grow()
	fmt.Println(str.ToUpper(s))
	_ = Doc{}
}

func (idx *Index) grow() {}
"#;
    let a = analyze_file("pkg/search.go", src);
    assert_eq!(
        sym_rows(&a),
        vec![
            ("Index", SymbolKind::Struct, 8, 10, None, false),
            ("Add", SymbolKind::Function, 12, 18, Some("Index"), false),
            ("grow", SymbolKind::Function, 20, 20, Some("Index"), false),
        ]
    );
    assert_eq!(import_rows(&a), vec![("fmt", "fmt", "fmt"), ("str", "strings", "strings")]);
    assert_eq!(one_ref(&a, "grow"), (Some("Index"), Some(1), 15, true, false));
    assert_eq!(one_ref(&a, "Println"), (Some("fmt"), Some(1), 16, true, false));
    assert_eq!(one_ref(&a, "ToUpper"), (Some("str"), Some(1), 16, true, false));
    let doc = refs_to(&a, "Doc");
    assert!(doc.iter().any(|r| r.line == 12 && !r.is_call));
    assert!(doc.iter().any(|r| r.line == 17 && r.is_call));

    let t = analyze_file("pkg/search_test.go", "package search\n\nfunc TestAdd(t *testing.T) {\n\tNewIndex()\n}\n");
    assert_eq!(sym_rows(&t), vec![("TestAdd", SymbolKind::Function, 3, 5, None, true)]);
    assert_eq!(one_ref(&t, "NewIndex"), (None, Some(0), 4, true, true));
    assert_eq!(one_ref(&t, "T"), (Some("testing"), Some(0), 3, false, true));
}

#[test]
fn ast_c_symbols_imports_and_refs() {
    let src = r#"#include "util.h"
#include <stdio.h>

struct Point {
    int x;
};

typedef struct Point Point;

static int helper(int v) { return v; }

int compute(struct Point *p, Ops *ops) {
    /* helper() in a comment */
    const char *s = "helper()";
    ops->run(p);
    return helper(p->x);
}

void test_compute(void) { compute(0, 0); }
"#;
    let a = analyze_file("src/point.c", src);
    assert_eq!(
        sym_rows(&a),
        vec![
            ("Point", SymbolKind::Struct, 4, 6, None, false),
            ("Point", SymbolKind::Type, 8, 8, None, false),
            ("helper", SymbolKind::Function, 10, 10, None, false),
            ("compute", SymbolKind::Function, 12, 17, None, false),
            ("test_compute", SymbolKind::Function, 19, 19, None, true),
        ]
    );
    assert_eq!(import_rows(&a), vec![("util", "util.h", "util.h"), ("stdio", "stdio.h", "stdio.h")]);
    assert_eq!(one_ref(&a, "helper"), (None, Some(3), 16, true, false));
    assert_eq!(one_ref(&a, "run"), (Some("ops"), Some(3), 15, true, false));
    assert_eq!(one_ref(&a, "Ops"), (None, Some(3), 12, false, false));
    assert_eq!(one_ref(&a, "compute"), (None, Some(4), 19, true, true));
}

#[test]
fn ast_java_symbols_imports_and_refs() {
    let src = r#"package app;

import java.util.List;
import app.util.*;

public class Service extends Base {
    public Result run() {
        // helper() in a comment
        String s = "helper()";
        this.prepare();
        Widget w = new Widget();
        return helper(s);
    }

    void prepare() {}

    @Test
    void runs() {
        new Service().run();
    }
}
"#;
    let a = analyze_file("src/main/java/app/Service.java", src);
    assert_eq!(
        sym_rows(&a),
        vec![
            ("Service", SymbolKind::Class, 6, 21, None, false),
            ("run", SymbolKind::Function, 7, 13, Some("Service"), false),
            ("prepare", SymbolKind::Function, 15, 15, Some("Service"), false),
            ("runs", SymbolKind::Function, 17, 20, Some("Service"), true),
        ]
    );
    assert_eq!(import_rows(&a), vec![("List", "List", "java.util"), ("*", "*", "app.util")]);
    assert_eq!(one_ref(&a, "helper"), (None, Some(1), 12, true, false));
    assert_eq!(one_ref(&a, "prepare"), (Some("Service"), Some(1), 10, true, false));
    assert_eq!(one_ref(&a, "Base"), (None, Some(0), 6, false, false));
    let widget = refs_to(&a, "Widget");
    assert!(widget.iter().any(|r| r.line == 11 && !r.is_call));
    assert!(widget.iter().any(|r| r.line == 11 && r.is_call));
    assert_eq!(one_ref(&a, "Service"), (None, Some(3), 19, true, true));
    assert_eq!(one_ref(&a, "run"), (None, Some(3), 19, true, true));
}

#[test]
fn ast_rust_enum_variants_sit_in_their_enum_and_inherit_test_code() {
    let src = "pub enum PolicyMode {\n    AcceptEdits,\n    Tuple(u8),\n    Named { x: u8 },\n}\n\nfn pick() -> PolicyMode {\n    match PolicyMode::AcceptEdits {\n        PolicyMode::AcceptEdits => PolicyMode::Tuple(1),\n        other => other,\n    }\n}\n\n#[cfg(test)]\nmod tests {\n    enum E {\n        A,\n    }\n}\n";
    let a = analyze_file("src/policy.rs", src);
    assert_eq!(
        sym_rows(&a),
        vec![
            ("PolicyMode", SymbolKind::Enum, 1, 5, None, false),
            ("AcceptEdits", SymbolKind::Variant, 2, 2, Some("PolicyMode"), false),
            ("Tuple", SymbolKind::Variant, 3, 3, Some("PolicyMode"), false),
            ("Named", SymbolKind::Variant, 4, 4, Some("PolicyMode"), false),
            ("pick", SymbolKind::Function, 7, 12, None, false),
            ("tests", SymbolKind::Module, 15, 19, None, true),
            ("E", SymbolKind::Enum, 16, 18, None, true),
            ("A", SymbolKind::Variant, 17, 17, Some("E"), true),
        ]
    );
    // A value or pattern path refers to its variant; a called one is read once, by its call.
    let used: Vec<_> = refs_to(&a, "AcceptEdits").iter().map(|r| (r.receiver.as_deref(), r.line, r.is_call)).collect();
    assert_eq!(used, vec![(Some("PolicyMode"), 8, false), (Some("PolicyMode"), 9, false)]);
    assert_eq!(one_ref(&a, "Tuple"), (Some("PolicyMode"), Some(4), 9, true, false));

    let idx = graph_index(&[("src/policy.rs", src)]);
    for query in ["PolicyMode::AcceptEdits", "AcceptEdits"] {
        let defs = idx.find_defs(query, |_| true);
        let rows: Vec<_> = defs.iter().map(|l| (l.def.kind, l.container.as_deref(), l.def.start_line)).collect();
        assert_eq!(rows, vec![(SymbolKind::Variant, Some("PolicyMode"), 2)], "{query}");
    }
}

#[test]
fn ast_typescript_and_java_enum_members_are_variants_and_object_keys_are_not() {
    let src = "export enum Mode {\n  Read,\n  Write = 2,\n}\nconst table = { Read: 1, Write, Other: Mode.Read };\n";
    let a = analyze_file("src/mode.ts", src);
    assert_eq!(
        sym_rows(&a),
        vec![
            ("Mode", SymbolKind::Enum, 1, 4, None, false),
            ("Read", SymbolKind::Variant, 2, 2, Some("Mode"), false),
            ("Write", SymbolKind::Variant, 3, 3, Some("Mode"), false),
        ]
    );

    let src = "enum Color {\n    RED,\n    GREEN(2);\n\n    Color() {}\n}\n";
    let a = analyze_file("src/main/java/app/Color.java", src);
    assert_eq!(
        sym_rows(&a),
        vec![
            ("Color", SymbolKind::Enum, 1, 6, None, false),
            ("RED", SymbolKind::Variant, 2, 2, Some("Color"), false),
            ("GREEN", SymbolKind::Variant, 3, 3, Some("Color"), false),
            ("Color", SymbolKind::Function, 5, 5, Some("Color"), false),
        ]
    );
}

// --- 1-hop call and reference graph (code_search graph, stage 2A) ---

fn graph_index(files: &[(&str, &str)]) -> CodeSearchIndex {
    let mut idx = CodeSearchIndex::new();
    for (path, src) in files {
        assert!(idx.upsert_file(*path, src), "{path} indexed");
    }
    idx
}

/// The one definition `query` names in `path`.
fn def_in(idx: &CodeSearchIndex, path: &str, query: &str) -> SymbolDef {
    let defs: Vec<SymbolLocation> = idx.find_defs(query, |_| true).into_iter().filter(|l| l.path == path).collect();
    assert_eq!(defs.len(), 1, "{query} in {path}: {defs:?}");
    defs[0].def.clone()
}

fn graph_for(idx: &CodeSearchIndex, path: &str, query: &str) -> SymbolGraph {
    idx.symbol_graph(path, &def_in(idx, path, query), GraphCaps::TRACE, |_| true)
}

/// Edges as (path, line, symbol).
fn rows(edges: &[GraphEdge]) -> Vec<(&str, usize, Option<&str>)> {
    edges.iter().map(|e| (e.path.as_str(), e.line, e.symbol.as_deref())).collect()
}

const RS_PARSER: &str = r#"pub struct Foo;
pub struct Bar;

impl Foo {
    pub fn parse(&self) -> usize {
        // helper() in a comment
        let _s = "prepare()";
        self.prepare();
        helper()
    }
    fn prepare(&self) {}
}

impl Bar {
    pub fn parse(&self) -> usize { 0 }
}

pub fn helper() -> usize { 1 }
"#;

const RS_MAIN: &str = r#"use crate::parser::{Bar, Foo};

fn run(foo: Foo) {
    Foo::parse(&foo);
    Bar::parse(&Bar);
}

fn other(f: Foo) {
    // f.parse() and "Foo::parse()" are no calls
    let _s = "Foo::parse()";
    f.parse();
}
"#;

const RS_TEST: &str = "use crate::parser::Foo;\n\n#[test]\nfn parses() {\n    Foo::parse(&Foo);\n}\n";

#[test]
fn graph_rust_callers_tests_callees_and_container_disambiguation() {
    let idx = graph_index(&[("src/parser.rs", RS_PARSER), ("src/main.rs", RS_MAIN), ("tests/parse_test.rs", RS_TEST)]);
    let foo = graph_for(&idx, "src/parser.rs", "Foo::parse");
    assert_eq!(rows(&foo.callers), vec![("src/main.rs", 4, Some("run")), ("src/main.rs", 11, Some("other"))]);
    assert!(foo.callers[0].confidence > foo.callers[1].confidence, "{foo:?}");
    assert_eq!(rows(&foo.tests), vec![("tests/parse_test.rs", 5, Some("parses"))]);
    assert_eq!(
        rows(&foo.callees),
        vec![("src/parser.rs", 11, Some("prepare")), ("src/parser.rs", 18, Some("helper"))]
    );
    assert_eq!(foo.callees[0].container.as_deref(), Some("Foo"));

    // `Bar::parse()` reaches `Bar::parse` only.
    let bar = graph_for(&idx, "src/parser.rs", "Bar::parse");
    assert!(rows(&bar.callers).contains(&("src/main.rs", 5, Some("run"))), "{bar:?}");
    assert!(!bar.callers.iter().any(|e| e.line == 4), "{bar:?}");
    assert!(bar.tests.is_empty() && bar.callees.is_empty(), "{bar:?}");

    // Comments and string literals naming a call are no edges.
    let helper = graph_for(&idx, "src/parser.rs", "helper");
    assert_eq!(rows(&helper.callers), vec![("src/parser.rs", 9, Some("parse"))]);
    let prepare = graph_for(&idx, "src/parser.rs", "prepare");
    assert_eq!(rows(&prepare.callers), vec![("src/parser.rs", 8, Some("parse"))]);
}

#[test]
fn graph_find_defs_plain_and_qualified() {
    let idx = graph_index(&[("src/parser.rs", RS_PARSER), ("tests/parse_test.rs", RS_TEST)]);
    let plain: Vec<_> = idx.find_defs("parse", |_| true).into_iter().map(|l| (l.container, l.def.start_line)).collect();
    assert_eq!(plain, vec![(Some("Foo".to_owned()), 5), (Some("Bar".to_owned()), 15)]);
    for query in ["Foo::parse", "Foo.parse", "crate::parser::Foo::parse", " Foo::parse "] {
        let defs = idx.find_defs(query, |_| true);
        assert_eq!(defs.len(), 1, "{query}: {defs:?}");
        assert_eq!((defs[0].def.start_line, defs[0].container.as_deref()), (5, Some("Foo")), "{query}");
    }
    assert!(idx.find_defs("Baz::parse", |_| true).is_empty());
    assert!(idx.find_defs("", |_| true).is_empty());
    assert!(idx.find_defs("Foo::", |_| true).is_empty());
    // Production definitions come before test ones.
    let parses: Vec<_> = idx.find_defs("parses", |_| true).into_iter().map(|l| (l.path, l.is_test)).collect();
    assert_eq!(parses, vec![("tests/parse_test.rs".to_owned(), true)]);
    let mut both = graph_index(&[("src/a.rs", "fn run() {}\n"), ("src/a_test.rs", "fn run() {}\n"), ("src/b.rs", "fn run() {}\n")]);
    let order: Vec<_> = both.find_defs("run", |_| true).into_iter().map(|l| l.path).collect();
    assert_eq!(order, vec!["src/a.rs", "src/b.rs", "src/a_test.rs"]);
    both.remove_file("src/a.rs");
    assert_eq!(both.find_defs("run", |_| true).len(), 2);
}

#[test]
fn graph_generic_names_need_a_receiver_container_or_import() {
    let foo = "pub struct Foo;\n\nimpl Foo {\n    pub fn new() -> Self { Foo }\n    pub fn get(&self) -> u8 { 0 }\n}\n";
    let user = r#"fn build(thing: Thing) {
    let _v = Vec::new();
    let x = thing.get();
    let _y = x.clone();
    let _f = Foo::new();
}
"#;
    let idx = graph_index(&[("src/foo.rs", foo), ("src/user.rs", user)]);
    let new = graph_for(&idx, "src/foo.rs", "Foo::new");
    assert_eq!(rows(&new.callers), vec![("src/user.rs", 5, Some("build"))]);
    let get = graph_for(&idx, "src/foo.rs", "Foo::get");
    assert!(get.callers.is_empty() && get.tests.is_empty(), "{get:?}");
    let build = graph_for(&idx, "src/user.rs", "build");
    let callees: Vec<_> = build.callees.iter().map(|e| (e.symbol.as_deref(), e.container.as_deref())).collect();
    assert!(callees.contains(&(Some("new"), Some("Foo"))), "{callees:?}");
    assert!(!callees.iter().any(|(s, _)| matches!(s, Some("get" | "clone"))), "{callees:?}");
}

#[test]
fn graph_typescript_import_alias_and_module_boost() {
    let parser = "export function parse(s: string): number {\n    return tokenize(s).length;\n}\n\nexport function tokenize(s: string): string[] {\n    return s.split(' ');\n}\n";
    let fake = "export function parse(s: string): number {\n    return 0;\n}\n";
    let app = r#"import { parse as p } from './parser';

export function main() {
    // p() in a comment
    const s = "parse()";
    return p(s);
}
"#;
    let spec = "import { parse } from './parser';\n\nit('parses', () => {\n    parse('a');\n});\n";
    let idx = graph_index(&[
        ("src/parser.ts", parser),
        ("lib/fake.ts", fake),
        ("src/app.ts", app),
        ("src/app.test.ts", spec),
    ]);
    let g = graph_for(&idx, "src/parser.ts", "parse");
    assert_eq!(rows(&g.callers), vec![("src/app.ts", 6, Some("main"))]);
    assert_eq!(rows(&g.tests), vec![("src/app.test.ts", 4, None)]);
    assert_eq!(rows(&g.callees), vec![("src/parser.ts", 5, Some("tokenize"))]);

    // The alias imports from `./parser`, so it ties to `src/parser.ts` more strongly than to another `parse`.
    let other = graph_for(&idx, "lib/fake.ts", "parse");
    assert!(other.callers.iter().all(|e| e.confidence < g.callers[0].confidence), "{other:?}");
    let main = graph_for(&idx, "src/app.ts", "main");
    assert_eq!(rows(&main.callees)[0], ("src/parser.ts", 1, Some("parse")));
}

#[test]
fn graph_relative_import_resolves_from_the_importing_folder() {
    // `../parser` in `packages/app/main.ts` names `packages/parser.ts` only, never the same-folder `parser.ts`.
    let parse = "export function parse(s: string): number {\n    return 0;\n}\n";
    let main = "import { parse as p } from '../parser';\n\nexport function run() {\n    return p('a');\n}\n";
    let idx = graph_index(&[
        ("packages/parser.ts", parse),
        ("packages/app/parser.ts", parse),
        ("packages/app/main.ts", main),
    ]);
    let reached = graph_for(&idx, "packages/parser.ts", "parse");
    assert_eq!(rows(&reached.callers), vec![("packages/app/main.ts", 4, Some("run"))]);
    let sibling = graph_for(&idx, "packages/app/parser.ts", "parse");
    assert!(sibling.callers.iter().all(|e| e.path != "packages/app/main.ts"), "{sibling:?}");
    let run = graph_for(&idx, "packages/app/main.ts", "run");
    assert_eq!(rows(&run.callees), vec![("packages/parser.ts", 1, Some("parse"))]);
}

#[test]
fn graph_python_go_c_java_one_hop() {
    let util = "def helper(x):\n    return x\n\nclass Service:\n    def run(self):\n        return helper(self.prepare())\n\n    def prepare(self):\n        return 1\n";
    let main = "from pkg.util import helper as h, Service\n\ndef go():\n    return h(Service().run())\n";
    let test = "from pkg.util import helper\n\ndef test_helper():\n    assert helper(1) == 1\n";
    let py = graph_index(&[("pkg/util.py", util), ("pkg/main.py", main), ("tests/test_util.py", test)]);
    let helper = graph_for(&py, "pkg/util.py", "helper");
    // The aliased import from `pkg.util` ties `go` to it more strongly than the same-file bare call.
    assert_eq!(rows(&helper.callers), vec![("pkg/main.py", 4, Some("go")), ("pkg/util.py", 6, Some("run"))]);
    assert_eq!(rows(&helper.tests), vec![("tests/test_util.py", 4, Some("test_helper"))]);
    let run = graph_for(&py, "pkg/util.py", "Service.run");
    assert_eq!(rows(&run.callees), vec![("pkg/util.py", 8, Some("prepare")), ("pkg/util.py", 1, Some("helper"))]);
    assert_eq!(rows(&run.callers), vec![("pkg/main.py", 4, Some("go"))]);

    let go_src = "package search\n\ntype Index struct {\n\tsize int\n}\n\nfunc (idx *Index) Add(n int) {\n\t// grow() in a comment\n\tidx.grow()\n}\n\nfunc (idx *Index) grow() {}\n";
    let go_test = "package search\n\nfunc TestAdd(t *testing.T) {\n\tidx := &Index{}\n\tidx.Add(1)\n}\n";
    let go = graph_index(&[("pkg/search.go", go_src), ("pkg/search_test.go", go_test)]);
    let add = graph_for(&go, "pkg/search.go", "Index.Add");
    assert!(add.callers.is_empty(), "{add:?}");
    assert_eq!(rows(&add.tests), vec![("pkg/search_test.go", 5, Some("TestAdd"))]);
    // The receiver type is a reference too, ranked below the call.
    assert_eq!(rows(&add.callees), vec![("pkg/search.go", 12, Some("grow")), ("pkg/search.go", 3, Some("Index"))]);

    let c_src = "#include \"util.h\"\n\nstatic int helper(int v) { return v; }\n\nint compute(int x) {\n    /* helper() in a comment */\n    return helper(x);\n}\n\nvoid test_compute(void) { compute(0); }\n";
    let c = graph_index(&[("src/point.c", c_src)]);
    let compute = graph_for(&c, "src/point.c", "compute");
    assert!(compute.callers.is_empty(), "{compute:?}");
    assert_eq!(rows(&compute.tests), vec![("src/point.c", 10, Some("test_compute"))]);
    assert_eq!(rows(&compute.callees), vec![("src/point.c", 3, Some("helper"))]);

    let java = "package app;\n\npublic class Service {\n    public int run() {\n        this.prepare();\n        return 1;\n    }\n\n    void prepare() {}\n\n    @Test\n    void runs() {\n        new Service().run();\n    }\n}\n";
    let j = graph_index(&[("src/main/java/app/Service.java", java)]);
    let run = graph_for(&j, "src/main/java/app/Service.java", "Service.run");
    assert!(run.callers.is_empty(), "{run:?}");
    assert_eq!(rows(&run.tests), vec![("src/main/java/app/Service.java", 13, Some("runs"))]);
    assert_eq!(rows(&run.callees), vec![("src/main/java/app/Service.java", 9, Some("prepare"))]);
}

#[test]
fn graph_incremental_upsert_and_remove_leave_no_ghosts() {
    let mut idx = graph_index(&[("src/parser.rs", RS_PARSER), ("src/main.rs", RS_MAIN), ("tests/parse_test.rs", RS_TEST)]);
    assert_eq!(graph_for(&idx, "src/parser.rs", "Foo::parse").callers.len(), 2);

    // An edit that drops the calls drops their edges; one that adds a call adds it.
    assert!(idx.upsert_file("src/main.rs", "fn run() {}\n"));
    assert!(graph_for(&idx, "src/parser.rs", "Foo::parse").callers.is_empty());
    assert!(idx.upsert_file("src/main.rs", "use crate::parser::Foo;\n\nfn again() {\n    Foo::parse(&Foo);\n}\n"));
    assert_eq!(rows(&graph_for(&idx, "src/parser.rs", "Foo::parse").callers), vec![("src/main.rs", 4, Some("again"))]);

    // An oversized or binary rewrite removes the file from the graph too.
    assert!(!idx.upsert_file("src/main.rs", "fn again() { Foo::parse(&Foo); }\0"));
    assert!(graph_for(&idx, "src/parser.rs", "Foo::parse").callers.is_empty());

    // Removing the defining file drops its definitions and every edge into it.
    let def = def_in(&idx, "src/parser.rs", "Foo::parse");
    assert!(idx.remove_file("src/parser.rs"));
    assert!(idx.find_defs("parse", |_| true).is_empty());
    assert_eq!(idx.symbol_graph("src/parser.rs", &def, GraphCaps::TRACE, |_| true), SymbolGraph::default());
    assert!(idx.remove_file("tests/parse_test.rs"));
    assert!(!idx.remove_file("src/main.rs"));
    assert!(idx.graph.is_empty(), "no definition or reference outlives its file");
}

#[test]
fn graph_allow_path_filters_every_edge_and_definition() {
    let secret = "use crate::parser::Foo;\n\npub struct Hidden;\n\nimpl Hidden {\n    pub fn parse(&self) {}\n}\n\nfn leak() {\n    Foo::parse(&Foo);\n}\n\n#[test]\nfn leak_test() {\n    Foo::parse(&Foo);\n}\n";
    let caller = "use crate::parser::Foo;\n\nfn run() {\n    Foo::parse(&Foo);\n    helper();\n}\n";
    let idx = graph_index(&[
        ("src/parser.rs", RS_PARSER),
        ("src/main.rs", caller),
        ("secret/leak.rs", secret),
        ("secret/helper.rs", "pub fn helper() {}\n"),
    ]);
    let allow = |p: &str| !p.starts_with("secret/");
    let def = def_in(&idx, "src/parser.rs", "Foo::parse");
    let open = idx.symbol_graph("src/parser.rs", &def, GraphCaps::TRACE, |_| true);
    assert!(open.callers.iter().chain(&open.tests).any(|e| e.path.starts_with("secret/")), "{open:?}");

    let g = idx.symbol_graph("src/parser.rs", &def, GraphCaps::TRACE, allow);
    assert_eq!(rows(&g.callers), vec![("src/main.rs", 4, Some("run"))]);
    assert!(g.tests.is_empty(), "{g:?}");
    let run = idx.symbol_graph("src/main.rs", &def_in(&idx, "src/main.rs", "run"), GraphCaps::TRACE, allow);
    assert!(run.callees.iter().all(|e| allow(&e.path)), "{run:?}");
    assert!(run.callees.iter().any(|e| e.symbol.as_deref() == Some("helper") && e.path == "src/parser.rs"), "{run:?}");
    assert!(idx.find_defs("parse", allow).iter().all(|l| allow(&l.path)));
    assert!(idx.find_defs("Hidden::parse", allow).is_empty());
    assert_eq!(idx.find_defs("Hidden::parse", |_| true).len(), 1);
}

#[test]
fn graph_caps_and_deterministic_order() {
    let target = "pub fn hit() {}\n";
    let mut files = vec![("src/target.rs".to_owned(), target.to_owned())];
    for i in 0..10 {
        files.push((format!("src/c{i}.rs"), format!("fn caller{i}() {{\n    hit();\n    hit();\n}}\n")));
    }
    let refs: Vec<(&str, &str)> = files.iter().map(|(p, s)| (p.as_str(), s.as_str())).collect();
    let idx = graph_index(&refs);
    let def = def_in(&idx, "src/target.rs", "hit");
    let g = idx.symbol_graph("src/target.rs", &def, GraphCaps::SEARCH, |_| true);
    assert_eq!(g.callers.len(), GraphCaps::SEARCH.callers);
    let paths: Vec<_> = g.callers.iter().map(|e| (e.path.as_str(), e.line)).collect();
    assert_eq!(paths, vec![("src/c0.rs", 2), ("src/c1.rs", 2), ("src/c2.rs", 2), ("src/c3.rs", 2), ("src/c4.rs", 2), ("src/c5.rs", 2)]);
    assert_eq!(g, idx.symbol_graph("src/target.rs", &def, GraphCaps::SEARCH, |_| true));
}
// ---- caller_check: lexical census and open frontier ----

const CHECK_PARSER: &str = r#"pub struct Foo;
pub struct Bar;

impl Foo {
    pub fn parse(input: &str) -> usize {
        input.len()
    }
}

impl Bar {
    pub fn parse(input: &str) -> usize {
        input.len() + 1
    }
}
"#;

const CHECK_MAIN: &str = r#"use crate::parser::{Bar, Foo};

fn run(input: &str) -> usize {
    // parse(input) in a comment is no mention
    let label = "Foo::parse(input)";
    let a = Foo::parse(input);
    let b = Bar::parse(label);
    a + b
}
"#;

const CHECK_TEST: &str = "use crate::parser::Foo;\n\n#[test]\nfn parses() {\n    assert_eq!(Foo::parse(\"ab\"), 2);\n}\n";

const CHECK_TEXT: &str = "pub fn parse(input: &str) -> usize {\n    input.len()\n}\n";

const NO_CAPS: GraphCaps = GraphCaps { callers: 0, tests: 0, callees: 0 };

/// The census of the one definition `query` names in `path`, against its graph cut to `caps`.
fn census_of(idx: &CodeSearchIndex, path: &str, query: &str, caps: GraphCaps, allow: impl Fn(&str) -> bool + Copy) -> CallerCheckReport {
    let def = def_in(idx, path, query);
    let reported = idx.symbol_graph(path, &def, caps, allow);
    idx.caller_check(path, &def, &reported, allow)
}

/// Frontier sites as (path, line, reason).
fn sites(r: &CallerCheckReport) -> Vec<(&str, usize, FrontierReason)> {
    r.frontier.iter().map(|s| (s.path.as_str(), s.line, s.reason)).collect()
}

#[test]
fn caller_check_complete_skips_comments_strings_and_other_containers() {
    let idx = graph_index(&[("src/parser.rs", CHECK_PARSER), ("src/main.rs", CHECK_MAIN), ("tests/parse_test.rs", CHECK_TEST)]);
    let def = def_in(&idx, "src/parser.rs", "Foo::parse");
    let reported = idx.symbol_graph("src/parser.rs", &def, GraphCaps::TRACE, |_| true);
    assert_eq!(rows(&reported.callers), vec![("src/main.rs", 6, Some("run"))]);
    assert_eq!(rows(&reported.tests), vec![("tests/parse_test.rs", 5, Some("parses"))]);

    let report = idx.caller_check("src/parser.rs", &def, &reported, |_| true);
    assert!(report.complete, "{report:?}");
    assert_eq!((report.scanned_files, report.total_open_sites, report.unverified_files), (3, 0, 0));
    assert!(report.frontier.is_empty());
    assert_eq!(
        report.format_line(str::to_owned),
        "caller_check: complete (d1, lexical proof: 0 unaccounted mentions across 3 files)"
    );

    // With nothing reported, the direct call and the macro-wrapped test call stay open; `Bar::parse` and the
    // comment and string never do.
    let bare = idx.caller_check("src/parser.rs", &def, &SymbolGraph::default(), |_| true);
    assert!(!bare.complete);
    assert_eq!(
        sites(&bare),
        vec![("src/main.rs", 6, FrontierReason::UnaccountedCall), ("tests/parse_test.rs", 5, FrontierReason::MacroOrUnparsed)]
    );
    assert_eq!(bare.total_open_sites, 2);
    assert_eq!(
        bare.format_line(|p| format!("./{p}")),
        "caller_check: partial (d1; open frontier: macro_or_unparsed, unaccounted_call; sites: ./src/main.rs:6, ./tests/parse_test.rs:5)"
    );
}

#[test]
fn caller_check_audits_import_aliases() {
    let alias = "use crate::text::parse as p;\n\nfn run() -> usize {\n    p(\"x\")\n}\n";
    let idx = graph_index(&[("src/text.rs", CHECK_TEXT), ("src/alias.rs", alias)]);
    let report = census_of(&idx, "src/text.rs", "parse", GraphCaps::TRACE, |_| true);
    assert!(report.complete, "{report:?}");
    assert_eq!(report.scanned_files, 2);

    // The aliased call is open when the graph does not report it.
    let def = def_in(&idx, "src/text.rs", "parse");
    let bare = idx.caller_check("src/text.rs", &def, &SymbolGraph::default(), |_| true);
    assert_eq!(sites(&bare), vec![("src/alias.rs", 4, FrontierReason::UnaccountedCall)]);

    // An alias passed on as a value is no call the graph sees: open even with the full graph.
    let held = format!("{alias}\nfn hold() -> fn(&str) -> usize {{\n    p\n}}\n");
    let idx = graph_index(&[("src/text.rs", CHECK_TEXT), ("src/alias.rs", &held)]);
    let report = census_of(&idx, "src/text.rs", "parse", GraphCaps::TRACE, |_| true);
    assert!(!report.complete);
    assert_eq!(sites(&report), vec![("src/alias.rs", 8, FrontierReason::FunctionValue)]);
}

#[test]
fn caller_check_macros_and_unparsed_files_stay_open_and_cap_the_frontier() {
    let idx = graph_index(&[
        ("src/text.rs", CHECK_TEXT),
        ("src/m.rs", "fn run() {\n    invoke!(parse);\n}\n"),
        ("src/n.rs", "fn run() {\n    invoke!(parse);\n}\n"),
        ("bin/run.sh", "#!/bin/sh\n# calls parse\nparse_all\nparse \"$1\"\n"),
        ("notes/readme.txt", "see parse here\n"),
        ("notes/other.txt", "parser and reparse are other words\n"),
    ]);
    let report = census_of(&idx, "src/text.rs", "parse", GraphCaps::TRACE, |_| true);
    assert!(!report.complete);
    assert_eq!(report.scanned_files, 6);
    assert_eq!(report.unverified_files, 2, "{report:?}");
    assert_eq!(report.total_open_sites, 5);
    assert_eq!(report.frontier.len(), caller_check::MAX_FRONTIER_SITES);
    assert_eq!(
        sites(&report),
        vec![
            ("bin/run.sh", 2, FrontierReason::MacroOrUnparsed),
            ("bin/run.sh", 4, FrontierReason::MacroOrUnparsed),
            ("notes/readme.txt", 1, FrontierReason::MacroOrUnparsed),
            ("src/m.rs", 2, FrontierReason::MacroOrUnparsed),
        ]
    );
    assert_eq!(
        report.format_line(str::to_owned),
        "caller_check: partial (d1; open frontier: macro_or_unparsed, capped_1_more; sites: bin/run.sh:2, bin/run.sh:4, notes/readme.txt:1, src/m.rs:2)"
    );
}

#[test]
fn caller_check_callback_value_is_function_value() {
    let values = "use crate::text::parse;\n\nfn all(items: Vec<&str>) -> Vec<usize> {\n    items.into_iter().map(parse).collect()\n}\n";
    let idx = graph_index(&[("src/text.rs", CHECK_TEXT), ("src/values.rs", values)]);
    let report = census_of(&idx, "src/text.rs", "parse", GraphCaps::TRACE, |_| true);
    assert!(!report.complete);
    assert_eq!(sites(&report), vec![("src/values.rs", 4, FrontierReason::FunctionValue)]);
    assert_eq!(
        report.format_line(str::to_owned),
        "caller_check: partial (d1; open frontier: function_value; sites: src/values.rs:4)"
    );
}

#[test]
fn caller_check_unreported_dynamic_receiver_is_open() {
    let dynamic = "fn run(obj: &dyn Parse) -> usize {\n    obj.parse(\"x\")\n}\n";
    let idx = graph_index(&[("src/parser.rs", CHECK_PARSER), ("src/dyn.rs", dynamic)]);
    // The full graph reports the receiver call, so the census is complete.
    assert!(census_of(&idx, "src/parser.rs", "Foo::parse", GraphCaps::TRACE, |_| true).complete);
    // Cut from the report, it is an open dynamic receiver.
    let report = census_of(&idx, "src/parser.rs", "Foo::parse", NO_CAPS, |_| true);
    assert!(!report.complete);
    assert_eq!(sites(&report), vec![("src/dyn.rs", 2, FrontierReason::DynamicReceiver)]);
}

#[test]
fn caller_check_python_comments_and_strings_are_no_mentions() {
    let text = "def parse(s):\n    return len(s)\n";
    let main = "from .text import parse\n\ndef run():\n    # parse(x) in a comment\n    label = \"parse(x)\"\n    return parse(label)\n";
    let idx = graph_index(&[("pkg/text.py", text), ("pkg/main.py", main)]);
    let report = census_of(&idx, "pkg/text.py", "parse", GraphCaps::TRACE, |_| true);
    assert!(report.complete, "{report:?}");
    let report = census_of(&idx, "pkg/text.py", "parse", NO_CAPS, |_| true);
    assert_eq!(sites(&report), vec![("pkg/main.py", 6, FrontierReason::UnaccountedCall)]);
}

#[test]
fn caller_check_never_reads_or_names_a_rejected_path() {
    let leak = "fn leak(v: Vec<&str>) {\n    let _f = v.into_iter().map(Foo::parse);\n}\n";
    let idx = graph_index(&[("src/parser.rs", CHECK_PARSER), ("src/main.rs", CHECK_MAIN), ("secret/leak.rs", leak)]);
    let allow = |p: &str| !p.starts_with("secret/");
    let report = census_of(&idx, "src/parser.rs", "Foo::parse", GraphCaps::TRACE, allow);
    assert!(report.complete, "{report:?}");
    assert_eq!(report.scanned_files, 2);
    assert!(!report.format_line(str::to_owned).contains("secret"));

    // Admitted, the same file is an open value use.
    let open = census_of(&idx, "src/parser.rs", "Foo::parse", GraphCaps::TRACE, |_| true);
    assert_eq!(open.scanned_files, 3);
    assert_eq!(sites(&open), vec![("secret/leak.rs", 2, FrontierReason::FunctionValue)]);

    // A rejected definition path is unverified without naming it.
    let def = def_in(&idx, "secret/leak.rs", "leak");
    let hidden = idx.caller_check("secret/leak.rs", &def, &SymbolGraph::default(), allow);
    assert_eq!(hidden, CallerCheckReport::unverified(None));
}

#[test]
fn caller_check_report_unverified_drift_and_formatting() {
    for (reason, name) in [
        (FrontierReason::DynamicReceiver, "dynamic_receiver"),
        (FrontierReason::MacroOrUnparsed, "macro_or_unparsed"),
        (FrontierReason::FunctionValue, "function_value"),
        (FrontierReason::UnaccountedCall, "unaccounted_call"),
        (FrontierReason::UnreadableOrDrifted, "unreadable_or_drifted"),
    ] {
        assert_eq!(reason.as_str(), name);
    }

    let none = CallerCheckReport::unverified(None);
    assert!(!none.complete);
    assert_eq!((none.unverified_files, none.total_open_sites, none.frontier.len()), (1, 0, 0));
    assert_eq!(none.format_line(str::to_owned), "caller_check: partial (d1; open frontier: unreadable_or_drifted)");

    let named = CallerCheckReport::unverified(Some("src/a.rs".to_owned()));
    assert_eq!(
        named.frontier,
        vec![FrontierSite { path: "src/a.rs".to_owned(), line: 0, reason: FrontierReason::UnreadableOrDrifted }]
    );
    assert_eq!(named.format_line(str::to_owned), "caller_check: partial (d1; open frontier: unreadable_or_drifted; sites: src/a.rs)");

    let mut many = CallerCheckReport::unverified(None);
    for line in 1..=5 {
        many.mark_unverified(Some(format!("f{line}.rs")), line);
    }
    assert_eq!((many.unverified_files, many.total_open_sites, many.frontier.len()), (6, 5, caller_check::MAX_FRONTIER_SITES));
    assert_eq!(
        many.format_line(str::to_owned),
        "caller_check: partial (d1; open frontier: unreadable_or_drifted, capped_1_more; sites: f1.rs:1, f2.rs:2, f3.rs:3, f4.rs:4)"
    );

    // A symbol no longer in its file is drift, not a proof.
    let idx = graph_index(&[("src/text.rs", CHECK_TEXT)]);
    let mut gone = def_in(&idx, "src/text.rs", "parse");
    gone.start_line += 10;
    gone.end_line += 10;
    let drifted = idx.caller_check("src/text.rs", &gone, &SymbolGraph::default(), |_| true);
    assert_eq!(drifted, CallerCheckReport::unverified(Some("src/text.rs".to_owned())));
    // The definition alone, with no other file, is complete.
    assert!(census_of(&idx, "src/text.rs", "parse", GraphCaps::TRACE, |_| true).complete);
}

#[test]
fn caller_check_reported_line_leaves_a_value_use_beside_the_call_open() {
    let both = "use crate::text::parse;\n\nfn run() {\n    let n = parse(\"x\"); let callback = parse;\n    drop((n, callback));\n}\n";
    let idx = graph_index(&[("src/text.rs", CHECK_TEXT), ("src/both.rs", both)]);
    let report = census_of(&idx, "src/text.rs", "parse", GraphCaps::TRACE, |_| true);
    assert!(!report.complete, "{report:?}");
    assert_eq!(sites(&report), vec![("src/both.rs", 4, FrontierReason::FunctionValue)]);
}

#[test]
fn caller_check_rejected_type_definition_never_accounts_for_a_call() {
    let text = "def parse(s):\n    return len(s)\n";
    let main = "def run():\n    return Bar.parse(\"x\")\n";
    let idx = graph_index(&[("pkg/text.py", text), ("pkg/main.py", main), ("secret/bar.py", "class Bar:\n    pass\n")]);
    let allow = |p: &str| !p.starts_with("secret/");
    let report = census_of(&idx, "pkg/text.py", "parse", NO_CAPS, allow);
    assert!(!report.complete, "{report:?}");
    assert_eq!(sites(&report), vec![("pkg/main.py", 2, FrontierReason::DynamicReceiver)]);
    assert!(!report.format_line(str::to_owned).contains("secret"));
    // Admitted, the same definition names the receiver a different known type.
    assert!(census_of(&idx, "pkg/text.py", "parse", NO_CAPS, |_| true).complete);
}

#[test]
fn caller_check_scans_string_interpolations() {
    let text = "def parse(s):\n    return len(s)\n";
    let main = "from .text import parse\n\ndef run():\n    return f\"{parse('x')}\"\n";
    let js_text = "export function parse(s) {\n  return s.length;\n}\n";
    let js_main = "import { parse } from \"./text\";\n\nexport const s = `${parse(\"x\")}`;\n";
    let py = census_of(&graph_index(&[("pkg/text.py", text), ("pkg/main.py", main)]), "pkg/text.py", "parse", NO_CAPS, |_| true);
    assert_eq!(sites(&py), vec![("pkg/main.py", 4, FrontierReason::UnaccountedCall)]);
    let idx = graph_index(&[("web/text.js", js_text), ("web/main.js", js_main)]);
    let js = census_of(&idx, "web/text.js", "parse", NO_CAPS, |_| true);
    assert_eq!(sites(&js), vec![("web/main.js", 3, FrontierReason::UnaccountedCall)]);
}

#[test]
fn caller_check_follows_reexported_aliases() {
    let facade = "pub use crate::text::parse as p;\n";
    let user = "use crate::facade::p;\n\nfn run() -> usize {\n    p(\"x\")\n}\n";
    let idx = graph_index(&[("src/text.rs", CHECK_TEXT), ("src/facade.rs", facade), ("src/user.rs", user)]);
    let report = census_of(&idx, "src/text.rs", "parse", GraphCaps::TRACE, |_| true);
    assert!(!report.complete, "{report:?}");
    assert_eq!(sites(&report), vec![("src/user.rs", 4, FrontierReason::UnaccountedCall)]);
}

#[test]
fn pooled_parsers_answer_the_same_across_repeated_and_interleaved_languages() {
    let files = [
        ("src/a.rs", "use std::fmt;\n\npub struct A;\n\nfn run() {\n    helper();\n}\n"),
        ("web/a.ts", "import { helper } from \"./b\";\n\nexport function run() {\n  helper();\n}\n"),
        ("pkg/a.py", "from .b import helper\n\ndef run():\n    helper()\n"),
        ("pkg/a.go", "package a\n\nimport \"fmt\"\n\nfunc Run() {\n\tfmt.Println()\n}\n"),
    ];
    let first: Vec<_> = files.iter().map(|(path, src)| analyze_file(path, src)).collect();
    for ((path, _), analysis) in files.iter().zip(&first) {
        assert!(!analysis.symbols.is_empty() && !analysis.imports.is_empty() && !analysis.refs.is_empty(), "{path}");
    }
    // A broken file leaves nothing behind in the parser the next file of its language takes.
    analyze_file("src/broken.rs", "fn broken( {{{ \"");
    for ((path, src), analysis) in files.iter().zip(&first).rev().chain(files.iter().zip(&first)) {
        assert_eq!(&analyze_file(path, src), analysis, "{path}");
    }
}

#[test]
fn a_precomputed_hash_makes_the_same_prepared_doc() {
    let content: Arc<str> = Arc::from("pub fn heron() {}\n");
    let hex = crate::sha256::sha256_hex(content.as_bytes());
    let hashed = prepare_doc_with_sha256("src/a.rs", Arc::clone(&content), None, Some(&hex), 1024).expect("indexed");
    let plain = prepare_doc("src/a.rs", Arc::clone(&content), None, 1024).expect("indexed");
    assert_eq!(hashed.doc.sha256, plain.doc.sha256);
    assert!(hashed.doc.sha256.is_some());
}

#[test]
fn search_filtered_fills_the_limit_past_higher_ranked_rejected_files() {
    let mut idx = CodeSearchIndex::new();
    for i in 0..120 {
        idx.upsert_file(format!("vendor/f{i:03}.rs"), "pub fn needle() {}\n// needle needle needle\n");
    }
    for i in 0..3 {
        idx.upsert_file(format!("src/f{i}.rs"), "fn caller() {\n    let _ = needle;\n}\n");
    }
    assert!(idx.search("needle", 100).iter().all(|hit| hit.path.starts_with("vendor/")));
    let hits = idx.search_filtered("needle", 2, |path| path.starts_with("src/"));
    assert_eq!(hits.iter().map(|hit| hit.path.as_str()).collect::<Vec<_>>(), ["src/f0.rs", "src/f1.rs"]);
}

#[test]
fn a_whole_word_definition_outranks_a_compound_name_and_prod_outranks_test() {
    let mut geometry = "pub struct TabNode {\n    pub id: u32,\n}\n".to_owned();
    for i in 0..12 {
        geometry.push_str(&format!("pub fn measure_{i}(width: u32) -> u32 {{\n    width + {i}\n}}\n"));
    }
    let mut idx = CodeSearchIndex::new();
    idx.upsert_file("src/geometry.rs", &geometry);
    idx.upsert_file("src/divider.rs", "fn tab_node_dividers(node: &TabNode) {}\n");
    idx.upsert_file("tests/fake.rs", "pub struct TabNode;\n");

    let hits = idx.search("TabNode", 5);
    let at = |path: &str| hits.iter().position(|hit| hit.path == path).expect(path);
    assert_eq!(at("src/geometry.rs"), 0, "{hits:?}");
    assert!(at("src/geometry.rs") < at("tests/fake.rs"), "{hits:?}");
}

#[test]
fn a_doc_header_is_the_leading_module_comment_without_delimiters_or_boilerplate() {
    let rust = "#![forbid(unsafe_code)]\n//! Collapses repeated probes.\n//! Second line.\n\nuse std::fmt;\n//! late\n";
    assert_eq!(scoring::extract_doc_header(rust), "Collapses repeated probes.\nSecond line.");
    let python = "#!/usr/bin/env python\n# -*- coding: utf-8 -*-\nfrom __future__ import annotations\n\"\"\"Probe loop.\n\nStops repeated probes.\n\"\"\"\nimport os\n";
    assert_eq!(scoring::extract_doc_header(python), "Probe loop.\nStops repeated probes.");
    assert_eq!(scoring::extract_doc_header("'''One line doc.'''\nimport os\n"), "One line doc.");
    let ts = "/**\n * Copyright 2024 Acme Inc.\n * SPDX-License-Identifier: MIT\n * Redacts secrets.\n */\nexport function f() {}\n// trailing\n";
    assert_eq!(scoring::extract_doc_header(ts), "Redacts secrets.");
    assert_eq!(scoring::extract_doc_header("/* C header. */\n#include <stdio.h>\n// after\n"), "C header.");
    assert_eq!(scoring::extract_doc_header("# Shell probe helpers.\nimport os\n"), "Shell probe helpers.");
    assert_eq!(scoring::extract_doc_header("fn main() {}\n//! late\n"), "");
    assert_eq!(scoring::extract_doc_header(&"//! x\n".repeat(60)).lines().count(), 40);
}

#[test]
fn canonical_stem_maps_each_inflection_to_one_stem_and_skips_short_tokens() {
    let stem = |word: &str| scoring::canonical_stem(word).unwrap_or_else(|| panic!("{word} has no stem"));
    let groups: [&[&str]; 13] = [
        &["command", "commands"],
        &["collapse", "collapsed", "collapsing", "collapses"],
        &["probe", "probes", "probing"],
        &["repeat", "repeating", "repeated"],
        &["pass", "passed", "passes", "passing"],
        &["stability", "stable"],
        &["redact", "redactor", "redaction", "redacted"],
        &["rule", "rules"],
        &["execute", "executor", "execution", "executed"],
        &["policy", "policies"],
        &["cache", "cached", "caches", "caching"],
        &["stop", "stopped", "stopping"],
        &["string", "strings"],
    ];
    for group in groups {
        let first = stem(group[0]);
        for word in group {
            assert_eq!(stem(word), first, "{group:?}");
        }
    }
    let exact = [("stability", "stabl"), ("collapsed", "collaps"), ("validation", "valid"), ("running", "run")];
    for (word, want) in exact {
        assert_eq!(stem(word), want);
    }
    assert_eq!(stem("rules"), "rule");
    for short in ["run", "id", "fn", "parse2", "Foo"] {
        assert_eq!(scoring::canonical_stem(short), None, "{short}");
    }
    assert_eq!(scoring::stem_key("commands").as_deref(), Some("~command"));
}

#[test]
fn stem_keys_are_counted_without_changing_a_fields_length() {
    let prepared = prepare_doc("src/a.rs", Arc::from("commands command"), None, 1024).expect("indexed");
    assert_eq!(prepared.doc.body_len, 2);
    assert_eq!(prepared.body_terms.get("~command"), Some(&1), "only `commands` emits the stem key");
    assert_eq!(prepared.body_terms.get("commands"), Some(&1));
    assert_eq!(prepared.body_terms.get("command"), Some(&1));
    let only = prepare_doc("src/b.rs", Arc::from("command"), None, 1024).expect("indexed");
    assert!(!only.body_terms.contains_key("~command"), "`command` stems to itself, so it posts no ~command key");
}

#[test]
fn stem_and_exact_keys_cover_search_variants() {
    let keys = |word: &str| prepare_doc("src/a.rs", Arc::from(word), None, 1024).expect("indexed").body_terms;
    assert!(!keys("search").contains_key("~search"), "search stems to itself, so it posts no ~search key");
    assert_eq!(keys("searching").get("~search"), Some(&1));
    assert_eq!(keys("searched").get("~search"), Some(&1));
    let mut idx = CodeSearchIndex::new();
    for word in ["search", "searching", "searched"] {
        assert!(idx.upsert_file(format!("src/{word}.rs"), &format!("fn {word}() {{}}\n")));
    }
    for query in ["search", "searching", "searched"] {
        assert_eq!(idx.search(query, 10).len(), 3, "{query}");
    }
}

#[test]
fn ast_backed_doc_keeps_no_fallback_symbols_but_answers_symbol_queries() {
    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/a.rs", "pub fn heron() {}\n"));
    let doc = idx.doc("src/a.rs").expect("indexed");
    assert!(doc.fallback_symbols.is_empty() && doc.fallback_symbol_is_test.is_empty());
    assert_eq!(idx.symbols_in("src/a.rs").iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["heron"]);
    assert!(idx.search("heron", 10).iter().any(|hit| hit.path == "src/a.rs"));
    assert!(idx.upsert_file("src/a.proto", "message Heron {}\n"));
    assert!(idx.doc("src/a.proto").expect("indexed").fallback_symbols.is_empty());
    assert_eq!(idx.symbols_in("src/a.proto").iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Heron"]);

    let slow = format!("pub fn {}() {{}}\n", ast::FORCED_PARSE_TIMEOUT_MARKER);
    ast::set_forced_parse_timeout(true);
    let inserted = idx.upsert_file("src/slow.rs", &slow);
    ast::set_forced_parse_timeout(false);
    assert!(inserted);
    assert!(!idx.doc("src/slow.rs").expect("indexed").fallback_symbols.is_empty());
}

#[test]
fn file_sha256_is_formatted_on_demand_from_compact_bytes() {
    let mut idx = CodeSearchIndex::new();
    let text = "pub fn heron() {}\n";
    assert!(idx.upsert_file("src/a.rs", text));
    let doc = idx.doc("src/a.rs").expect("indexed");
    assert!(doc.sha256_str.get().is_none());
    assert_eq!(idx.file_sha256_bytes("src/a.rs"), doc.sha256);
    let want = crate::sha256::sha256_prefixed(text.as_bytes());
    assert_eq!(idx.file_sha256("src/a.rs"), Some(want.as_str()));
    assert!(doc.sha256_str.get().is_some());
}

#[test]
fn shrink_to_fit_reduces_estimated_heap_without_losing_docs() {
    let mut idx = CodeSearchIndex::new();
    for i in 0..200 {
        assert!(idx.upsert_file(format!("src/f{i}.rs"), &format!("fn unique{i}() {{}} // token{i} filler{i}\n")));
    }
    let before = idx.estimated_heap_bytes();
    idx.shrink_to_fit();
    assert!(idx.estimated_heap_bytes() < before, "{} !< {}", idx.estimated_heap_bytes(), before);
    assert_eq!(idx.len(), 200);
    assert!(idx.search("unique42", 5).iter().any(|hit| hit.path == "src/f42.rs"));
}

#[test]
fn prose_stopwords_drop_only_from_a_long_query_with_content_left() {
    let exact = |query: &str| scoring::plan_query(query).concepts.into_iter().map(|c| c.exact).collect::<Vec<_>>();
    assert_eq!(exact("stop repeating probes after tests already pass"), ["stop", "repeating", "probes", "tests", "pass"]);
    assert_eq!(exact("move into from the cache"), ["move", "cache"]);
    assert_eq!(exact("into"), ["into"]);
    assert_eq!(exact("from the cache"), ["from", "the", "cache"]);
    assert_eq!(exact("after_edit"), ["afteredit", "after", "edit"]);
    assert_eq!(exact("the into from after"), ["the", "into", "from", "after"]);
    assert_eq!(scoring::plan_query("command commands").concepts.len(), 1);
}

#[test]
fn generic_test_words_ask_for_tests_only_in_a_short_query() {
    assert!(!scoring::query_wants_tests("stop repeating probes after tests already pass"));
    assert!(scoring::query_wants_tests("unit tests"));
    assert!(scoring::query_wants_tests("test_foo"));
    assert!(scoring::query_wants_tests("mock the probe runner for every host"));
}

#[test]
fn coverage_multiplier_falls_off_with_the_share_of_concepts_matched() {
    let cases = [(0b1111, 4, 1.0), (0b0111, 4, 0.78125), (0b0011, 4, 0.625), (0b0001, 4, 0.53125), (0b1, 1, 1.0)];
    for (mask, total, want) in cases {
        assert!((scoring::coverage_multiplier(mask, total) - want).abs() < 1e-9, "{mask:b}/{total}");
    }
}

#[test]
fn a_longer_file_covering_every_concept_outranks_a_shorter_one_covering_two() {
    let mut covering = "//! Collapses repeating probes into a single command.\n".to_owned();
    for i in 0..25 {
        covering.push_str(&format!("fn helper_{i}(width: u32) -> u32 {{\n    width + {i}\n}}\n"));
    }
    let mut idx = CodeSearchIndex::new();
    idx.upsert_file("src/dedupe.rs", &covering);
    idx.upsert_file("src/short.rs", "fn run() {\n    let probe = 1;\n    let commands = probe;\n}\n");
    for name in ["alpha", "beta", "gamma", "delta"] {
        idx.upsert_file(format!("src/{name}.rs"), &format!("pub fn {name}_value() -> u32 {{ 7 }}\n"));
    }

    let hits = idx.search("collapse repeated probe commands", 5);
    let paths: Vec<&str> = hits.iter().map(|hit| hit.path.as_str()).collect();
    assert_eq!(paths, ["src/dedupe.rs", "src/short.rs"], "{hits:?}");
    assert!(hits[0].snippet.contains("Collapses"), "{hits:?}");
}
/// Each field index's `(total_tokens, doc_count, distinct terms)`, every posting checked sorted and non-empty.
fn field_stats(idx: &CodeSearchIndex) -> [(usize, usize, usize); 5] {
    [&idx.prod_symbol_index, &idx.test_symbol_index, &idx.path_index, &idx.doc_header_index, &idx.body_index]
        .map(intern::FieldIndex::stats)
}

/// The document frequency of `term` in each field index.
fn field_dfs(idx: &CodeSearchIndex, term: &str) -> [usize; 5] {
    let id = idx.interner.lookup(term);
    [&idx.prod_symbol_index, &idx.test_symbol_index, &idx.path_index, &idx.doc_header_index, &idx.body_index]
        .map(|field| id.and_then(|id| field.posting(id)).map_or(0, <[_]>::len))
}

/// What a search answers, its scores to the bit, so two indexes holding the same files rank them identically.
fn ranking(idx: &CodeSearchIndex, query: &str) -> Vec<(String, u64)> {
    idx.search(query, 20).into_iter().map(|hit| (hit.path, hit.score.to_bits())).collect()
}

// Phase 2C: interned postings keep `len`, field totals, df and BM25 scores exact through overwrite, remove and
// re-insert, and match an index built fresh in another order.
#[test]
fn interned_postings_stay_exact_through_overwrite_remove_and_reinsert() {
    let files = [
        ("src/parser.rs", "//! Parses heron configs.\npub fn parse_config(input: &str) -> Config { todo!() }\n"),
        ("src/heron.rs", "pub struct Heron;\nimpl Heron {\n    pub fn parse(&self) -> u32 { 7 }\n}\n"),
        ("tests/heron_test.rs", "#[test]\nfn parses_heron() { assert_eq!(parse_config(\"x\"), 1); }\n"),
        ("guide/notes.txt", "heron config parse notes parsing configs\n"),
    ];
    let queries = ["heron", "parse config", "parsing herons configs", "Heron::parse"];
    let snapshot = |idx: &CodeSearchIndex| {
        let dfs: Vec<[usize; 5]> = ["heron", "parse", "config", "~config", "~pars"].map(|t| field_dfs(idx, t)).to_vec();
        let ranks: Vec<_> = queries.iter().map(|q| ranking(idx, q)).collect();
        (idx.len(), field_stats(idx), dfs, ranks)
    };
    let mut idx = CodeSearchIndex::new();
    for (path, text) in files {
        assert!(idx.upsert_file(path, text));
    }
    let base = snapshot(&idx);
    assert_eq!(base.0, 4);
    assert!(base.3.iter().all(|ranks| !ranks.is_empty()), "{base:?}");
    let terms = idx.interner.len();

    assert!(idx.upsert_file(files[1].0, files[1].1));
    assert_eq!(snapshot(&idx), base, "overwrite with the same text");
    assert_eq!(idx.interner.len(), terms);
    assert!(idx.upsert_file(files[0].0, "pub fn unrelated_walrus() {}\n"));
    assert_ne!(snapshot(&idx), base);
    let grown = idx.interner.len();
    assert!(grown > terms);
    assert!(idx.upsert_file(files[0].0, files[0].1));
    assert_eq!(snapshot(&idx), base, "overwrite and restore");
    assert!(idx.remove_file(files[2].0));
    assert_eq!(idx.len(), 3);
    assert!(idx.upsert_file(files[2].0, files[2].1));
    assert_eq!(snapshot(&idx), base, "remove and re-insert");
    assert_eq!(idx.interner.len(), grown, "a known term keeps its id, and a gone one is never reused");

    let mut fresh = CodeSearchIndex::new();
    for (path, text) in files.iter().rev() {
        assert!(fresh.upsert_file(*path, text));
    }
    assert_eq!(snapshot(&fresh), base, "a fresh index in another order");

    for (path, _) in files {
        assert!(idx.remove_file(path));
    }
    assert_eq!(field_stats(&idx), [(0, 0, 0); 5]);
    assert!(idx.search("heron", 5).is_empty());
}

// Phase 2C: a one-field, one-term score equals BM25 worked by hand, bit for bit.
#[test]
fn a_body_only_term_scores_exactly_the_bm25_formula() {
    let mut idx = CodeSearchIndex::new();
    idx.upsert_file("notes/a.txt", "let qux = qux;\n");
    idx.upsert_file("notes/b.txt", "let foo = 1;\n");
    idx.upsert_file("notes/c.txt", "let bar = baz + 2;\n");
    let hits = idx.search("qux", 5);
    assert_eq!(hits.len(), 1, "{hits:?}");

    let CodeSearchConfig { k1, b, body_weight, .. } = CodeSearchConfig::default();
    let (n, df, tf, dl) = (3.0_f64, 1.0_f64, 2.0_f64, 3.0_f64);
    let avgdl = 10.0 / 3.0;
    assert_eq!(field_stats(&idx)[4].0, 10);
    let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
    let denom = tf + k1 * (1.0 - b + b * (dl / avgdl));
    let want = 1.0 * (body_weight * 1.0) * idf * (tf * (k1 + 1.0)) / denom;
    assert_eq!(hits[0].score.to_bits(), want.to_bits(), "{} != {want}", hits[0].score);
}

// Phase 2C: a file with more distinct body tokens than MAX_UNIQUE_BODY_TOKENS posts at most that many, keeps its
// exact body length, and is still found first by its symbol and doc header.
#[test]
fn body_terms_cap_at_max_unique_while_the_length_and_other_fields_stay_exact() {
    let mut content = "//! Pelican ledger reconciliation.\npub fn reconcile_pelican_ledger() {}\n".to_owned();
    for line in 0..250 {
        let words: Vec<String> = (0..100).map(|i| format!("w{}", line * 100 + i)).collect();
        content.push_str(&format!("// {}\n", words.join(" ")));
    }
    let prepared = prepare_doc("src/ledger.rs", Arc::from(content.as_str()), None, 1 << 20).expect("indexed");
    assert!(prepared.body_terms.len() <= MAX_UNIQUE_BODY_TOKENS, "{}", prepared.body_terms.len());
    assert_eq!(prepared.body_terms.len(), MAX_UNIQUE_BODY_TOKENS);
    assert_eq!(prepared.doc.body_len, tokenize_code(&content).len());
    assert!(prepared.body_terms.contains_key("pelican") && prepared.body_terms.contains_key("w0"));
    assert!(!prepared.body_terms.contains_key("w24999"), "the first tokens in text order are kept");
    assert!(prepared.prod_symbol_terms.contains_key("reconcilepelicanledger"));
    assert!(prepared.doc_header_terms.contains_key("reconciliation"));

    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_prepared(prepared));
    idx.upsert_file("src/other.rs", "pub fn pelican_count() -> u32 { 1 }\n// ledger\n");
    idx.upsert_file("src/third.rs", "fn reconcile() {}\n");
    assert_eq!(field_stats(&idx)[4].0, tokenize_code(&content).len() + 10);
    for query in ["reconcile_pelican_ledger", "pelican ledger reconciliation"] {
        let hits = idx.search(query, 5);
        assert_eq!(hits.first().map(|hit| hit.path.as_str()), Some("src/ledger.rs"), "{query}: {hits:?}");
    }
}

// Phase 2C: one term in the path, a symbol, the doc header and the body is interned once, and the table holds
// exactly the distinct keys of the five fields.
#[test]
fn the_interner_shares_one_term_id_across_all_five_fields() {
    let text = "//! Heron docs.\npub fn heron() {}\n#[test]\nfn heron_check() {}\n// heron body\n";
    let prepared = prepare_doc("src/heron.rs", Arc::from(text), None, 1024).expect("indexed");
    let fields = [
        &prepared.prod_symbol_terms,
        &prepared.test_symbol_terms,
        &prepared.path_terms,
        &prepared.doc_header_terms,
        &prepared.body_terms,
    ];
    let distinct: std::collections::HashSet<String> = fields.iter().flat_map(|terms| terms.keys().cloned()).collect();
    assert!(fields.iter().all(|terms| terms.contains_key("heron")), "{fields:?}");

    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_prepared(prepared));
    assert_eq!(idx.interner.len(), distinct.len());
    let id = idx.interner.lookup("heron").expect("interned");
    let doc = &idx.docs[&idx.path_to_id["src/heron.rs"]];
    for ids in [&doc.prod_symbol_ids, &doc.test_symbol_ids, &doc.path_ids, &doc.doc_header_ids, &doc.body_ids] {
        assert_eq!(ids.iter().filter(|&&t| t == id).count(), 1, "{ids:?}");
    }
    assert_eq!(field_dfs(&idx, "heron"), [1; 5]);
}

// Single-doc postings stay inline: `One` allocates nothing, a second doc upgrades to sorted `Many`, and
// removing back down to one doc downgrades to `One` again, freeing the vector.
#[test]
fn posting_list_stays_inline_for_one_doc_and_frees_its_vec_on_downgrade() {
    let mut posting = intern::PostingList::One((7, 3));
    assert!(matches!(&posting, intern::PostingList::One((7, 3))));
    assert_eq!((posting.len(), posting.heap_bytes()), (1, 0));
    assert_eq!(posting.as_slice(), &[(7, 3)]);
    posting.upsert(7, 5);
    assert!(matches!(&posting, intern::PostingList::One((7, 5))), "same doc updates in place: {posting:?}");
    assert_eq!(posting.heap_bytes(), 0);
    posting.upsert(3, 1);
    assert!(matches!(&posting, intern::PostingList::Many(_)), "second doc upgrades: {posting:?}");
    assert_eq!(posting.as_slice(), &[(3, 1), (7, 5)], "upgrade keeps sorted DocId order");
    assert!(posting.heap_bytes() > 0);
    posting.upsert(9, 2);
    posting.upsert(7, 8);
    assert_eq!(posting.as_slice(), &[(3, 1), (7, 8), (9, 2)]);
    assert!(!posting.remove(3));
    assert_eq!(posting.as_slice(), &[(7, 8), (9, 2)]);
    assert!(!posting.remove(9));
    assert!(matches!(&posting, intern::PostingList::One((7, 8))), "one left downgrades: {posting:?}");
    assert_eq!((posting.len(), posting.heap_bytes()), (1, 0), "downgrade frees the Vec");
    assert!(posting.remove(7), "removing the last doc drops the entry");
    let mut other = intern::PostingList::One((1, 1));
    assert!(!other.remove(2));
    assert_eq!(other.as_slice(), &[(1, 1)]);
}

#[test]
fn field_and_interner_estimated_heap_bytes_track_postings() {
    let mut interner = intern::TermInterner::default();
    assert_eq!(interner.estimated_heap_bytes(), 0);
    let mut field = intern::FieldIndex::default();
    assert_eq!(field.estimated_heap_bytes(), 0);
    let mut terms = std::collections::HashMap::new();
    terms.insert("heron".to_owned(), 2);
    let ids = field.add_doc(10, &terms, 2, &mut interner);
    assert!(interner.estimated_heap_bytes() > 0);
    let single = field.estimated_heap_bytes();
    assert!(single > 0, "map buckets count even for an inline posting");
    assert_eq!(field.posting(ids[0]), Some(&[(10, 2)][..]));
    let ids2 = field.add_doc(4, &terms, 2, &mut interner);
    assert_eq!(ids2, ids);
    assert_eq!(field.posting(ids[0]), Some(&[(4, 2), (10, 2)][..]), "second doc upgrades, sorted");
    let many = field.estimated_heap_bytes();
    assert!(many > single, "the Many Vec adds heap bytes: {many} !> {single}");
    field.remove_doc(4, &ids2, 2);
    assert_eq!(field.posting(ids[0]), Some(&[(10, 2)][..]));
    assert_eq!(field.estimated_heap_bytes(), single, "back to inline One: no Vec heap bytes");
    field.remove_doc(10, &ids, 2);
    assert_eq!(field.posting(ids[0]), None, "last doc removed drops the entry");
}

#[test]
fn content_deflates_above_256_bytes_and_stays_raw_at_or_below() {
    let big = "pub fn heron_wading() { let nest = 1; }\n".repeat(40);
    let small = "pub fn tiny() {}\n";
    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/big.rs", &big));
    assert!(idx.upsert_file("src/small.rs", small));

    let doc = idx.doc("src/big.rs").expect("indexed");
    assert!(matches!(doc.content, CompressedContent::Deflate { .. }));
    assert!(doc.content.heap_bytes() < big.len(), "{} !< {}", doc.content.heap_bytes(), big.len());
    assert_eq!(idx.file_raw_len("src/big.rs"), Some(big.len()));
    assert_eq!(idx.file_content("src/big.rs").as_deref(), Some(big.as_str()));
    assert_eq!(idx.file_content_arc("src/big.rs").as_deref(), Some(big.as_str()));
    assert!(idx.search("heron_wading", 1)[0].snippet.contains("heron_wading"));

    assert!(matches!(idx.doc("src/small.rs").expect("indexed").content, CompressedContent::Raw(_)));
    let (first, second) = (idx.file_content_arc("src/small.rs"), idx.file_content_arc("src/small.rs"));
    assert!(Arc::ptr_eq(&first.expect("held"), &second.expect("held")), "a raw file shares its Arc");
    assert!(idx.has_file("src/big.rs") && !idx.has_file("src/missing.rs"));
}

#[test]
fn caller_check_reads_only_candidates_but_misses_no_mention() {
    let alias = "use crate::text::parse as p;\n\nfn run() -> usize {\n    p(\"x\")\n}\n";
    // Over the body's distinct-token cap, so the mention after it is not in the postings.
    let capped: String = (0..MAX_UNIQUE_BODY_TOKENS + 100).map(|i| format!("w{i} ")).collect::<String>() + "\nsee parse here\n";
    let lock = format!("# lock file, long enough to be deflated {}\nname = \"parse\"\n", "x".repeat(300));
    let files = [
        ("src/text.rs", CHECK_TEXT),
        ("src/alias.rs", alias),
        ("src/other.rs", "pub fn unrelated() -> usize {\n    7\n}\n"),
        ("notes/capped.txt", capped.as_str()),
        ("Cargo.lock", lock.as_str()),
    ];
    let idx = graph_index(&files);
    assert!(idx.doc("notes/capped.txt").expect("indexed").body_truncated);
    assert!(idx.doc("Cargo.lock").expect("indexed").body_truncated);
    assert!(!idx.doc("src/other.rs").expect("indexed").body_truncated);

    let def = def_in(&idx, "src/text.rs", "parse");
    let allowed: std::collections::HashSet<&str> = files.iter().map(|f| f.0).collect();
    let mut candidates: Vec<&str> =
        idx.census_candidates("src/text.rs", &def, &SymbolGraph::default(), &allowed).iter().map(|d| d.path.as_str()).collect();
    candidates.sort_unstable();
    assert_eq!(candidates, ["Cargo.lock", "notes/capped.txt", "src/alias.rs", "src/text.rs"]);

    let bare = idx.caller_check("src/text.rs", &def, &SymbolGraph::default(), |_| true);
    assert_eq!(bare.scanned_files, 5, "every admitted file counts, read or not");
    assert_eq!(
        sites(&bare),
        vec![
            ("Cargo.lock", 2, FrontierReason::MacroOrUnparsed),
            ("notes/capped.txt", 2, FrontierReason::MacroOrUnparsed),
            ("src/alias.rs", 4, FrontierReason::UnaccountedCall),
        ]
    );

    // A rejected path is neither counted nor read.
    let some = idx.caller_check("src/text.rs", &def, &SymbolGraph::default(), |p| p != "Cargo.lock" && p != "notes/capped.txt");
    assert_eq!(some.scanned_files, 3);
    assert_eq!(sites(&some), vec![("src/alias.rs", 4, FrontierReason::UnaccountedCall)]);
}

#[test]
fn caller_check_keeps_a_file_mixing_ascii_and_non_ascii_letters_open() {
    let usage = "parseを呼び出す\n";
    let idx = graph_index(&[("src/text.rs", CHECK_TEXT), ("notes/usage.txt", usage)]);
    assert!(idx.doc("notes/usage.txt").expect("indexed").body_truncated);
    let report = census_of(&idx, "src/text.rs", "parse", GraphCaps::TRACE, |_| true);
    assert_eq!(sites(&report), vec![("notes/usage.txt", 1, FrontierReason::MacroOrUnparsed)]);
}

#[test]
fn bulk_files_and_hash_tokens_post_no_body_terms() {
    for noise in ["Cargo.lock", "web/pnpm-lock.yaml", "go.sum", "a/Logo.SVG", "dist/app.min.js", "dist/app.min.css", "x/y.js.map", "log.ndjson"] {
        assert!(compress::is_body_noise_path(noise), "{noise}");
    }
    for code in ["src/lib.rs", "data/config.json", "min.js", "dist/app.js", "notes/Cargo.lock.md"] {
        assert!(!compress::is_body_noise_path(code), "{code}");
    }
    let hash = "0123456789abcdef".repeat(2);
    assert!(compress::is_hex_hash_token(&hash) && !compress::is_hex_hash_token(&hash[1..]));
    assert!(!compress::is_hex_hash_token(&format!("{}g", &hash[1..])));

    let body = format!("zanzibarcrate {hash}\n");
    let mut idx = CodeSearchIndex::new();
    for path in ["Cargo.lock", "data/crate.json", "src/lib.rs"] {
        assert!(idx.upsert_file(path, &body), "{path}");
    }
    let hits: Vec<String> = idx.search("zanzibarcrate", 10).into_iter().map(|h| h.path).collect();
    assert_eq!(hits, ["data/crate.json", "src/lib.rs"], "the lock file posts no body term");
    assert!(idx.doc("Cargo.lock").expect("indexed").body_truncated);
    assert!(!idx.doc("src/lib.rs").expect("indexed").body_truncated);
    assert!(idx.interner.lookup("zanzibarcrate").is_some());
    assert!(idx.interner.lookup(&hash).is_none(), "a hash-like token is no term");
    assert_eq!(idx.file_content("Cargo.lock").as_deref(), Some(body.as_str()), "its text is still held");
}

#[test]
fn module_declaration_stub_does_not_outrank_or_anchor_over_real_function() {
    let mut source = String::from(
        "use crate::permission::{Action, Decision};\nuse crate::policy::Policy;\n\npub mod permission;\npub mod audit;\n\n",
    );
    for i in 0..20 {
        source.push_str(&format!("// filler line {i}\n"));
    }
    source.push_str("\npub fn decide(action: &Action) -> Decision {\n    Decision::Allow\n}\n");
    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/gate.rs", &source));
    let hit = &idx.search("permission.decide", 5)[0];
    let decide = hit.matched_symbols.iter().position(|s| s.name == "decide").expect("decide matched");
    let permission = hit.matched_symbols.iter().position(|s| s.name == "permission").expect("permission matched");
    assert!(decide < permission, "a substantive symbol outranks a mod stub: {:?}", hit.matched_symbols);
    let line = hit.matched_symbols[decide].start_line;
    assert!(hit.snippet.contains(&format!("L{line}: pub fn decide")), "{}", hit.snippet);
    assert!(!hit.snippet.contains("pub mod permission"), "{}", hit.snippet);
    assert!(!hit.snippet.contains("use crate::permission"), "{}", hit.snippet);

    let mut stub_only = CodeSearchIndex::new();
    assert!(stub_only.upsert_file("src/lib.rs", "pub mod permission;\n"));
    let stub_hits = stub_only.search("permission", 5);
    assert!(!stub_hits.is_empty(), "a lone mod stub still matches");
    assert!(stub_hits[0].matched_symbols.iter().any(|s| s.name == "permission"));
}

#[test]
fn densest_line_skips_import_and_multiline_use_boilerplate() {
    let source = "use crate::baz::helper;\nuse crate::deps::{\n    alpha,\n    baz,\n};\n\npub fn run_bar() { baz(); }\n\npub fn other() { 1; }\n";
    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/lib.rs", source));
    let hit = &idx.search("baz", 5)[0];
    assert!(hit.snippet.contains("fn run_bar") && hit.snippet.contains("baz()"), "{}", hit.snippet);
    assert!(!hit.snippet.contains("use crate::baz"), "{}", hit.snippet);
    assert!(!hit.snippet.contains("use crate::deps"), "{}", hit.snippet);

    let only_imports = "use crate::baz::helper;\nuse crate::alpha::baz;\n";
    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/lib.rs", only_imports));
    let hits = idx.search("baz", 5);
    assert!(!hits.is_empty());
    assert!(!hits[0].snippet.is_empty());
    assert!(hits[0].snippet.contains("L1: use crate::baz"), "{}", hits[0].snippet);
}

#[test]
fn test_only_substantive_symbol_does_not_mask_prod_module_stub_anchor() {
    let source = "pub mod permission;\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn permission_smoke() {}\n}\n";
    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/lib.rs", source));
    let hit = &idx.search("permission", 5)[0];
    assert!(hit.snippet.contains("pub mod permission;"), "{}", hit.snippet);
    assert!(!hit.snippet.contains("permission_smoke"), "{}", hit.snippet);
}

#[test]
fn semicolon_free_multiline_js_import_does_not_mask_following_code() {
    let source = "import {\n  target,\n} from \"./dep\"\n\n\nconst result = target()\n";
    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/app.ts", source));
    let hit = &idx.search("target", 5)[0];
    assert!(hit.snippet.contains("const result = target()"), "{}", hit.snippet);
    assert!(!hit.snippet.contains("import {"), "{}", hit.snippet);
}

fn concept_bit(plan: &scoring::QueryPlan, exact: &str) -> u64 {
    let idx = plan.concepts.iter().position(|c| c.exact == exact).unwrap_or_else(|| panic!("no concept {exact}: {:?}", plan.concepts));
    1u64 << idx
}

#[test]
fn compound_query_masks_and_partial_token_attenuation() {
    let plan = scoring::plan_query("pin_checked");
    let compound = plan.compound.expect("single compound identifier query");
    assert_eq!(compound.subtoken_mask.count_ones(), 2);
    assert_eq!(compound.compound_mask.count_ones(), 1);
    assert_eq!(compound.compound_mask & compound.subtoken_mask, 0);
    let total = plan.concepts.len();
    let pin = concept_bit(&plan, "pin");
    let checked = concept_bit(&plan, "checked");
    let whole = concept_bit(&plan, "pinchecked");
    let base_one = scoring::coverage_multiplier(pin, total);
    assert!(base_one > 0.0);
    assert!((plan.score_coverage_multiplier(pin) - base_one * 0.25).abs() < 1e-9);
    let base_two = scoring::coverage_multiplier(pin | checked, total);
    assert!((plan.score_coverage_multiplier(pin | checked) - base_two).abs() < 1e-9);
    let all = whole | pin | checked;
    assert!((plan.score_coverage_multiplier(all) - 1.0).abs() < 1e-9);
    assert!((plan.score_coverage_multiplier(whole) - scoring::coverage_multiplier(whole, total)).abs() < 1e-9);

    let plan = scoring::plan_query("HttpHostAdmit");
    let compound = plan.compound.expect("PascalCase compound identifier query");
    assert_eq!(compound.subtoken_mask.count_ones(), 3);
    assert_eq!(compound.compound_mask.count_ones(), 1);
    assert_eq!(compound.compound_mask & compound.subtoken_mask, 0);
    let total = plan.concepts.len();
    let http = concept_bit(&plan, "http");
    let host = concept_bit(&plan, "host");
    let admit = concept_bit(&plan, "admit");
    let base_one = scoring::coverage_multiplier(http, total);
    assert!((plan.score_coverage_multiplier(http) - base_one / 9.0).abs() < 1e-9);
    let base_two = scoring::coverage_multiplier(http | host, total);
    assert!((plan.score_coverage_multiplier(http | host) - base_two * 4.0 / 9.0).abs() < 1e-9);
    let base_three = scoring::coverage_multiplier(http | host | admit, total);
    assert!((plan.score_coverage_multiplier(http | host | admit) - base_three).abs() < 1e-9);
}

#[test]
fn non_compound_queries_keep_plain_coverage_multiplier() {
    for query in [
        "egress",
        "foo_foo",
        "check_checked",
        "foo::bar",
        "src/foo_bar.rs",
        "code_search/",
        "::HttpHostAdmit",
        "request_s",
        "enforce outbound http egress allow deny rules",
    ] {
        let plan = scoring::plan_query(query);
        assert!(plan.compound.is_none(), "{query}: {:?}", plan.compound);
        let total = plan.concepts.len();
        for mask in [0u64, 1, 0b11, 0b111, 0b10101] {
            assert_eq!(
                plan.score_coverage_multiplier(mask).to_bits(),
                scoring::coverage_multiplier(mask, total).to_bits(),
                "{query}: mask {mask:b}"
            );
        }
    }
    for query in ["pin_checked()", "`pin_checked`"] {
        assert!(scoring::plan_query(query).compound.is_some(), "{query}");
    }
}

#[test]
fn compound_partial_subtoken_hit_is_attenuated_below_full_subtoken_match() {
    let mut idx = CodeSearchIndex::new();
    let both = "pub fn verify_pin_state(pin: u32) -> bool {\n    let checked = pin != 0;\n    let guard = pin + 1;\n    checked && guard > 0\n}\n";
    let mut pin_only = String::new();
    for i in 0..30 {
        pin_only.push_str(&format!("pub fn _protoc_gen_es_pin_{i}() -> u32 {{\n    let _protoc_gen_es_pin = {i};\n    _protoc_gen_es_pin + {i}\n}}\n"));
    }
    assert!(idx.upsert_file("src/both.rs", both));
    assert!(idx.upsert_file("src/pin_only.rs", &pin_only));
    let hits = idx.search("pin_checked", 10);
    assert!(!hits.is_empty());
    assert_eq!(hits[0].path, "src/both.rs", "{hits:?}");
    let b = hits.iter().find(|h| h.path == "src/pin_only.rs").expect("pin-only file matches pin");
    assert!(hits[0].score > b.score, "both={} pin_only={}", hits[0].score, b.score);
    assert!(b.score < hits[0].score * 0.5, "attenuated: both={} pin_only={}", hits[0].score, b.score);
}

#[test]
fn compound_three_subtoken_partial_hit_is_outranked_by_all_three() {
    let mut idx = CodeSearchIndex::new();
    let all = "pub fn check_request(http: &str, host: &str) -> bool {\n    let admit = host.starts_with(http);\n    admit && !host.is_empty()\n}\n";
    let mut http_only = String::new();
    for i in 0..30 {
        http_only.push_str(&format!("pub fn http_helper_{i}(http: &str) -> usize {{\n    let http = http.len();\n    http + {i}\n}}\n"));
    }
    assert!(idx.upsert_file("src/all.rs", all));
    assert!(idx.upsert_file("src/http_only.rs", &http_only));
    let hits = idx.search("HttpHostAdmit", 10);
    assert!(!hits.is_empty());
    assert_eq!(hits[0].path, "src/all.rs", "{hits:?}");
    let b = hits.iter().find(|h| h.path == "src/http_only.rs").expect("http-only file matches http");
    assert!(hits[0].score > b.score, "all={} http_only={}", hits[0].score, b.score);
}

#[test]
fn single_word_and_multiword_queries_keep_their_rankings() {
    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/dense.rs", "pub fn egress() { let egress = 1; egress + 1; }\n"));
    assert!(idx.upsert_file("src/sparse.rs", "//! Egress notes.\npub fn other() {}\n"));
    let single = idx.search("egress", 10);
    assert_eq!(single.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(), ["src/dense.rs", "src/sparse.rs"]);
    assert!(single[0].score > single[1].score);
    assert!(scoring::plan_query("egress").compound.is_none());

    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/full.rs", "pub fn deny() { let allow = 1; let outbound = allow; deny_egress(outbound); }\n"));
    assert!(idx.upsert_file("src/partial.rs", "pub fn allow_only() { let allow = 1; allow; }\n"));
    let multi = idx.search("enforce outbound http egress allow deny rules", 10);
    assert_eq!(multi.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(), ["src/full.rs", "src/partial.rs"]);
    assert!(multi[0].score > multi[1].score);
    assert!(scoring::plan_query("enforce outbound http egress allow deny rules").compound.is_none());
}

