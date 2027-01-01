//! Error-tolerant tree-sitter extraction for `code_search`: per source file, the structural symbols (with their
//! container and test flag), the imports (with aliases) and the call and type references, each read from the
//! syntax tree. Comments and string literals are never walked, so a call written in either is no reference.
//!
//! Panic-free: an unrecognized extension, an empty, oversized or binary file, a grammar that fails to load or a
//! parse that runs past its time limit yields an empty [`AstFileAnalysis`]; a malformed file yields what
//! tree-sitter's error recovery keeps.

use std::cell::{Cell, RefCell};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tree_sitter::{Node, ParseOptions, ParseState, Parser, Tree};

use super::ast_langs;
use super::symbols::{SymbolDef, SymbolKind};

#[path = "proto_wgsl.rs"]
mod proto_wgsl;

/// Files above this size are not parsed; it matches the index's default `max_file_bytes`.
const MAX_AST_BYTES: usize = 1_048_576;

/// Wall-clock limit on one file's parse: 250 ms accommodates ~100 KB files under parallel rayon cold walks while
/// still bounding adversarial inputs.
const PARSE_TIMEOUT_MICROS: u64 = 250_000;

/// Files larger than this (`128 KiB`) drop the thread-local parser after parsing because
/// `ts_parser_reset` retains high-water C buffers; only `ts_parser_delete` (via `Drop`) releases them.
const LARGE_PARSE_DROP_BYTES: usize = 128 * 1024;

thread_local! {
    /// This thread's parser for each language it has parsed, so the grammar is loaded once and not per file.
    static PARSERS: RefCell<HashMap<AstLang, Parser>> = RefCell::new(HashMap::new());
    /// What [`last_parse_timed_out`] answers on this thread.
    static LAST_PARSE_TIMED_OUT: Cell<bool> = const { Cell::new(false) };
}

#[cfg(any(test, feature = "test-support"))]
static FORCED_PARSE_TIMEOUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Content marker that forces a timeout in `parse_bounded` while it is enabled (tests only).
#[cfg(any(test, feature = "test-support"))]
pub const FORCED_PARSE_TIMEOUT_MARKER: &str = "toshi_forced_parse_timeout_marker";

/// Deterministically make a parse of content holding [`FORCED_PARSE_TIMEOUT_MARKER`] report a timeout (tests only).
#[cfg(any(test, feature = "test-support"))]
pub fn set_forced_parse_timeout(forced: bool) {
    FORCED_PARSE_TIMEOUT.store(forced, std::sync::atomic::Ordering::Relaxed);
}

/// A structural symbol with its enclosing type and whether it is test code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedSymbol {
    pub def: SymbolDef,
    /// The enclosing `impl` target, struct, trait, class or interface, or a Go method's receiver type.
    pub container: Option<String>,
    pub is_test: bool,
}

/// One name a file imports: `local_name` is the name the file uses, `imported_name` the name in `module_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportEntry {
    pub local_name: String,
    pub imported_name: String,
    pub module_path: String,
    /// A Rust `use` with a visibility, such as `pub use`.
    #[serde(default)]
    pub is_reexport: bool,
    /// 1-based line of the importing statement.
    #[serde(default)]
    pub line: usize,
}

/// One reference site: a call, method call, instantiation or type reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefSite {
    pub target_name: String,
    /// A static receiver hint: the path qualifier (`Foo::parse` → `Foo`), the object (`obj.parse` → `obj`), or for
    /// `self`/`this` the enclosing container's name (`"self"` outside one).
    pub receiver: Option<String>,
    /// Index into [`AstFileAnalysis::symbols`] of the innermost enclosing symbol.
    pub enclosing_symbol: Option<usize>,
    /// 1-based line of the referenced name.
    pub line: usize,
    pub is_call: bool,
    pub is_in_test: bool,
    /// The enclosing type or `impl` block declares that it implements or extends the target: `Handler` in
    /// `impl Handler for Foo`, `class Foo implements Handler` or `class Foo(Handler)`.
    #[serde(default)]
    pub is_implements: bool,
}

/// Everything one file yields, in document order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstFileAnalysis {
    pub symbols: Vec<IndexedSymbol>,
    pub imports: Vec<ImportEntry>,
    pub refs: Vec<RefSite>,
}

/// The tree-sitter languages `code_search` parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AstLang {
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Go,
    C,
    Java,
    Cpp,
    CSharp,
    Php,
    Ruby,
    Kotlin,
    Swift,
}

impl AstLang {
    #[cfg(test)]
    pub const ALL: [AstLang; 14] = [
        AstLang::Rust,
        AstLang::TypeScript,
        AstLang::Tsx,
        AstLang::JavaScript,
        AstLang::Python,
        AstLang::Go,
        AstLang::C,
        AstLang::Java,
        AstLang::Cpp,
        AstLang::CSharp,
        AstLang::Php,
        AstLang::Ruby,
        AstLang::Kotlin,
        AstLang::Swift,
    ];

    /// The language a path's extension names, if supported.
    pub fn from_path(path: &str) -> Option<Self> {
        let (_, ext) = file_name(path).rsplit_once('.')?;
        Some(match ext.to_ascii_lowercase().as_str() {
            "rs" => AstLang::Rust,
            "ts" => AstLang::TypeScript,
            "tsx" => AstLang::Tsx,
            "js" | "jsx" | "mjs" | "cjs" => AstLang::JavaScript,
            "py" | "pyi" => AstLang::Python,
            "go" => AstLang::Go,
            "c" | "h" => AstLang::C,
            "java" => AstLang::Java,
            "cc" | "cpp" | "cxx" | "hpp" | "hxx" | "hh" => AstLang::Cpp,
            "cs" => AstLang::CSharp,
            "php" => AstLang::Php,
            "rb" => AstLang::Ruby,
            "kt" | "kts" => AstLang::Kotlin,
            "swift" => AstLang::Swift,
            _ => return None,
        })
    }

    /// A stable short name, used in cache file names.
    pub fn as_str(self) -> &'static str {
        match self {
            AstLang::Rust => "rust",
            AstLang::TypeScript => "ts",
            AstLang::Tsx => "tsx",
            AstLang::JavaScript => "js",
            AstLang::Python => "py",
            AstLang::Go => "go",
            AstLang::C => "c",
            AstLang::Java => "java",
            AstLang::Cpp => "cpp",
            AstLang::CSharp => "csharp",
            AstLang::Php => "php",
            AstLang::Ruby => "ruby",
            AstLang::Kotlin => "kotlin",
            AstLang::Swift => "swift",
        }
    }

    /// The pinned grammar.
    pub fn grammar(self) -> tree_sitter::Language {
        match self {
            AstLang::Rust => tree_sitter_rust::LANGUAGE.into(),
            AstLang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            AstLang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            AstLang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            AstLang::Python => tree_sitter_python::LANGUAGE.into(),
            AstLang::Go => tree_sitter_go::LANGUAGE.into(),
            AstLang::C => tree_sitter_c::LANGUAGE.into(),
            AstLang::Java => tree_sitter_java::LANGUAGE.into(),
            AstLang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            AstLang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            AstLang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
            AstLang::Ruby => tree_sitter_ruby::LANGUAGE.into(),
            AstLang::Kotlin => tree_sitter_kotlin_ng::LANGUAGE.into(),
            AstLang::Swift => tree_sitter_swift::LANGUAGE.into(),
        }
    }

    /// True for the TypeScript, TSX and JavaScript grammars, which share their node kinds.
    pub(super) fn is_js_family(self) -> bool {
        matches!(self, AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript)
    }
}

/// Whether the path supports structural analysis via a grammar, SFC mapping or native scanner.
pub fn is_parseable_path(path: &str) -> bool {
    AstLang::from_path(path).is_some()
        || super::sfc::is_sfc_path(path)
        || proto_wgsl::is_proto_or_wgsl_path(path)
}

/// Parses `content` as the language `path`'s extension names and extracts its symbols, imports and references.
pub fn analyze_file(path: &str, content: &str) -> AstFileAnalysis {
    let (analysis, timed_out) = analyze_file_checked(path, content);
    LAST_PARSE_TIMED_OUT.with(|flag| flag.set(timed_out));
    analysis
}

/// Whether this thread's last [`analyze_file`] ran past the per-file parse timeout (`PARSE_TIMEOUT_MICROS`).
/// The empty answer of such a parse says nothing of the content, so it must not be kept for it.
pub fn last_parse_timed_out() -> bool {
    LAST_PARSE_TIMED_OUT.with(Cell::get)
}

/// [`analyze_file`], with whether the parse ran past its time limit.
fn analyze_file_checked(path: &str, content: &str) -> (AstFileAnalysis, bool) {
    if content.trim().is_empty()
        || content.len() > MAX_AST_BYTES
        || content.as_bytes().contains(&0)
        || super::ingest_guard::is_minified_or_pathological(content)
    {
        return (AstFileAnalysis::default(), false);
    }
    let Some(lang) = AstLang::from_path(path) else {
        if super::sfc::is_sfc_path(path) {
            return analyze_sfc_checked(path, content);
        }
        if proto_wgsl::is_proto_or_wgsl_path(path) {
            return (proto_wgsl::analyze_proto_or_wgsl(path, content), false);
        }
        return (AstFileAnalysis::default(), false);
    };
    let mut timed_out = false;
    let Some(tree) = parse_with_pool(lang, content, &mut timed_out) else {
        return (AstFileAnalysis::default(), timed_out);
    };
    let ctx = Ctx {
        src: content.as_bytes(),
        lang,
        header: is_c_header(lang, path),
    };
    (Walker::new(is_test_path(lang, path)).run(&ctx, tree.root_node()), false)
}

/// Parse a source-mapped `.astro`, `.vue`, or `.svelte` file by extracting its script/frontmatter
/// blocks, template expressions, and component references and remapping all lines to 1-based SFC lines.
fn analyze_sfc_checked(path: &str, content: &str) -> (AstFileAnalysis, bool) {
    let Some(doc) = super::sfc::extract_sfc(path, content) else {
        return (AstFileAnalysis::default(), false);
    };
    let file_test = is_test_file_path(path);
    let orig_starts = super::sfc::line_starts(content);
    let mut merged = AstFileAnalysis::default();
    let mut timed_out = false;

    for block in &doc.scripts {
        let Some(slice) = content.get(block.byte_start..block.byte_end) else {
            continue;
        };
        if slice.trim().is_empty() {
            continue;
        }
        let Some(tree) = parse_with_pool(block.lang, slice, &mut timed_out) else {
            if timed_out {
                return (AstFileAnalysis::default(), true);
            }
            continue;
        };
        let ctx = Ctx {
            src: slice.as_bytes(),
            lang: block.lang,
            header: false,
        };
        let part = Walker::new(file_test).run(&ctx, tree.root_node());
        merge_sfc_part(&mut merged, part, block.start_line.saturating_sub(1), 0);
    }

    if !doc.expressions.is_empty() {
        let mut expr_parser = new_parser(AstLang::Tsx);
        if let Some(parser) = expr_parser.as_mut() {
            for expr in &doc.expressions {
                let Some(parsed) = super::sfc::parse_sfc_expression(parser, content, expr, doc.dialect) else {
                    continue;
                };
                let ctx = Ctx {
                    src: parsed.virtual_src.as_bytes(),
                    lang: AstLang::Tsx,
                    header: false,
                };
                let part = Walker::new(file_test).run(&ctx, parsed.tree.root_node());
                let base_line = super::sfc::line_at(&orig_starts, expr.byte_start);
                merge_sfc_part(&mut merged, part, base_line, 2);
            }
        }
    }

    for comp in &doc.component_refs {
        merged.refs.push(RefSite {
            target_name: comp.name.clone(),
            receiver: comp.receiver.clone(),
            enclosing_symbol: None,
            line: comp.line,
            is_call: true,
            is_in_test: file_test,
            is_implements: false,
        });
    }

    merged.imports.sort_by_key(|imp| imp.line);
    merged.refs.sort_by_key(|r| r.line);
    (merged, false)
}

/// Merge a parsed SFC slice into `merged`, offsetting line numbers by `line_offset` (or
/// `line_offset + line.saturating_sub(wrapper_base)` when `wrapper_base > 0`) and remapping
/// `enclosing_symbol` indices cleanly.
fn merge_sfc_part(merged: &mut AstFileAnalysis, part: AstFileAnalysis, line_base: usize, wrapper_base: usize) {
    let sym_base = merged.symbols.len();
    let remap = |line: usize| -> usize {
        if wrapper_base > 0 {
            line_base + line.saturating_sub(wrapper_base)
        } else {
            line + line_base
        }
    };
    for mut sym in part.symbols {
        sym.def.start_line = remap(sym.def.start_line);
        sym.def.end_line = remap(sym.def.end_line);
        merged.symbols.push(sym);
    }
    for mut imp in part.imports {
        if imp.line > 0 {
            imp.line = remap(imp.line);
        }
        merged.imports.push(imp);
    }
    for mut r in part.refs {
        r.line = remap(r.line);
        r.enclosing_symbol = r.enclosing_symbol.map(|idx| idx + sym_base);
        merged.refs.push(r);
    }
}

fn new_parser(lang: AstLang) -> Option<Parser> {
    let mut parser = Parser::new();
    parser.set_language(&lang.grammar()).ok()?;
    Some(parser)
}

/// Drops every parser this thread holds, so none outlives the walk that made it. A pool in use at the call (a
/// parse running further up this thread's stack) is left for that parse to finish.
pub fn clear_thread_parsers() {
    PARSERS.with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            pool.clear();
        }
    });
}

#[cfg(any(test, feature = "test-support"))]
pub fn thread_parser_count() -> usize {
    PARSERS.with(|cell| cell.borrow().len())
}

/// Parses `content` with this thread's parser for `lang`, or with a parser of its own where the pool is already
/// borrowed. `None` where the grammar doesn't load or the parse runs past [`PARSE_TIMEOUT_MICROS`]; the latter alone
/// sets `timed_out`.
fn parse_with_pool(lang: AstLang, content: &str, timed_out: &mut bool) -> Option<Tree> {
    PARSERS.with(|cell| match cell.try_borrow_mut() {
        Ok(mut pool) => {
            let parser = match pool.entry(lang) {
                Entry::Occupied(held) => held.into_mut(),
                Entry::Vacant(slot) => slot.insert(new_parser(lang)?),
            };
            let tree = parse_bounded(parser, content, timed_out);
            if *timed_out || content.len() > LARGE_PARSE_DROP_BYTES {
                // `ts_parser_reset` keeps high-water C arenas; removing drops the parser (`ts_parser_delete`).
                pool.remove(&lang);
            }
            tree
        }
        Err(_) => parse_bounded(&mut new_parser(lang)?, content, timed_out),
    })
}

fn parse_bounded(parser: &mut Parser, content: &str, timed_out: &mut bool) -> Option<Tree> {
    #[cfg(any(test, feature = "test-support"))]
    if FORCED_PARSE_TIMEOUT.load(std::sync::atomic::Ordering::Relaxed)
        && content.contains(FORCED_PARSE_TIMEOUT_MARKER)
    {
        *timed_out = true;
        parser.reset();
        return None;
    }
    let bytes = content.as_bytes();
    let started = Instant::now();
    let limit = Duration::from_micros(PARSE_TIMEOUT_MICROS);
    let mut within_limit = |_: &ParseState| {
        if started.elapsed() < limit {
            ControlFlow::Continue(())
        } else {
            *timed_out = true;
            ControlFlow::Break(())
        }
    };
    // A cancelled parse resumes where it stopped unless reset, which would carry one file into the next.
    parser.reset();
    let tree = parser.parse_with_options(
        &mut |offset, _| bytes.get(offset..).unwrap_or_default(),
        None,
        Some(ParseOptions::new().progress_callback(&mut within_limit)),
    );
    // Always reset after parse (especially on timeout/abort returning `None`) so partial parser state
    // never leaks into the next file on this thread.
    parser.reset();
    tree
}

/// What the language tables read a node with.
pub(super) struct Ctx<'s> {
    pub src: &'s [u8],
    pub lang: AstLang,
    /// A C or C++ header, whose function prototypes are symbols.
    pub header: bool,
}

impl Ctx<'_> {
    pub fn text(&self, node: Node<'_>) -> &str {
        node.utf8_text(self.src).unwrap_or("")
    }

    pub fn field_text(&self, node: Node<'_>, field: &str) -> Option<&str> {
        node.child_by_field_name(field).map(|n| self.text(n))
    }
}

/// A definition the language tables recognize at one node.
pub(super) struct DefHit {
    pub name: String,
    pub kind: SymbolKind,
    /// The name node, which is no reference.
    pub name_id: Option<usize>,
    /// Symbols nested inside take this definition's name as their container.
    pub scoped: bool,
    /// An explicit container, such as a Go method's receiver type.
    pub container: Option<String>,
    /// A receiver variable naming the container inside this symbol (Go's `func (idx *Index)`).
    pub self_alias: Option<(String, String)>,
    pub test_marked: bool,
}

/// A static receiver hint before the walker resolves `self`/`this` and aliases.
pub(super) enum Recv {
    None,
    SelfRef,
    Name(String),
}

/// A reference the language tables recognize at one node.
pub(super) struct RefHit {
    pub target: String,
    pub receiver: Recv,
    pub line: usize,
    pub is_call: bool,
    /// The enclosing definition declares that it implements or extends the target.
    pub implements: bool,
}

/// The references at one node, the node ids whose subtrees the walker skips, and whether it descends.
pub(super) struct RefOut {
    pub hits: Vec<RefHit>,
    pub skip: Vec<usize>,
    pub descend: bool,
}

impl Default for RefOut {
    fn default() -> Self {
        RefOut {
            hits: Vec::new(),
            skip: Vec::new(),
            descend: true,
        }
    }
}

struct Frame {
    symbol: Option<usize>,
    scope: Option<String>,
    self_alias: Option<(String, String)>,
    is_fn: bool,
    is_test: bool,
}

enum Work<'t> {
    Enter {
        node: Node<'t>,
        parent: &'t str,
        field: Option<&'t str>,
    },
    Exit,
}

struct Walker {
    out: AstFileAnalysis,
    frames: Vec<Frame>,
    skip: HashSet<usize>,
    file_test: bool,
}

impl Walker {
    fn new(file_test: bool) -> Self {
        Walker {
            out: AstFileAnalysis::default(),
            frames: Vec::new(),
            skip: HashSet::new(),
            file_test,
        }
    }

    /// Walks the tree with an explicit stack, so a deeply nested file cannot overflow the thread's stack.
    fn run(mut self, ctx: &Ctx<'_>, root: Node<'_>) -> AstFileAnalysis {
        let mut cursor = root.walk();
        let mut stack = vec![Work::Enter {
            node: root,
            parent: "",
            field: None,
        }];
        let mut children = Vec::new();
        while let Some(work) = stack.pop() {
            let (node, parent, field) = match work {
                Work::Exit => {
                    self.frames.pop();
                    continue;
                }
                Work::Enter { node, parent, field } => (node, parent, field),
            };
            if ast_langs::is_opaque(node.kind()) || self.skip.contains(&node.id()) {
                continue;
            }
            if let Some(imports) = ast_langs::imports(ctx, node) {
                self.out.imports.extend(imports);
                continue;
            }
            let php_namespace = ctx.lang == AstLang::Php && parent == "program" && node.kind() == "namespace_definition";
            if php_namespace {
                // Only a preceding semicolon namespace can still be open at program level.
                self.frames.pop();
            }
            let mut pushed = false;
            if let Some(def) = ast_langs::definition(ctx, node, parent) {
                self.push_def(ctx.lang, def, node);
                // File-scoped namespaces own subsequent siblings, unlike braced namespaces.
                let file_namespace = (ctx.lang == AstLang::CSharp
                    && parent == "compilation_unit"
                    && node.kind() == "file_scoped_namespace_declaration")
                    || (php_namespace && node.child_by_field_name("body").is_none());
                pushed = !file_namespace;
            } else if ast_langs::is_test_block(ctx, node) {
                let symbol = self.enclosing();
                self.frames.push(Frame {
                    symbol,
                    scope: None,
                    self_alias: None,
                    is_fn: false,
                    is_test: true,
                });
                pushed = true;
            }
            let refs = ast_langs::references(ctx, node, parent, field);
            self.skip.extend(refs.skip);
            for hit in refs.hits {
                self.push_ref(hit);
            }
            if pushed {
                stack.push(Work::Exit);
            }
            if !refs.descend {
                continue;
            }
            cursor.reset(node);
            if cursor.goto_first_child() {
                loop {
                    children.push(Work::Enter {
                        node: cursor.node(),
                        parent: node.kind(),
                        field: cursor.field_name(),
                    });
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
            }
            stack.extend(children.drain(..).rev());
        }
        self.out
    }

    fn in_test(&self) -> bool {
        self.file_test || self.frames.last().is_some_and(|f| f.is_test)
    }

    fn enclosing(&self) -> Option<usize> {
        self.frames.iter().rev().find_map(|f| f.symbol)
    }

    /// The container a new symbol takes: the nearest scoped frame, unless a function lies in between.
    /// For a Rust `fn` nested inside another `fn`, records the enclosing function's name so qualified
    /// queries (`outer::cached`) and same-file collision disambiguation work while keeping the short name.
    fn container_for_def(&self, lang: AstLang, kind: SymbolKind) -> Option<String> {
        for frame in self.frames.iter().rev() {
            if frame.scope.is_some() {
                return frame.scope.clone();
            }
            if frame.is_fn {
                if lang == AstLang::Rust && kind == SymbolKind::Function {
                    return frame.symbol.map(|idx| self.out.symbols[idx].def.name.clone());
                }
                return None;
            }
        }
        None
    }

    fn push_def(&mut self, lang: AstLang, def: DefHit, node: Node<'_>) {
        let is_test = self.in_test() || def.test_marked;
        // An out-of-line C++ method has no enclosing class frame for `this`.
        let scope = if lang == AstLang::Cpp && def.kind == SymbolKind::Function {
            def.container.clone()
        } else {
            def.scoped.then(|| def.name.clone())
        };
        let container = def.container.or_else(|| self.container_for_def(lang, def.kind));
        if let Some(id) = def.name_id {
            self.skip.insert(id);
        }
        let index = self.out.symbols.len();
        let is_fn = def.kind == SymbolKind::Function;
        self.out.symbols.push(IndexedSymbol {
            def: SymbolDef {
                name: def.name,
                kind: def.kind,
                start_line: start_line(node),
                end_line: end_line(node),
            },
            container,
            is_test,
        });
        self.frames.push(Frame {
            symbol: Some(index),
            scope,
            self_alias: def.self_alias,
            is_fn,
            is_test,
        });
    }

    fn push_ref(&mut self, hit: RefHit) {
        if hit.target.is_empty() {
            return;
        }
        let receiver = match hit.receiver {
            Recv::None => None,
            Recv::SelfRef => Some(
                self.frames
                    .iter()
                    .rev()
                    .find_map(|f| f.scope.clone())
                    .unwrap_or_else(|| "self".to_owned()),
            ),
            Recv::Name(name) => Some(
                self.frames
                    .iter()
                    .rev()
                    .find_map(|f| f.self_alias.as_ref().filter(|(alias, _)| *alias == name))
                    .map_or_else(|| name.clone(), |(_, ty)| ty.clone()),
            ),
        };
        self.out.refs.push(RefSite {
            target_name: hit.target,
            receiver,
            enclosing_symbol: self.enclosing(),
            line: hit.line,
            is_call: hit.is_call,
            is_in_test: self.in_test(),
            is_implements: hit.implements,
        });
    }
}

/// 1-based line a node starts on.
pub(super) fn start_line(node: Node<'_>) -> usize {
    node.start_position().row + 1
}

/// 1-based inclusive line a node ends on; a node ending at column 0 ends on the line before.
fn end_line(node: Node<'_>) -> usize {
    let (start, end) = (node.start_position(), node.end_position());
    if end.column == 0 && end.row > start.row {
        end.row
    } else {
        end.row + 1
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Whether `path` is a C or C++ header whose prototypes count as definitions.
pub fn is_c_header(lang: AstLang, path: &str) -> bool {
    let Some((_, ext)) = file_name(path).rsplit_once('.') else {
        return false;
    };
    match lang {
        AstLang::C => ext.eq_ignore_ascii_case("h"),
        AstLang::Cpp => matches!(ext.to_ascii_lowercase().as_str(), "hpp" | "hxx" | "hh"),
        _ => false,
    }
}

/// Whether a path is test code by the language's folder or filename convention.
pub fn is_test_path(lang: AstLang, path: &str) -> bool {
    let mut parts: Vec<&str> = path.split(['/', '\\']).collect();
    let file = parts.pop().unwrap_or(path);
    let in_dir = |dirs: &[&str]| parts.iter().any(|d| dirs.contains(d));
    let ends = |suffixes: &[&str]| suffixes.iter().any(|s| file.ends_with(s));
    let stem = file.split('.').next().unwrap_or(file);
    match lang {
        AstLang::Cpp => {
            in_dir(&["tests", "test"]) || ends(&["_test.cpp", "_test.cc", "_test.cxx", "_tests.cpp", "_tests.cc"])
        }
        AstLang::CSharp => in_dir(&["Tests", "tests"]) || ends(&["Test.cs", "Tests.cs"]),
        AstLang::Php => in_dir(&["tests"]) || ends(&["Test.php", "Tests.php"]),
        AstLang::Ruby => in_dir(&["spec", "test"]) || ends(&["_spec.rb", "_test.rb"]),
        AstLang::Kotlin => in_dir(&["test", "tests"]) || ends(&["Test.kt", "Tests.kt"]),
        AstLang::Swift => in_dir(&["Tests", "tests"]) || ends(&["Test.swift", "Tests.swift"]),
        _ if in_dir(&["tests", "test", "__tests__"]) => true,
        AstLang::Rust => file == "tests.rs" || stem.ends_with("_test") || stem.ends_with("_tests"),
        AstLang::Go => file.ends_with("_test.go"),
        AstLang::Python => stem.starts_with("test_") || stem.ends_with("_test") || stem == "conftest",
        AstLang::TypeScript | AstLang::Tsx | AstLang::JavaScript => file.contains(".test.") || file.contains(".spec."),
        AstLang::Java => stem.ends_with("Test") || stem.ends_with("Tests"),
        AstLang::C => stem.starts_with("test_") || stem.ends_with("_test"),
    }
}

/// Whether `path` is a test file: a language convention ([`is_test_path`]) where [`AstLang`] names
/// the path, else a `tests`, `test` or `__tests__` folder segment (any case), or a file the generic
/// convention names a test (`tests.*`, `*_test.*`, `*_tests.*`, `*.test.*`, `*.spec.*`).
pub(crate) fn is_test_file_path(path: &str) -> bool {
    if let Some(lang) = AstLang::from_path(path) {
        return is_test_path(lang, path);
    }
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split(['/', '\\']).collect();
    let dirs = segments.split_last().map_or(&[][..], |(_, dirs)| dirs);
    if dirs.iter().any(|dir| matches!(*dir, "tests" | "test" | "__tests__")) {
        return true;
    }
    let file = segments.last().copied().unwrap_or("");
    let stem = file.split('.').next().unwrap_or(file);
    stem == "tests" || stem.ends_with("_test") || stem.ends_with("_tests") || file.contains(".test.") || file.contains(".spec.")
}

/// The base name of a type as written: `&mut Foo<T>` → `Foo`, `*pkg.Bar` → `Bar`, `a::b::Baz` → `Baz`.
pub(super) fn base_type_name(text: &str) -> String {
    let mut t = text.trim();
    loop {
        let next = t
            .trim_start_matches(['&', '*', '('])
            .trim_start()
            .trim_start_matches("mut ")
            .trim_start_matches("dyn ")
            .trim_start_matches("const ")
            .trim_start();
        if next.len() == t.len() {
            break;
        }
        t = next;
    }
    let t = t.split(['<', '[', '(', ' ', ')']).next().unwrap_or(t);
    last_segment(t).to_owned()
}

/// The last segment of a `::`- or `.`-separated path.
pub(super) fn last_segment(path: &str) -> &str {
    let after_colons = path.rsplit("::").next().unwrap_or(path);
    after_colons.rsplit('.').next().unwrap_or(after_colons).trim()
}

/// A string literal's contents without its quotes or angle brackets.
pub(super) fn unquote(text: &str) -> &str {
    text.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`' | '<' | '>'))
}

#[cfg(test)]
#[path = "proto_wgsl_tests.rs"]
mod proto_wgsl_tests;

#[cfg(test)]
#[path = "ast_tests.rs"]
mod ast_tests;
