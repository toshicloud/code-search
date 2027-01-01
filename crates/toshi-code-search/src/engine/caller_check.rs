//! Caller check: a lexical census over every admitted indexed file that either proves a symbol's reported 1-hop
//! callers and tests are all the places that name it, or lists the open frontier that stops the proof.
//!
//! Each file naming the symbol (or an import alias of it) is parsed with tree-sitter, and every identifier naming
//! it outside comments and string literals (but inside their interpolations) must be accounted for: the definition
//! itself, an import, a call on a reported caller or test line, a definition of another symbol, or a call qualified
//! by a different known container (one defined in an admitted file) that can't dispatch to the symbol: a trait or
//! base class its container implements always may, so a call through one stays open, reported or not. Aliases follow
//! imports and re-exports across admitted files. Any
//! other mention is an open site, tagged with why the static graph could not resolve it. A file no grammar parses
//! that names the symbol stays open as a whole. The census is complete only when no site is open and at least one
//! file was read; it never reads, counts or names a path the caller's `allow_path` rejects.

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use tree_sitter::{Node, Parser, Tree};

use super::ast::{AstLang, Ctx, ImportEntry, base_type_name, last_segment, start_line};
use super::ast_langs;
use super::compiler_edges::CompilerEdgeStore;
use super::graph::{GraphView, SupertypeNames, SymbolGraph};
use super::symbols::{SymbolDef, SymbolKind};
#[cfg(test)]
use super::CodeSearchIndex;

#[path = "caller_check/candidates.rs"]
mod candidates;
#[path = "caller_check/multilevel.rs"]
pub mod multilevel;
#[path = "caller_check/parse_cache.rs"]
mod parse_cache;

pub use parse_cache::clear_caller_parse_cache;
#[cfg(test)]
#[path = "caller_check/census_tests.rs"]
mod census_tests;
#[path = "caller_check/set_aside.rs"]
mod set_aside;
#[cfg(test)]
#[path = "caller_check/set_aside_tests.rs"]
mod set_aside_tests;
#[path = "caller_check/sfc_census.rs"]
mod sfc_census;
#[cfg(test)]
#[path = "caller_check/sfc_census_tests.rs"]
mod sfc_census_tests;

#[cfg(test)]
pub(super) use candidates::target_names;
use candidates::KnownTypeCache;
use set_aside::{MentionStatus, SigProducer, TargetSig, TargetSigSlot};

/// How many open sites a report lists; the rest are only counted.
pub const MAX_FRONTIER_SITES: usize = 4;

/// How many extra open sites (on distinct paths) are kept unlisted so a caller can confirm them against its backend.
pub const MAX_CONFIRM_CANDIDATES: usize = 16;

/// Files above this size are not parsed; it matches the tree-sitter extraction's limit.
const MAX_PARSE_BYTES: usize = 1_048_576;

/// Leaf kinds that spell a name in the pinned grammars.
const NAME_KINDS: &[&str] = &[
    "identifier", "field_identifier", "property_identifier", "type_identifier",
    "shorthand_property_identifier", "shorthand_property_identifier_pattern",
    "shorthand_field_identifier", "private_property_identifier",
];

/// Import and use declarations: a name inside one is no caller.
const IMPORT_KINDS: &[&str] = &[
    "use_declaration", "import_statement", "import_declaration", "import_from_statement",
    "extern_crate_declaration", "use_list", "use_as_clause", "scoped_use_list",
];

/// Macro bodies, which the grammars keep as tokens, and error-recovered text.
const MACRO_KINDS: &[&str] = &["macro_invocation", "token_tree", "macro_definition", "ERROR"];

/// Interpolated expressions inside a string literal, which execute and so are scanned.
const INTERPOLATION_KINDS: &[&str] = &["interpolation", "template_substitution", "string_interpolation"];

/// Receivers naming the enclosing instance or type.
const SELF_NAMES: &[&str] = &["self", "Self", "this", "cls"];

/// Why a mention stays open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FrontierReason {
    /// A member call or access on a receiver whose type no static hint resolves, or a call through a trait or base
    /// class that may dispatch to more than one definition.
    DynamicReceiver,
    /// Inside a macro, an error-recovered region, or a file no grammar parses.
    MacroOrUnparsed,
    /// The name used as a value: a callback, an assignment, a field value.
    FunctionValue,
    /// A direct call or type reference the reported graph does not list.
    UnaccountedCall,
    /// The file or the symbol could not be read as indexed.
    UnreadableOrDrifted,
}

impl FrontierReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            FrontierReason::DynamicReceiver => "dynamic_receiver",
            FrontierReason::MacroOrUnparsed => "macro_or_unparsed",
            FrontierReason::FunctionValue => "function_value",
            FrontierReason::UnaccountedCall => "unaccounted_call",
            FrontierReason::UnreadableOrDrifted => "unreadable_or_drifted",
        }
    }
}

/// One open site: a line naming the symbol that no reported edge accounts for. Line 0 stands for a whole file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontierSite {
    pub path: String,
    pub line: usize,
    pub reason: FrontierReason,
}

/// The census verdict: complete, or the open frontier (at most [`MAX_FRONTIER_SITES`] sites, the rest counted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerCheckReport {
    pub complete: bool,
    pub scanned_files: usize,
    pub frontier: Vec<FrontierSite>,
    pub total_open_sites: usize,
    pub unverified_files: usize,
    /// The caller's scope hid or dropped open sites, so the counts can no longer be shown; never complete.
    pub scope_capped: bool,
    /// Open sites past [`MAX_FRONTIER_SITES`], on paths not yet listed, kept for the caller to confirm (at most
    /// [`MAX_CONFIRM_CANDIDATES`] distinct paths together with `frontier`).
    pub frontier_candidates: Vec<FrontierSite>,
    /// Mentions soundly set aside as unreachable (wrong arity, method/free separation, local shadow, macro non-call).
    pub set_aside_count: usize,
}

impl CallerCheckReport {
    pub(super) fn empty() -> Self {
        CallerCheckReport {
            complete: false, scanned_files: 0, frontier: Vec::new(), total_open_sites: 0,
            unverified_files: 0, scope_capped: false, frontier_candidates: Vec::new(), set_aside_count: 0,
        }
    }

    /// A report for a symbol or file that could not be read, naming `reason_path` when the caller may see it.
    pub fn unverified(reason_path: Option<String>) -> Self {
        let mut report = Self::empty();
        report.mark_unverified(reason_path, 0);
        report
    }

    /// Records one file that could not be verified, with an open site at `path:line` when a path is given.
    pub fn mark_unverified(&mut self, path: Option<String>, line: usize) {
        self.complete = false;
        self.unverified_files += 1;
        if let Some(path) = path {
            self.open(path, line, FrontierReason::UnreadableOrDrifted);
        }
    }

    pub(super) fn open(&mut self, path: String, line: usize, reason: FrontierReason) {
        self.total_open_sites += 1;
        if self.frontier.len() < MAX_FRONTIER_SITES {
            self.frontier.push(FrontierSite { path, line, reason });
        } else if self.frontier.len() + self.frontier_candidates.len() < MAX_CONFIRM_CANDIDATES
            && !self.frontier.iter().chain(&self.frontier_candidates).any(|s| s.path == path)
        {
            self.frontier_candidates.push(FrontierSite { path, line, reason });
        }
    }

    fn index_accounted_for(&self) -> bool {
        self.frontier.is_empty()
            && self.total_open_sites == 0
            && self.unverified_files == 0
            && self.scanned_files > 0
    }

    /// Complete only with nothing open, nothing unverified and at least one file read.
    fn settle(&mut self) {
        self.complete = !self.scope_capped && self.index_accounted_for();
    }

    /// One summary line, with each site's path shown through `show_path`.
    pub fn format_line(&self, show_path: impl Fn(&str) -> String) -> String {
        if self.complete {
            let mut line = format!("caller_check: complete (d1, lexical proof: 0 unaccounted mentions across {} files", self.scanned_files);
            if self.set_aside_count > 0 {
                line.push_str(&format!("; {} set aside", self.set_aside_count));
            }
            line.push(')');
            return line;
        }
        let mut reasons: Vec<FrontierReason> = self.frontier.iter().map(|s| s.reason).collect();
        reasons.sort_unstable();
        reasons.dedup();
        let mut causes: Vec<String> = reasons.iter().map(|r| r.as_str().to_owned()).collect();
        if self.scope_capped {
            // No count: a count of hidden sites would leak what the caller's scope withholds.
            causes.push(if self.index_accounted_for() {
                "scope_capped (0 unaccounted mentions in index; narrow with path_prefix/glob to certify complete)".to_owned()
            } else {
                "scope_capped".to_owned()
            });
        } else if self.total_open_sites > self.frontier.len() {
            causes.push(format!("capped_{}_more", self.total_open_sites - self.frontier.len()));
        }
        if causes.is_empty() {
            causes.push(if self.unverified_files > 0 {
                FrontierReason::UnreadableOrDrifted.as_str().to_owned()
            } else {
                "no_files_scanned".to_owned()
            });
        }
        let mut line = format!("caller_check: partial (d1; open frontier: {}", causes.join(", "));
        if !self.frontier.is_empty() {
            let sites: Vec<String> = self.frontier.iter().map(|s| match s.line {
                0 => show_path(&s.path),
                n => format!("{}:{n}", show_path(&s.path)),
            }).collect();
            line.push_str("; sites: ");
            line.push_str(&sites.join(", "));
        }
        if self.set_aside_count > 0 {
            line.push_str(&format!("; {} set aside", self.set_aside_count));
        }
        line.push(')');
        line
    }
}

/// Runs the census of `symbol`, defined in `path`, accounting mentions against `reported`. `allowed` is every
/// path the caller's `allow_path` admits (the files read, counted and resolved against); `docs` is the path and
/// content of each of them that can name the symbol, and a file left out of it must name neither the symbol nor an alias.
/// `compiler_edges` only ever adds supertypes, so it can open a mention and never account for one.
#[cfg(test)]
pub(super) fn census<'d>(
    graph: GraphView<'_>,
    compiler_edges: Option<&CompilerEdgeStore>,
    path: &str,
    symbol: &SymbolDef,
    reported: &SymbolGraph,
    allowed: &HashSet<&'d str>,
    docs: impl IntoIterator<Item = (&'d str, &'d str)>,
) -> CallerCheckReport {
    census_with_hashes(
        graph,
        compiler_edges,
        path,
        symbol,
        reported,
        allowed,
        docs.into_iter().map(|(p, text)| (p, text, None)),
    )
}

/// Like [`census`], carrying each document's precomputed SHA-256 digest into the parse cache when available.
pub(super) fn census_with_hashes<'d>(
    graph: GraphView<'_>,
    compiler_edges: Option<&CompilerEdgeStore>,
    path: &str,
    symbol: &SymbolDef,
    reported: &SymbolGraph,
    allowed: &HashSet<&'d str>,
    docs: impl IntoIterator<Item = (&'d str, &'d str, Option<[u8; 32]>)>,
) -> CallerCheckReport {
    let mut raw_docs: Vec<(&str, &str, Option<[u8; 32]>)> = docs.into_iter().collect();
    raw_docs.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let docs: Vec<(&str, &str)> = raw_docs.iter().map(|&(p, text, _)| (p, text)).collect();
    let hashes: Vec<Option<[u8; 32]>> = raw_docs.iter().map(|&(_, _, hash)| hash).collect();
    let container = graph.container_of(path, symbol);
    let def_idx = docs.binary_search_by_key(&path, |d| d.0).ok().filter(|_| symbol.kind == SymbolKind::Function);
    let sig_slot = TargetSigSlot::default();
    if def_idx.is_none() {
        sig_slot.publish(TargetSig::default());
    }
    let reported = reported.callers.iter().chain(&reported.tests).map(|e| (e.path.as_str(), e.line)).collect();
    let extra = candidates::doc_extra_targets(graph, symbol, &docs);
    let method_containers = graph.method_containers(&symbol.name, &|p| allowed.contains(p));
    let polymorphism = Polymorphism::of(&graph, compiler_edges, path, symbol, container, allowed);
    let make_census = || Census {
        graph, path, symbol, container, allowed, reported: &reported, doc_extra_targets: &extra,
        polymorphism: &polymorphism,
        sig_slot: &sig_slot, target_sig: OnceCell::new(), doc_imports: OnceCell::new(),
        known_types: KnownTypeCache::new(&method_containers),
    };

    // Dispatch large files first, independently of the path order used to merge the frontier.
    let mut work_order: Vec<_> = (0..docs.len()).filter(|&i| Some(i) != def_idx).collect();
    work_order.sort_unstable_by_key(|&i| std::cmp::Reverse(docs[i].1.len()));
    let next = AtomicUsize::new(0);
    let scan = |definition: Option<usize>| {
        let mut census = make_census();
        let mut parser = ScanParser::default();
        let mut scans = Vec::new();
        if let Some(i) = definition {
            let (sig, tree) = set_aside::extract_target_sig_with_parser(
                &mut parser.inner, path, docs[i].1, symbol, container,
            );
            sig_slot.publish(sig);
            // The parser's language cache is still empty: extraction set its own language.
            scans.push((i, census.scan_file(&mut parser, docs[i], hashes[i], Parse::Definition(tree))));
        }
        while let Some(&i) = work_order.get(next.fetch_add(1, Ordering::Relaxed)) {
            scans.push((i, census.scan_file(&mut parser, docs[i], hashes[i], Parse::Fresh)));
        }
        scans
    };
    let mut per_file: Vec<_> = (0..docs.len()).map(|_| FileScan::default()).collect();
    let mut merge = |scans: Vec<(usize, FileScan)>| {
        for (i, scan) in scans {
            per_file[i] = scan;
        }
    };
    if docs.len() >= 2 && (docs.len() >= 8 || docs.iter().map(|d| d.1.len()).sum::<usize>() >= 16_384) {
        std::thread::scope(|s| {
            let _guard = SigProducer(&sig_slot);
            let threads: Vec<_> = (1..docs.len().min(8)).map(|_| s.spawn(|| scan(None))).collect();
            merge(scan(def_idx));
            for w in threads {
                merge(w.join().expect("caller census"));
            }
        });
    } else {
        merge(scan(def_idx));
    }
    make_census().report(&docs, per_file)
}

enum Parse {
    Fresh,
    /// Also reuse a failed parse, so it remains unverified rather than retrying.
    Definition(Option<Tree>),
}

#[derive(Default)]
struct ScanParser {
    inner: Parser,
    last_lang: Option<AstLang>,
}

impl ScanParser {
    fn parse(&mut self, lang: AstLang, content: &str, precomputed_sha256: Option<[u8; 32]>) -> Option<Tree> {
        parse_cache::parse_cached_with_hash(lang, content, precomputed_sha256, || {
            if self.last_lang != Some(lang) {
                self.last_lang = None;
                self.inner.set_language(&lang.grammar()).ok()?;
                self.last_lang = Some(lang);
            }
            self.inner.parse(content, None)
        })
    }
}

#[derive(Default)]
struct FileScan {
    unverified_files: usize,
    sites: Vec<(usize, FrontierReason)>,
    omitted: usize,
    set_aside_count: usize,
}

impl FileScan {
    fn open(&mut self, line: usize, reason: FrontierReason) {
        // Later sites on this same path can neither fit the frontier nor add a distinct candidate.
        if self.sites.len() < MAX_FRONTIER_SITES {
            self.sites.push((line, reason));
        } else {
            self.omitted += 1;
        }
    }
}

/// How a call on another type may still reach the symbol.
#[derive(Default)]
struct Polymorphism {
    /// Every trait, interface and base class its container implements or extends.
    supertypes: SupertypeNames,
    /// It implements a trait's or interface's method, so a call on a receiver of unknown type may be to it or to any
    /// other implementation.
    is_trait_method: bool,
}

impl Polymorphism {
    fn of(
        graph: &GraphView<'_>, compiler_edges: Option<&CompilerEdgeStore>, path: &str, symbol: &SymbolDef,
        container: Option<&str>, allowed: &HashSet<&str>,
    ) -> Self {
        let allow = |p: &str| allowed.contains(p);
        let Some(container) = container.filter(|_| symbol.kind == SymbolKind::Function) else {
            return Self::default();
        };
        Self {
            supertypes: graph.supertype_names(compiler_edges, container, &allow),
            is_trait_method: graph.seams(compiler_edges, path, symbol, &allow).is_open(),
        }
    }
}

/// The symbol under audit and what the census reads to account for a mention.
struct Census<'a> {
    graph: GraphView<'a>,
    path: &'a str,
    symbol: &'a SymbolDef,
    container: Option<&'a str>,
    sig_slot: &'a TargetSigSlot,
    target_sig: OnceCell<TargetSig>,
    reported: &'a HashSet<(&'a str, usize)>,
    /// The admitted paths: the only files whose imports and type definitions may account for a mention.
    allowed: &'a HashSet<&'a str>,
    doc_extra_targets: &'a HashMap<&'a str, Vec<String>>,
    /// Receiver caches are per-thread; only imports are invalidated between files.
    doc_imports: OnceCell<Vec<ImportEntry>>,
    known_types: KnownTypeCache<'a>,
    polymorphism: &'a Polymorphism,
}

/// Where a mention sits: after a receiver (`obj.parse`), after a path qualifier (`Foo::parse`), or bare.
pub(super) enum Access<'t> {
    Member(Option<Node<'t>>),
    Path(Option<Node<'t>>),
    Bare,
}

impl Census<'_> {
    fn report(&self, docs: &[(&str, &str)], per_file: Vec<FileScan>) -> CallerCheckReport {
        let mut report = CallerCheckReport::empty();
        report.scanned_files = self.allowed.len();
        for (&(path, _), file) in docs.iter().zip(per_file) {
            report.unverified_files += file.unverified_files;
            report.total_open_sites += file.omitted;
            report.set_aside_count += file.set_aside_count;
            for (line, reason) in file.sites {
                report.open(path.to_owned(), line, reason);
            }
        }
        report.settle();
        report
    }

    #[cfg(test)]
    fn scan_chunk(&mut self, docs: &[(&str, &str)], slots: &mut [FileScan]) {
        let mut parser = ScanParser::default();
        for (&doc, slot) in docs.iter().zip(slots) {
            *slot = self.scan_file(&mut parser, doc, None, Parse::Fresh);
        }
    }

    fn scan_file(
        &mut self,
        parser: &mut ScanParser,
        (doc_path, content): (&str, &str),
        precomputed_sha256: Option<[u8; 32]>,
        parse: Parse,
    ) -> FileScan {
        self.doc_imports.take();
        let mut report = FileScan::default();
        let name = self.symbol.name.as_str();
        let mut targets = vec![name];
        if let Some(extra) = self.doc_extra_targets.get(doc_path) {
            targets.extend(extra.iter().map(String::as_str));
        }
        if !targets.iter().any(|t| contains_ident_word(content, t)) {
            return report;
        }
        let lang = AstLang::from_path(doc_path);
        if lang.is_none() && super::sfc::is_sfc_path(doc_path) {
            sfc_census::scan_sfc_file(self, &mut parser.inner, doc_path, content, &targets, &mut report);
            parser.last_lang = None;
            return report;
        }
        let Some(lang) = lang.filter(|_| content.len() <= MAX_PARSE_BYTES) else {
            let lines = word_lines(content, name);
            if !lines.is_empty() {
                report.unverified_files += 1;
                for line in lines {
                    report.open(line, FrontierReason::MacroOrUnparsed);
                }
            }
            return report;
        };
        let tree = match parse {
            Parse::Fresh => parser.parse(lang, content, precomputed_sha256),
            Parse::Definition(tree) => tree,
        };
        let Some(tree) = tree else {
            let first = word_lines(content, name).first().copied().unwrap_or(0);
            report.unverified_files += 1;
            report.open(first, FrontierReason::UnreadableOrDrifted);
            return report;
        };
        let ctx = Ctx { src: content.as_bytes(), lang, header: doc_path.to_ascii_lowercase().ends_with(".h") };
        let mut open: BTreeMap<usize, FrontierReason> = BTreeMap::new();
        let mut cursor = tree.walk();
        let mut stack = vec![tree.root_node()];
        let mut children = Vec::new();
        let mut found = Vec::new();
        while let Some(node) = stack.pop() {
            if ast_langs::is_opaque(node.kind()) {
                // A literal is no mention, but the expressions it interpolates run.
                interpolations(node, &mut found);
                stack.extend(found.drain(..).rev());
                continue;
            }
            if NAME_KINDS.contains(&node.kind()) && targets.contains(&ctx.text(node)) {
                let line = start_line(node);
                if let std::collections::btree_map::Entry::Vacant(slot) = open.entry(line) {
                    match self.classify(&ctx, doc_path, node, line) {
                        MentionStatus::Accounted => {}
                        MentionStatus::SetAside => report.set_aside_count += 1,
                        MentionStatus::Open(reason) => { slot.insert(reason); }
                    }
                }
            }
            cursor.reset(node);
            if cursor.goto_first_child() {
                loop {
                    children.push(cursor.node());
                    if !cursor.goto_next_sibling() {
                        break;
                    }
                }
            }
            stack.extend(children.drain(..).rev());
        }
        for (line, reason) in open {
            report.open(line, reason);
        }
        report
    }

    /// Classifies the mention at `node` as accounted for, soundly set aside, or open.
    fn classify(&self, ctx: &Ctx<'_>, doc_path: &str, node: Node<'_>, line: usize) -> MentionStatus {
        let in_definition = doc_path == self.path && (self.symbol.start_line..=self.symbol.end_line).contains(&line);
        if in_definition || has_ancestor(node, IMPORT_KINDS) || defines_other(ctx, node)
            || (self.symbol.kind == SymbolKind::Function && set_aside::is_local_binding_decl(ctx, node))
        {
            return MentionStatus::Accounted;
        }
        // A reported line accounts only for the call it reports, never for a value use of the name beside it.
        let reported = self.reported.contains(&(doc_path, line));
        let sig = || self.target_sig.get_or_init(|| self.sig_slot.wait());
        if node.is_error() || node.is_missing() || has_ancestor(node, MACRO_KINDS) {
            if reported && is_token_call(node) { return MentionStatus::Accounted; }
            if !node.is_error() && !node.is_missing() && set_aside::rust_macro_rules_set_aside(ctx, node, sig()) {
                return MentionStatus::SetAside;
            }
            return MentionStatus::Open(FrontierReason::MacroOrUnparsed);
        }
        let (access, expr) = access(node);
        let qualifier = match access { Access::Member(q) | Access::Path(q) => q, Access::Bare => None };
        let receiver = qualifier.and_then(|q| self.receiver(ctx, doc_path, q, line));
        let other = receiver.as_deref().filter(|r| Some(*r) != self.container && self.is_known_type(r));
        // A call or reference on a different known container reaches that container's definition, unless it may
        // dispatch to this one.
        if other.is_some_and(|r| !self.may_dispatch(r)) {
            return MentionStatus::Accounted;
        }
        let call = is_call(node, expr);
        // A reported edge says the call may reach the symbol, not that nothing else resolves it: through a trait it
        // stays open.
        let untyped = matches!(access, Access::Member(_)) && receiver.as_deref() != self.container;
        let polymorphic = other.is_some() || (self.polymorphism.is_trait_method && call && untyped);
        if reported && !polymorphic && (call || node.kind() == "type_identifier") { return MentionStatus::Accounted; }
        if set_aside::should_set_aside(ctx, node, expr, &access, call, sig(), self.symbol.kind) {
            return MentionStatus::SetAside;
        }
        MentionStatus::Open(match access {
            Access::Member(_) if call && receiver.is_some() && receiver.as_deref() == self.container => FrontierReason::UnaccountedCall,
            Access::Member(_) => FrontierReason::DynamicReceiver,
            Access::Path(_) if polymorphic => FrontierReason::DynamicReceiver,
            _ if call || node.kind() == "type_identifier" => FrontierReason::UnaccountedCall,
            _ => FrontierReason::FunctionValue,
        })
    }

    fn is_known_type(&self, name: &str) -> bool {
        self.known_types.is_known_type(&self.graph, self.allowed, name)
    }

    /// Whether a call on the known type `name` may reach the symbol: `name` is a supertype of its container, or it
    /// inherits the symbol, having no definition of its own. Either may be so where a hierarchy is too deep to walk whole.
    fn may_dispatch(&self, name: &str) -> bool {
        self.polymorphism.supertypes.may_include(name)
            || self.container.is_some_and(|c| self.known_types.inherits(&self.graph, self.allowed, name, c))
    }

    /// The type a receiver or path qualifier names, with `self`/`this` and import aliases resolved, if static.
    fn receiver(&self, ctx: &Ctx<'_>, doc_path: &str, qualifier: Node<'_>, line: usize) -> Option<String> {
        let name = match qualifier.kind() {
            "self" | "this" => return self.graph.container_at(doc_path, line).map(str::to_owned),
            "identifier" | "type_identifier" | "package_identifier" | "field_identifier" | "property_identifier"
            | "namespace_identifier" | "scoped_identifier" | "scoped_type_identifier" | "generic_type" => {
                last_segment(&base_type_name(ctx.text(qualifier))).to_owned()
            }
            _ => return None,
        };
        if name.is_empty() { return None; }
        if SELF_NAMES.contains(&name.as_str()) { return self.graph.container_at(doc_path, line).map(str::to_owned); }
        let imports = self.doc_imports.get_or_init(|| self.graph.imports_of(doc_path));
        let imported = imports.iter().find(|i| i.local_name == name)
            .map(|imp| last_segment(&imp.imported_name).to_owned());
        Some(imported.filter(|n| is_plain_name(n)).unwrap_or(name))
    }
}

/// Whether `node` is the name of a definition (one other than the symbol under audit, whose line range
/// [`Census::classify`] accounts for first).
fn defines_other(ctx: &Ctx<'_>, node: Node<'_>) -> bool {
    let mut current = node;
    for depth in 0..3 {
        let Some(parent) = current.parent() else { return false; };
        let grand = parent.parent().map_or("", |g| g.kind());
        if let Some(def) = ast_langs::definition(ctx, parent, grand) {
            match def.name_id {
                Some(id) if id == node.id() => return true,
                None if depth == 0 && def.name == ctx.text(node) => return true,
                _ => {}
            }
        }
        current = parent;
    }
    false
}

/// Where `node` sits, and the expression node a call would take as its callee.
fn access(node: Node<'_>) -> (Access<'_>, Node<'_>) {
    let Some(parent) = node.parent() else {
        return (Access::Bare, node);
    };
    let field = |f: &str| parent.child_by_field_name(f);
    let is = |f: &str| field(f) == Some(node);
    let access = match parent.kind() {
        "field_expression" if is("field") => Access::Member(field("value").or_else(|| field("argument"))),
        "member_expression" if is("property") => Access::Member(field("object")),
        "attribute" if is("attribute") => Access::Member(field("object")),
        "selector_expression" if is("field") => Access::Member(field("operand")),
        "field_access" if is("field") => Access::Member(field("object")),
        "method_invocation" if is("name") => match field("object") {
            Some(object) => Access::Member(Some(object)),
            None => return (Access::Bare, parent),
        },
        "scoped_identifier" | "scoped_type_identifier" | "qualified_type" | "nested_type_identifier" if is("name") => {
            Access::Path(["path", "package", "module"].iter().find_map(|f| field(f)))
        }
        _ => return (Access::Bare, node),
    };
    (access, parent)
}

/// Whether `expr`, the expression holding `node`, is what a call, instantiation or construction invokes.
fn is_call(node: Node<'_>, expr: Node<'_>) -> bool {
    if expr.kind() == "method_invocation" && expr.child_by_field_name("name") == Some(node) {
        return true;
    }
    let mut callee = expr;
    if let Some(generic) = callee.parent().filter(|g| g.kind() == "generic_function") {
        callee = generic;
    }
    let Some(call) = callee.parent() else {
        return false;
    };
    let fields: &[&str] = match call.kind() {
        "call_expression" | "call" => &["function"],
        "new_expression" => &["constructor"],
        "struct_expression" => &["name"],
        "object_creation_expression" | "composite_literal" => &["type"],
        _ => return false,
    };
    fields.iter().any(|f| call.child_by_field_name(f) == Some(callee))
}

/// Whether `node`, a name in a macro's token tree, is followed by a parenthesised argument list: a call there.
fn is_token_call(node: Node<'_>) -> bool {
    node.parent().is_some_and(|p| p.kind() == "token_tree")
        && node.next_sibling().is_some_and(|n| n.kind() == "token_tree" && n.child(0).is_some_and(|c| c.kind() == "("))
}

/// Pushes onto `out` the interpolated expressions inside the literal `node`, outermost first, in source order.
fn interpolations<'t>(node: Node<'t>, out: &mut Vec<Node<'t>>) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if INTERPOLATION_KINDS.contains(&child.kind()) {
            out.push(child);
        } else {
            interpolations(child, out);
        }
    }
}

fn has_ancestor(node: Node<'_>, kinds: &[&str]) -> bool {
    let mut current = node.parent();
    while let Some(n) = current {
        if kinds.contains(&n.kind()) {
            return true;
        }
        current = n.parent();
    }
    false
}

fn is_plain_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Match the ASCII boundaries of the unparsed and SFC fallbacks, including Unicode neighbors.
pub(super) fn contains_ident_word(content: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let bytes = content.as_bytes();
    content.match_indices(word).any(|(i, _)| {
        let before = i.checked_sub(1).map(|j| bytes[j]);
        let after = bytes.get(i + word.len()).copied();
        !before.is_some_and(is_word) && !after.is_some_and(is_word)
    })
}

/// The 1-based lines of `content` naming `word` between ASCII word boundaries.
fn word_lines(content: &str, word: &str) -> Vec<usize> {
    content
        .lines()
        .enumerate()
        .filter(|(_, text)| contains_ident_word(text, word))
        .map(|(i, _)| i + 1)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_prefilter_matches_ascii_word_boundaries() {
        for text in ["foo", "r#foo", "$foo", "#foo", "@click=\"foo\"", "{foo}", "foo-bar", "caféfoo", "fooé", "foo_bar foo"] {
            assert!(contains_ident_word(text, "foo"), "{text}");
        }
        for (text, word) in [("OtherPolicyMode", "PolicyMode"), ("re_analyze_file_header", "analyze_file"), ("foo_bar", "foo"), ("foo", "")] {
            assert!(!contains_ident_word(text, word), "{text}");
        }
    }

    #[test]
    fn parallel_definition_and_receiver_caches_match_independent_parse() {
        let lib = "pub fn audit(x: usize) {}\nfn local() { audit(1); }\npub struct Other;";
        let call = "use crate::lib::Other as Service;\nuse crate::lib::audit as check;\n\
                    fn call() { Service::audit(1); Service::audit(2);\ncheck(1);\naudit(); }";
        let unknown = "use crate::missing::Mystery as Service;\nfn call() { Service::audit(1); }";
        let mut docs = vec![("lib.rs", lib), ("a.rs", call), ("b.rs", unknown), ("c.rs", call),
                            ("d.rs", unknown), ("e.rs", call), ("f.rs", unknown), ("g.rs", call)];
        let mut index = CodeSearchIndex::new();
        for &(path, text) in &docs {
            assert!(index.upsert_file(path, text));
        }
        let symbols = index.symbols_in("lib.rs");
        let symbol = symbols.iter().find(|s| s.name == "audit").unwrap();
        let allowed = docs.iter().map(|d| d.0).collect();
        let graph = index.graph_view();
        let parallel = census(graph, None, "lib.rs", symbol, &SymbolGraph::default(), &allowed, docs.iter().copied());
        assert!(target_names(graph, symbol, &allowed).contains(&"check".to_owned()));
        let slot = TargetSigSlot::default();
        slot.publish(set_aside::extract_target_sig("lib.rs", lib, symbol, None));
        let extra = HashMap::from(["a.rs", "c.rs", "e.rs", "g.rs"].map(|p| (p, vec!["check".to_owned()])));
        let containers = graph.method_containers(&symbol.name, &|p| allowed.contains(p));
        let mut sequential = Census {
            graph, path: "lib.rs", symbol, container: None, allowed: &allowed, reported: &HashSet::new(),
            doc_extra_targets: &extra, sig_slot: &slot, target_sig: OnceCell::new(),
            doc_imports: OnceCell::new(), known_types: KnownTypeCache::new(&containers),
            polymorphism: &Polymorphism::default(),
        };
        docs.sort_unstable_by_key(|d| d.0);
        let mut scans: Vec<_> = docs.iter().map(|_| FileScan::default()).collect();
        sequential.scan_chunk(&docs, &mut scans);
        assert_eq!(parallel, sequential.report(&docs, scans));
        assert_eq!((parallel.total_open_sites, parallel.set_aside_count), (8, 4), "{parallel:?}");
        assert_eq!(parallel.frontier[0].line, 4);
        assert!(parallel.frontier_candidates.iter().any(|s| s.path == "lib.rs" && s.line == 2));
    }

    #[test]
    fn parallel_census_matches_sorted_sequential_scan() {
        let mut index = CodeSearchIndex::new();
        assert!(index.upsert_file("lib.rs", "pub fn audit() {}"));
        assert!(index.upsert_file("call.rs", "fn run() { audit(); }"));
        let symbols = index.symbols_in("lib.rs");
        let symbol = &symbols[0];
        let reported = index.symbol_graph("lib.rs", symbol, super::super::graph::GraphCaps::TRACE, |_| true);
        assert_eq!(reported.callers.len(), 1);
        let paths: Vec<_> = (0..20).rev().map(|i| format!("f{i}.rs")).collect();
        let mut docs: Vec<_> = paths.iter().map(|p| (p.as_str(), "fn f() { audit(); }")).collect();
        let large = "audit\n".repeat(6) + &" ".repeat(MAX_PARSE_BYTES);
        docs.extend([("a.rs", large.as_str()), ("b.txt", "audit\naudit"), ("call.rs", "fn run() { audit(); }")]);
        let allowed: HashSet<_> = docs.iter().map(|d| d.0).chain(["lib.rs"]).collect();
        let graph = index.graph_view();
        let parallel = census(graph, None, "lib.rs", symbol, &reported, &allowed, docs.iter().copied());
        let slot = TargetSigSlot::default();
        slot.publish(TargetSig::default());
        let containers = graph.method_containers(&symbol.name, &|p| allowed.contains(p));
        let mut sequential = Census {
            graph,
            path: "lib.rs",
            symbol,
            container: None,
            sig_slot: &slot,
            target_sig: OnceCell::new(),
            reported: &HashSet::from([("call.rs", 1)]),
            doc_extra_targets: &HashMap::new(),
            allowed: &allowed,
            doc_imports: OnceCell::new(),
            known_types: KnownTypeCache::new(&containers),
            polymorphism: &Polymorphism::default(),
        };
        docs.sort_unstable_by_key(|d| d.0);
        let mut scans: Vec<_> = docs.iter().map(|_| FileScan::default()).collect();
        sequential.scan_chunk(&docs, &mut scans);
        assert_eq!(parallel, sequential.report(&docs, scans));
        assert_eq!((parallel.scanned_files, parallel.unverified_files, parallel.total_open_sites), (24, 2, 28));
        assert_eq!(parallel.frontier.len() + parallel.frontier_candidates.len(), MAX_CONFIRM_CANDIDATES);
    }

    fn open_n(report: &mut CallerCheckReport, count: usize) {
        for i in 0..count {
            report.open(format!("src/f{i}.rs"), i + 1, FrontierReason::UnaccountedCall);
        }
    }

    #[test]
    fn scope_capped_suggests_narrowing_only_when_the_index_is_accounted_for() {
        let mut report = CallerCheckReport::empty();
        report.scope_capped = true;
        let plain = "caller_check: partial (d1; open frontier: scope_capped)";
        assert_eq!(report.format_line(str::to_owned), plain);
        report.scanned_files = 3;
        assert!(report.format_line(str::to_owned).contains(
            "scope_capped (0 unaccounted mentions in index; narrow with path_prefix/glob to certify complete)"
        ));
        report.total_open_sites = 1;
        assert_eq!(report.format_line(str::to_owned), plain);
        report.total_open_sites = 0;
        report.mark_unverified(None, 0);
        assert_eq!(report.format_line(str::to_owned), plain);
    }

    #[test]
    fn scope_capped_never_reports_a_hidden_count() {
        let mut report = CallerCheckReport::empty();
        report.scanned_files = 3;
        open_n(&mut report, 9);
        assert!(report.total_open_sites > report.frontier.len());
        assert!(report.format_line(|p| p.to_owned()).contains("capped_5_more"));
        report.scope_capped = true;
        report.settle();
        assert!(!report.complete);
        let line = report.format_line(|p| p.to_owned());
        assert!(line.contains("scope_capped") && !line.contains("_more"), "{line}");
        let mut empty_capped = CallerCheckReport::empty();
        empty_capped.scanned_files = 1;
        empty_capped.scope_capped = true;
        empty_capped.settle();
        assert!(!empty_capped.complete);
    }

    #[test]
    fn frontier_candidates_keep_distinct_paths_up_to_the_cap() {
        let mut report = CallerCheckReport::empty();
        open_n(&mut report, MAX_CONFIRM_CANDIDATES + 10);
        report.open("src/f5.rs".to_owned(), 99, FrontierReason::FunctionValue);
        assert_eq!(report.frontier.len(), MAX_FRONTIER_SITES);
        assert_eq!(report.frontier.len() + report.frontier_candidates.len(), MAX_CONFIRM_CANDIDATES);
        let sites = report.frontier.iter().chain(&report.frontier_candidates);
        let paths: HashSet<&str> = sites.map(|s| s.path.as_str()).collect();
        assert_eq!(paths.len(), MAX_CONFIRM_CANDIDATES);
        assert_eq!(report.total_open_sites, MAX_CONFIRM_CANDIDATES + 11);
    }
}
