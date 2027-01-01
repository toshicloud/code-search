//! The `Implements` relation, kept apart from calls: which types declare or are compiled to implement a trait,
//! interface or base class, and so which trait methods a call may reach a method through.
//!
//! A supertype is a reference site flagged `is_implements`, whose enclosing symbol is the implementing type or `impl`
//! block; a compiler index adds its own `Implements` edges, never as calls. Every path read or named passes the
//! caller's `allow_path`.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use super::super::compiler_edges::{self, CompilerEdgeStore};
use super::super::symbols::{SymbolDef, SymbolKind};
use super::module::{ImportView, ModuleEvidence, Resolved, is_js_ts_path, resolve_ref_in};
use super::overlay::{FileH, GraphRef, GraphView, SymRec};
use super::{DefRef, GraphCaps, SymbolGraph, TYPE_KINDS};
use crate::engine::CodeSearchIndex;

/// Traits and protocol methods nearly every type has: a call through one says nothing worth showing of any one type.
const UBIQUITOUS_TRAITS: &[&str] = &[
    "Debug", "Display", "Error", "Clone", "Copy", "Default", "Drop", "From", "Into", "TryFrom", "TryInto", "PartialEq",
    "Eq", "PartialOrd", "Ord", "Hash", "Send", "Sync", "AsRef", "AsMut", "Deref", "DerefMut",
];
const UBIQUITOUS_METHODS: &[&str] = &["toString", "__repr__"];

/// Kinds a supertype is declared as.
const SUPERTYPE_KINDS: &[SymbolKind] = &[SymbolKind::Trait, SymbolKind::Interface, SymbolKind::Class, SymbolKind::Type];

/// Most declarations one walk up a class hierarchy visits; a walk that stops here says so.
const MAX_HIERARCHY: usize = 64;

/// A type, or the `impl` block of one, that implements or extends another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Implementer {
    pub is_test: bool,
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub type_name: String,
}

/// A trait or interface method that a call may reach the asked-for method through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraitDispatch {
    pub trait_name: String,
    /// The file declaring the trait, and its method there.
    pub path: String,
    pub method: SymbolDef,
    /// The files, other than the method's own and the trait's, of the types in between that tie the two.
    pub via_paths: Vec<String>,
    /// Every type known to implement the trait, each a definition the same call may reach instead.
    pub implementers: Vec<Implementer>,
    /// The callers and tests of the trait's method.
    pub graph: SymbolGraph,
}

/// One declared trait method that dispatches to a method under audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Seam {
    trait_name: String,
    path: String,
    method: SymbolDef,
    via_paths: Vec<String>,
}

/// What a method can be reached through besides its own type.
#[derive(Debug, Default)]
pub(crate) struct Seams {
    declared: Vec<Seam>,
    /// More may be declared than was found: it is in the `impl` of a trait no admitted file declares, or below more of
    /// a hierarchy than was walked.
    unproven: bool,
}

impl Seams {
    /// Whether a call on a receiver of unknown type may dispatch to the method through a trait.
    pub(crate) fn is_open(&self) -> bool {
        self.unproven || !self.declared.is_empty()
    }

    /// Adds the trait's `method` in `path`, reached through types in the files `via`.
    fn add(&mut self, trait_name: &str, path: &str, method: SymbolDef, via: &[String]) {
        let known = self.declared.iter().any(|s| s.path == path && s.method.start_line == method.start_line);
        if !known && !UBIQUITOUS_TRAITS.contains(&trait_name) {
            let via_paths = via.iter().filter(|at| *at != path).cloned().collect();
            self.declared.push(Seam { trait_name: trait_name.to_owned(), path: path.to_owned(), method, via_paths });
        }
    }
}

/// Every supertype name found above a type.
#[derive(Debug, Default)]
pub(crate) struct SupertypeNames {
    names: HashSet<String>,
    /// The hierarchy goes on past what was walked.
    capped: bool,
}

impl SupertypeNames {
    /// Whether `name` is above the type, or may be: a hierarchy not walked whole rules nothing out.
    pub(crate) fn may_include(&self, name: &str) -> bool {
        self.capped || self.names.contains(name)
    }
}

/// What one file says of its types' hierarchy, read in one pass however many of its types a walk visits.
#[derive(Default)]
struct FileTypes<'a> {
    /// Its type definitions and `impl` blocks by name: each one's index among the file's symbols and its first line.
    named: HashMap<&'a str, Vec<(usize, usize)>>,
    /// The supertypes each of them declares, by that index, resolved through the file's imports.
    supertypes: HashMap<usize, Vec<Resolved<'a>>>,
}

impl<'a> FileTypes<'a> {
    fn read(path: &str, file: FileH<'a>) -> Self {
        let mut types = Self::default();
        for (idx, sym) in (0..file.sym_count()).filter_map(|i| Some((i, file.sym(i)?))) {
            if TYPE_KINDS.contains(&sym.kind) {
                types.named.entry(sym.name).or_default().push((idx, sym.start()));
            }
        }
        let mut sites = file.sites().filter(|s| s.is_implements()).peekable();
        if sites.peek().is_none() {
            return types;
        }
        let js_ts = is_js_ts_path(path);
        let imports: Vec<ImportView<'a>> = file.imps().filter(|i| !(js_ts && i.is_reexport)).map(|i| i.view).collect();
        for site in sites {
            if let Some(owner) = site.enclosing() {
                let resolved = resolve_ref_in(file.s(site.target_name), site.receiver.map(|r| file.s(r)), &imports);
                types.supertypes.entry(owner).or_default().push(resolved);
            }
        }
        types
    }
}

impl CodeSearchIndex {
    /// The types that implement or extend `name`, production code first, then by path and line; where `decl_path` is
    /// given, only of the `name` declared there.
    pub fn implementers(
        &self,
        name: &str,
        decl_path: Option<&str>,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<Implementer> {
        self.graph_view(&Default::default()).implementers(Some(&self.compiler_edges()), name, decl_path, &allow_path)
    }

    /// The trait methods a call may reach `symbol`, defined in `path`, through, each with its implementers and
    /// callers. None for a ubiquitous trait (`Debug`, `Clone`, ...) or for an inherent method.
    pub fn trait_dispatch(
        &self,
        path: &str,
        symbol: &SymbolDef,
        caps: GraphCaps,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<TraitDispatch> {
        let seams = self.graph_view(&Default::default()).seams(Some(&self.compiler_edges()), path, symbol, &allow_path);
        // The edge store's lock is released by now: the calls below take it again.
        seams
            .declared
            .into_iter()
            .map(|seam| TraitDispatch {
                implementers: self.implementers(&seam.trait_name, Some(&seam.path), &allow_path),
                graph: self.symbol_graph(&seam.path, &seam.method, caps, &allow_path),
                trait_name: seam.trait_name,
                path: seam.path,
                method: seam.method,
                via_paths: seam.via_paths,
            })
            .collect()
    }
}

impl<'a> GraphView<'a> {
    /// The types of the file at `path`, read once for all of a walk's steps.
    fn walked<'w>(&self, files: &'w mut HashMap<String, FileTypes<'a>>, path: &str) -> Option<&'w mut FileTypes<'a>> {
        if !files.contains_key(path) {
            files.insert(path.to_owned(), FileTypes::read(path, self.entry(path)?));
        }
        files.get_mut(path)
    }

    /// Every name admitted code declares `type_name` to implement or extend, through at most [`MAX_HIERARCHY`] types.
    pub(crate) fn supertype_names(
        &self,
        store: Option<&CompilerEdgeStore>,
        type_name: &str,
        allow_path: &impl Fn(&str) -> bool,
    ) -> SupertypeNames {
        let mut found = HashSet::new();
        let mut files = HashMap::new();
        let mut queue = VecDeque::from([type_name.to_owned()]);
        for _ in 0..MAX_HIERARCHY {
            let Some(name) = queue.pop_front() else { break };
            let is_type = |d: &DefRef<'a>| TYPE_KINDS.contains(&d.sym.kind) && allow_path(d.path);
            let paths: BTreeSet<&'a str> = self.defs_named(&name).filter(is_type).map(|d| d.path).collect();
            let mut supers: Vec<String> = Vec::new();
            for path in paths {
                let Some(types) = self.walked(&mut files, path) else { continue };
                let decls = types.named.get(name.as_str()).into_iter().flatten();
                let declared = decls.filter_map(|(idx, _)| types.supertypes.get(idx)).flatten();
                supers.extend(declared.flat_map(|r| &r.names).map(|name| (*name).to_owned()));
                if let Some(store) = store {
                    let edges = compiler_edges::implements_of(self, store, path, &name, allow_path);
                    supers.extend(edges.into_iter().map(|e| e.callee_symbol.clone()));
                }
            }
            for name in supers {
                if name != type_name && found.insert(name.clone()) {
                    queue.push_back(name);
                }
            }
        }
        SupertypeNames { names: found, capped: !queue.is_empty() }
    }

    /// The admitted declarations `reference`, a supertype named in `importer`, may be: those an import proves where
    /// one does, else those in its own file where it was imported from nowhere, else all an import doesn't rule out.
    fn supertype_decls(
        &self,
        importer: &str,
        reference: &Resolved<'_>,
        allow_path: &impl Fn(&str) -> bool,
    ) -> Vec<DefRef<'a>> {
        let mut decls: Vec<(DefRef<'a>, ModuleEvidence)> = Vec::new();
        for name in &reference.names {
            for def in self.defs_named(name).filter(|d| SUPERTYPE_KINDS.contains(&d.sym.kind) && allow_path(d.path)) {
                let evidence = match reference.module.as_deref() {
                    Some(module) => self.resolve_module_evidence(
                        importer, module, name, reference.receiver, def.path, def.name, allow_path,
                    ),
                    None if reference.receiver.is_none() && def.path == importer => ModuleEvidence::Matched,
                    None => ModuleEvidence::Neutral,
                };
                if evidence != ModuleEvidence::DefiniteMismatch {
                    decls.push((def, evidence));
                }
            }
        }
        if decls.iter().any(|(_, evidence)| *evidence == ModuleEvidence::Matched) {
            decls.retain(|(_, evidence)| *evidence == ModuleEvidence::Matched);
        }
        decls.into_iter().map(|(def, _)| def).collect()
    }

    pub(crate) fn implementers(
        &self,
        store: Option<&CompilerEdgeStore>,
        name: &str,
        decl_path: Option<&str>,
        allow_path: &impl Fn(&str) -> bool,
    ) -> Vec<Implementer> {
        let mut found = Vec::new();
        for g in self.refs_named(name).filter(|g| allow_path(g.path)) {
            let Some(owner) = self.implementing_type(&g) else { continue };
            let reference = Resolved { names: vec![name], module: g.module.map(Into::into), receiver: g.receiver };
            let declared_there = |at: &str| self.supertype_decls(g.path, &reference, allow_path).iter().any(|d| d.path == at);
            if decl_path.is_none_or(declared_there) {
                found.push(implementer(g.path, &owner));
            }
        }
        if let (Some(store), Some(decl_path)) = (store, decl_path) {
            for edge in compiler_edges::implemented_by(self, store, decl_path, name, allow_path) {
                let Some(type_name) = edge.caller_symbol.as_deref() else { continue };
                if found.iter().any(|i: &Implementer| i.path == edge.caller_path && i.type_name == type_name) {
                    continue;
                }
                let decl = self.entry(&edge.caller_path).and_then(|file| {
                    file.syms().find(|s| s.name == type_name && (s.start()..=s.end()).contains(&edge.caller_line))
                });
                if let Some(decl) = decl.filter(|s| TYPE_KINDS.contains(&s.kind)) {
                    found.push(implementer(&edge.caller_path, &decl));
                }
            }
        }
        found.sort_unstable();
        found.dedup();
        found
    }

    /// The type or `impl` block a supertype site sits in; `None` for any other reference.
    fn implementing_type(&self, g: &GraphRef<'a>) -> Option<SymRec<'a>> {
        let site = g.file.site(g.ref_idx as usize).filter(|s| s.is_implements())?;
        g.file.sym(site.enclosing()?).filter(|s| TYPE_KINDS.contains(&s.kind))
    }

    /// The method named `method` that the type `decl` declares in its own body.
    fn method_of(&self, decl: &DefRef<'a>, method: &str) -> Option<SymbolDef> {
        let within = |s: &SymRec<'_>| decl.sym.start() <= s.start() && s.end() <= decl.sym.end();
        self.entry(decl.path)?
            .syms()
            .find(|s| s.kind == SymbolKind::Function && s.name == method && s.container == Some(decl.name) && within(s))
            .map(|s| s.def())
    }

    /// The trait and interface methods that dispatch to `symbol`, defined in `path`: those of the trait its own `impl`
    /// block names, or of any class or interface above its class. An inherent Rust method has none, and neither has one a
    /// Rust trait declares: a method of its supertrait's by the same name is another method.
    pub(crate) fn seams(
        &self,
        store: Option<&CompilerEdgeStore>,
        path: &str,
        symbol: &SymbolDef,
        allow_path: &impl Fn(&str) -> bool,
    ) -> Seams {
        let mut seams = Seams::default();
        if symbol.kind != SymbolKind::Function || UBIQUITOUS_METHODS.contains(&symbol.name.as_str()) || !allow_path(path) {
            return seams;
        }
        let Some(file) = self.entry(path) else { return seams };
        let Some(sym) = self.symbol_index(file, symbol).and_then(|i| file.sym(i)) else { return seams };
        let encloses = |s: &SymRec<'_>| {
            TYPE_KINDS.contains(&s.kind) && Some(s.name) == sym.container && s.start() <= sym.start() && sym.end() <= s.end()
        };
        let owner = (0..file.sym_count())
            .filter_map(|i| Some((i, file.sym(i).filter(encloses)?)))
            .min_by_key(|(_, s)| s.end() - s.start())
            .filter(|(_, s)| s.kind != SymbolKind::Trait);
        let is_impl = owner.is_some_and(|(_, s)| s.kind == SymbolKind::Impl);
        let mut visited: HashSet<(&str, usize)> = HashSet::new();
        let mut files = HashMap::new();
        // Each type still to be read, and the files of the types on the way to it, its own included.
        let mut queue: VecDeque<_> = owner.map(|(i, _)| (path.to_owned(), i, Vec::new())).into_iter().collect();
        'walk: while let Some((at, idx, via)) = queue.pop_front() {
            let declared = self.walked(&mut files, &at).and_then(|types| types.supertypes.remove(&idx));
            for reference in declared.into_iter().flatten() {
                if reference.names.iter().any(|name| UBIQUITOUS_TRAITS.contains(name)) {
                    continue;
                }
                let decls = self.supertype_decls(&at, &reference, allow_path);
                // Any code may call through a trait declared elsewhere. A class's unknown base says less: it may not
                // declare the method at all.
                seams.unproven |= is_impl && decls.is_empty();
                for decl in decls {
                    let start = decl.sym.start();
                    if visited.contains(&(decl.path, start)) {
                        continue;
                    }
                    // Before its method is looked for, which reads all of its file's symbols.
                    if visited.len() >= MAX_HIERARCHY {
                        seams.unproven = true;
                        break 'walk;
                    }
                    visited.insert((decl.path, start));
                    if let Some(method) = self.method_of(&decl, &symbol.name) {
                        seams.add(decl.name, decl.path, method, &via);
                    }
                    if is_impl {
                        continue;
                    }
                    let idx = self
                        .walked(&mut files, decl.path)
                        .and_then(|types| types.named.get(decl.name)?.iter().find(|(_, at)| *at == start).map(|(idx, _)| *idx));
                    if let Some(idx) = idx {
                        let mut via = via.clone();
                        if decl.path != path && !via.iter().any(|at| at == decl.path) {
                            via.push(decl.path.to_owned());
                        }
                        queue.push_back((decl.path.to_owned(), idx, via));
                    }
                }
            }
        }
        if let Some(store) = store {
            for edge in compiler_edges::implements_of(self, store, path, &symbol.name, allow_path) {
                if !(symbol.start_line..=symbol.end_line).contains(&edge.caller_line) {
                    continue;
                }
                let method = self
                    .file_symbol_defs(&edge.callee_path)
                    .into_iter()
                    .find(|s| s.name == edge.callee_symbol && (s.start_line..=s.end_line).contains(&edge.callee_line));
                if let Some(method) = method
                    && let Some(trait_name) = self.container_at(&edge.callee_path, edge.callee_line)
                {
                    seams.add(trait_name, &edge.callee_path, method, &[]);
                }
            }
        }
        seams
    }
}

fn implementer(path: &str, owner: &SymRec<'_>) -> Implementer {
    Implementer {
        is_test: owner.is_test,
        path: path.to_owned(),
        start_line: owner.start(),
        end_line: owner.end(),
        type_name: owner.name.to_owned(),
    }
}
