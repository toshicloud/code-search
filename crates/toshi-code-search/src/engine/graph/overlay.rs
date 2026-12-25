//! [`GraphView`]: one read of the call graph across a sealed base shard's [`SEC_GRAPH`] and the live delta
//! [`CallGraph`]. The two are disjoint by path: replacing or removing a base file tombstones its doc, so a live base
//! doc's records and the delta's never describe the same file, and a by-name lookup chains the live base hits with
//! the delta's. Records keep their layer's ids; a [`FileH`] resolves them in the layer that holds them, so the
//! scoring in the parent module reads both alike.
//!
//! [`SEC_GRAPH`]: super::super::shard::SEC_GRAPH

use std::collections::{HashSet, VecDeque};

use super::super::ast::{ImportEntry, last_segment};
use super::super::compiler_edges::{self, CompilerEdgeStore};
use super::super::overlay::BaseLayer;
use super::super::shard::{
    GraphDefInput, GraphImportInput, GraphRefInput, GraphRefSiteInput, GraphReexportInput, GraphSymbolInput,
    GraphView as ShardGraphView, ShardGraphFileInput, ShardGraphInput,
};
use super::super::symbols::{SymbolDef, SymbolKind};
use super::module::{
    ImportView, ModuleEvidence, is_js_ts_path, is_plain_name, is_relative_module, module_evidence, module_matches,
    relative_module_matches, unquoted,
};
use super::pool::{CompactRef, FileGraphEntry, OneOrMany, SymId, to_u32};
use super::ts_paths::{TsConfigSource, TsResolveOutcome};
use super::{CallGraph, DefRef, TYPE_KINDS, is_test_file};

/// Maximum barrel re-export hops followed when tracing a JS/TS import through `export ... from`.
const MAX_BARREL_DEPTH: usize = 6;
/// Maximum `(file, name)` states visited in one barrel walk.
const MAX_BARREL_STATES: usize = 64;

/// The call graph as one index: the live docs of a sealed base, where there is one, and the delta.
#[derive(Clone, Copy)]
pub(crate) struct GraphView<'a> {
    pub(crate) base: Option<&'a BaseLayer>,
    pub(crate) delta: &'a CallGraph,
    /// The base shard's graph, read in place.
    shard: Option<ShardGraphView<'a>>,
}

/// One live file's graph records, in the layer that holds them.
#[derive(Clone, Copy)]
pub(super) enum FileH<'a> {
    Delta(&'a CallGraph, &'a FileGraphEntry),
    Base(ShardGraphView<'a>, u32),
}

/// A definition with its strings resolved.
#[derive(Clone, Copy, Debug)]
pub(super) struct SymRec<'a> {
    pub(super) name: &'a str,
    pub(super) kind: SymbolKind,
    pub(super) is_test: bool,
    pub(super) start_line: u32,
    pub(super) end_line: u32,
    pub(super) container: Option<&'a str>,
}

/// An import with its strings resolved.
#[derive(Clone, Copy)]
pub(super) struct ImpRec<'a> {
    pub(super) view: ImportView<'a>,
    pub(super) line: u32,
    pub(super) is_reexport: bool,
}

/// A reference site indexed under a name, with its file and the receiver and module resolved for it.
#[derive(Clone, Copy)]
pub(super) struct GraphRef<'a> {
    pub(super) file: FileH<'a>,
    pub(super) path: &'a str,
    pub(super) ref_idx: u32,
    pub(super) receiver: Option<&'a str>,
    pub(super) module: Option<&'a str>,
}

impl SymRec<'_> {
    pub(super) fn start(&self) -> usize {
        self.start_line as usize
    }

    pub(super) fn end(&self) -> usize {
        self.end_line as usize
    }

    /// The definition as the extractor produced it.
    pub(super) fn def(&self) -> SymbolDef {
        SymbolDef { name: self.name.to_owned(), kind: self.kind, start_line: self.start(), end_line: self.end() }
    }
}

impl ImpRec<'_> {
    fn entry(&self) -> ImportEntry {
        ImportEntry {
            local_name: self.view.local.to_owned(),
            imported_name: self.view.imported.to_owned(),
            module_path: self.view.module.to_owned(),
            is_reexport: self.is_reexport,
            line: self.line as usize,
        }
    }
}

impl<'a> FileH<'a> {
    /// The string `id` names in this file's layer.
    pub(super) fn s(self, id: SymId) -> &'a str {
        match self {
            Self::Delta(graph, _) => graph.pool.resolve(id),
            Self::Base(shard, _) => shard.sym_str(id.get()).unwrap_or_default(),
        }
    }

    pub(super) fn sym_count(self) -> usize {
        match self {
            Self::Delta(_, entry) => entry.symbols.len(),
            Self::Base(shard, doc) => shard.file_sym_count(doc) as usize,
        }
    }

    /// Symbol `i`, resolved.
    pub(super) fn sym(self, i: usize) -> Option<SymRec<'a>> {
        let s = match self {
            Self::Delta(_, entry) => *entry.symbols.get(i)?,
            Self::Base(shard, doc) => shard.file_sym(doc, u32::try_from(i).ok()?)?,
        };
        Some(SymRec {
            name: self.s(s.name),
            kind: s.kind,
            is_test: s.is_test,
            start_line: s.start_line,
            end_line: s.end_line,
            container: s.container.map(|c| self.s(c)),
        })
    }

    pub(super) fn syms(self) -> impl Iterator<Item = SymRec<'a>> + use<'a> {
        (0..self.sym_count()).filter_map(move |i| self.sym(i))
    }

    pub(super) fn imps(self) -> impl Iterator<Item = ImpRec<'a>> + use<'a> {
        let count = match self {
            Self::Delta(_, entry) => entry.imports.len(),
            Self::Base(shard, doc) => shard.file_imp_count(doc) as usize,
        };
        (0..count).filter_map(move |i| {
            let imp = match self {
                Self::Delta(_, entry) => *entry.imports.get(i)?,
                Self::Base(shard, doc) => shard.file_imp(doc, u32::try_from(i).ok()?)?,
            };
            let view =
                ImportView { local: self.s(imp.local_name), imported: self.s(imp.imported_name), module: self.s(imp.module_path) };
            Some(ImpRec { view, line: imp.line, is_reexport: imp.is_reexport })
        })
    }

    /// Reference site `i`, its ids in this file's layer.
    pub(super) fn site(self, i: usize) -> Option<CompactRef> {
        match self {
            Self::Delta(_, entry) => entry.refs.get(i).copied(),
            Self::Base(shard, doc) => shard.file_ref(doc, u32::try_from(i).ok()?),
        }
    }

    pub(super) fn sites(self) -> impl Iterator<Item = CompactRef> + use<'a> {
        // Read in order, a base doc's records need no search for their checkpoint each.
        let (delta, base) = match self {
            Self::Delta(_, entry) => (Some(entry.refs.iter().copied()), None),
            Self::Base(shard, doc) => (None, Some(shard.file_refs(doc))),
        };
        delta.into_iter().flatten().chain(base.into_iter().flatten())
    }

    /// The symbols as the extractor produced them.
    fn defs(self) -> Vec<SymbolDef> {
        match self {
            Self::Delta(graph, entry) => entry.symbols.iter().map(|s| graph.pool.symbol_def(s)).collect(),
            Self::Base(..) => self.syms().map(|s| s.def()).collect(),
        }
    }

    /// The imports as the extractor produced them.
    fn import_entries(self) -> Vec<ImportEntry> {
        match self {
            Self::Delta(graph, entry) => entry.imports.iter().map(|i| graph.pool.import_entry(i)).collect(),
            Self::Base(..) => self.imps().map(|i| i.entry()).collect(),
        }
    }

    /// Whether `path` is a test file by its path alone, or every symbol it defines is a test.
    pub(super) fn is_test_file(self, path: &str) -> bool {
        is_test_file(path, self.syms().map(|s| s.is_test))
    }
}

impl<'a> GraphView<'a> {
    pub(crate) fn merge_compiler_edges_into_symbol_graph(
        &self, store: &CompilerEdgeStore, path: &str, def: &SymbolDef, caps: super::GraphCaps,
        allow: &impl Fn(&str) -> bool, graph: &mut super::SymbolGraph,
    ) {
        compiler_edges::merge_symbol_graph(self, store, path, def, caps, allow, graph);
    }
    pub(crate) fn merge_compiler_edges_into_transitive_callers(
        &self, store: &CompilerEdgeStore, path: &str, def: &SymbolDef, (depth, cap): (u8, usize),
        allow: &impl Fn(&str) -> bool, report: &mut super::TransitiveCallersReport,
    ) {
        compiler_edges::merge_transitive_callers(self, store, path, def, depth, cap, allow, report);
    }
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn shortest_route(
        &self, from: &str, to: &str, max_depth: usize, allow_path: impl Fn(&str) -> bool,
    ) -> super::RouteReport {
        super::routes::shortest_route(self, from, to, max_depth, allow_path)
    }

    /// The view over `base`'s live docs, where there is a base, and `delta`.
    pub(crate) fn new(base: Option<&'a BaseLayer>, delta: &'a CallGraph) -> Self {
        Self { base, delta, shard: base.map(|b| b.shard.graph()) }
    }

    /// `path`'s live base doc id and the base, where `path` is a live base doc with a graph entry.
    fn base_doc(&self, path: &str) -> Option<FileH<'a>> {
        let (base, shard) = (self.base?, self.shard?);
        base.lookup_live(path).filter(|&doc| shard.has_file_graph(doc)).map(|doc| FileH::Base(shard, doc))
    }

    /// The path of base doc `doc`, where it is live.
    fn live_base_path(&self, doc: u32) -> Option<&'a str> {
        self.base.filter(|base| !base.is_tombstoned(doc)).map(|base| base.path(doc))
    }

    /// The base pool's id of `name`, where there is a base that names it.
    fn base_sym<'s>(&'s self, name: &str) -> Option<(&'s ShardGraphView<'a>, u32)> {
        let shard = self.shard.as_ref()?;
        Some((shard, shard.lookup_sym(name)?))
    }

    /// What `path` contributes: the delta's entry, else the live base doc's; `None` where it contributes nothing.
    pub(super) fn entry(&self, path: &str) -> Option<FileH<'a>> {
        match self.delta.entry(path) {
            Some(entry) => Some(FileH::Delta(self.delta, entry)),
            None => self.base_doc(path),
        }
    }

    /// The definitions named `name`: the live base's, then the delta's in the order their files were indexed.
    pub(super) fn defs_named<'s>(&'s self, name: &str) -> impl Iterator<Item = DefRef<'a>> + use<'s, 'a> {
        let from_base = self.base_sym(name).into_iter().flat_map(move |(shard, sym)| {
            shard.defs_by_name(sym).filter_map(move |(doc, idx)| {
                let path = self.live_base_path(doc)?;
                Some(DefRef::of(path, FileH::Base(*shard, doc).sym(idx as usize)?))
            })
        });
        let delta = self.delta;
        let hits = delta.pool.lookup(name).and_then(|id| delta.defs_by_name.get(&id)).map_or(&[][..], OneOrMany::as_slice);
        let from_delta = hits.iter().filter_map(move |&(file, idx)| {
            let entry = delta.files.get(&file)?;
            Some(DefRef::of(delta.file_path(file)?, FileH::Delta(delta, entry).sym(idx as usize)?))
        });
        from_base.chain(from_delta)
    }

    /// The reference sites indexed under `name`: the live base's, then the delta's.
    pub(super) fn refs_named<'s>(&'s self, name: &str) -> impl Iterator<Item = GraphRef<'a>> + use<'s, 'a> {
        let from_base = self.base_sym(name).into_iter().flat_map(move |(shard, sym)| {
            shard.refs_by_name(sym).filter_map(move |site| {
                Some(GraphRef {
                    file: FileH::Base(*shard, site.file_id),
                    path: self.live_base_path(site.file_id)?,
                    ref_idx: site.ref_idx,
                    receiver: site.receiver.and_then(|r| shard.sym_str(r.get())),
                    module: site.import_module_path.and_then(|m| shard.sym_str(m.get())),
                })
            })
        });
        let delta = self.delta;
        let hits = delta.pool.lookup(name).and_then(|id| delta.refs_by_name.get(&id)).map_or(&[][..], OneOrMany::as_slice);
        let from_delta = hits.iter().filter_map(move |site| {
            Some(GraphRef {
                file: FileH::Delta(delta, delta.files.get(&site.file_id)?),
                path: delta.file_path(site.file_id)?,
                ref_idx: site.ref_idx,
                receiver: site.receiver.map(|r| delta.s(r)),
                module: site.import_module_path.map(|m| delta.s(m)),
            })
        });
        from_base.chain(from_delta)
    }

    /// The `pub use`s re-exporting `name`, with their files: the live base's, then the delta's.
    pub(super) fn reexports_named<'s>(&'s self, name: &str) -> impl Iterator<Item = (&'a str, ImpRec<'a>)> + use<'s, 'a> {
        let from_base = self.base_sym(name).into_iter().flat_map(move |(shard, sym)| {
            shard.reexports_by_name(sym).filter_map(move |(doc, idx)| {
                let path = self.live_base_path(doc)?;
                Some((path, FileH::Base(*shard, doc).imps().nth(idx as usize)?))
            })
        });
        let delta = self.delta;
        let hits =
            delta.pool.lookup(name).and_then(|id| delta.reexports_by_name.get(&id)).map_or(&[][..], OneOrMany::as_slice);
        let from_delta = hits.iter().filter_map(move |&(file, idx)| {
            let entry = delta.files.get(&file)?;
            Some((delta.file_path(file)?, FileH::Delta(delta, entry).imps().nth(idx as usize)?))
        });
        from_base.chain(from_delta)
    }

    /// Every live file with a graph entry: the live base docs in path order, then the delta's files in no order.
    pub(super) fn all_live_files<'s>(&'s self) -> impl Iterator<Item = (&'a str, FileH<'a>)> + use<'s, 'a> {
        let docs = self.base.map_or(0, |base| base.shard.doc_count());
        let from_base = (0..docs).filter_map(move |doc| {
            let shard = self.shard?;
            shard.has_file_graph(doc).then_some(())?;
            Some((self.live_base_path(doc)?, FileH::Base(shard, doc)))
        });
        let delta = self.delta;
        let from_delta = delta
            .files
            .iter()
            .filter_map(move |(&id, entry)| Some((delta.file_path(id)?, FileH::Delta(delta, entry))));
        from_base.chain(from_delta)
    }

    /// Whether `path` has a graph entry in either layer.
    pub(crate) fn has_file_symbols(&self, path: &str) -> bool {
        self.entry(path).is_some()
    }

    /// Whether `path` exists as a live indexed file in either the delta call graph or the base layer.
    pub(super) fn has_path(&self, path: &str) -> bool {
        self.entry(path).is_some() || self.base.is_some_and(|b| b.lookup_live(path).is_some())
    }

    /// Whether `receiver` is a JS/TS namespace import (`import * as receiver from ...`) in `path`.
    pub(super) fn is_namespace_import(&self, path: &str, receiver: &str, module: Option<&str>) -> bool {
        is_js_ts_path(path)
            && self.entry(path).is_some_and(|file| {
                file.imps().any(|i| {
                    !i.is_reexport
                        && i.view.local == receiver
                        && i.view.imported == "*"
                        && module.is_none_or(|m| i.view.module == m)
                })
            })
    }

    fn named_import_for_receiver(&self, path: &str, receiver: &str, module: &str) -> Option<&'a str> {
        let file = self.entry(path)?;
        file.imps()
            .find(|i| {
                !i.is_reexport
                    && i.view.imported != "*"
                    && i.view.module == module
                    && (last_segment(i.view.imported) == receiver || i.view.local == receiver)
            })
            .map(|i| last_segment(i.view.imported))
            .filter(|name| is_plain_name(name))
    }

    /// Resolves a JS/TS module specifier from `importer` against indexed `tsconfig`/`package.json` configs
    /// and admitted indexed files.
    pub(super) fn resolve_ts_module(
        &self,
        importer: &str,
        module: &str,
        allow_path: &impl Fn(&str) -> bool,
    ) -> TsResolveOutcome {
        let src = TsConfigSource::new(&self.delta.ts_paths, self.base);
        src.resolve(importer, unquoted(module), allow_path, &|p| allow_path(p) && self.has_path(p))
    }

    /// Resolves whether `module` imported in `importer` (under `ref_name`, optionally via `receiver`)
    /// reaches `(target_path, target_name)`, following JS/TS configs and barrel re-exports when applicable.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_module_evidence(
        &self,
        importer: &str,
        module: &str,
        ref_name: &str,
        receiver: Option<&str>,
        target_path: &str,
        target_name: &str,
        allow_path: &impl Fn(&str) -> bool,
    ) -> ModuleEvidence {
        if !is_js_ts_path(importer) {
            if ref_name != target_name {
                return ModuleEvidence::DefiniteMismatch;
            }
            return match module_evidence(importer, module, target_path) {
                Some(true) => ModuleEvidence::Matched,
                None => ModuleEvidence::Neutral,
                Some(false) if is_relative_module(module) => ModuleEvidence::DefiniteMismatch,
                Some(false) => ModuleEvidence::Mismatch,
            };
        }
        let m = unquoted(module);
        let ns_export = receiver.and_then(|r| self.named_import_for_receiver(importer, r, module));
        match self.resolve_ts_module(importer, m, allow_path) {
            TsResolveOutcome::Resolved(entry_file) => {
                if self.ts_barrel_reaches(&entry_file, ref_name, ns_export, target_path, target_name, allow_path) {
                    ModuleEvidence::Matched
                } else {
                    ModuleEvidence::DefiniteMismatch
                }
            }
            TsResolveOutcome::AuthoritativeMiss => {
                if ref_name == target_name && is_relative_module(m) && relative_module_matches(importer, m, target_path) {
                    ModuleEvidence::Matched
                } else {
                    ModuleEvidence::DefiniteMismatch
                }
            }
            TsResolveOutcome::Unhandled => {
                if ref_name != target_name {
                    return ModuleEvidence::DefiniteMismatch;
                }
                if module_matches(importer, m, target_path) {
                    ModuleEvidence::Matched
                } else if receiver.is_some_and(|r| self.is_namespace_import(importer, r, Some(module))) {
                    ModuleEvidence::DefiniteMismatch
                } else {
                    ModuleEvidence::Mismatch
                }
            }
        }
    }

    fn follow_ns_export_step(
        &self,
        start_file: &str,
        ns_name: &str,
        allow_path: &impl Fn(&str) -> bool,
    ) -> Vec<String> {
        let mut queue = VecDeque::from([(start_file.to_owned(), 0usize)]);
        let mut seen = HashSet::from([start_file.to_owned()]);
        let mut targets = Vec::new();
        while let Some((file, depth)) = queue.pop_front() {
            if depth >= MAX_BARREL_DEPTH || seen.len() >= MAX_BARREL_STATES || !allow_path(&file) {
                continue;
            }
            let Some(entry) = self.entry(&file) else { continue };
            let explicit_ns: Vec<_> =
                entry.imps().filter(|i| i.is_reexport && i.view.imported == "*" && i.view.local == ns_name).collect();
            if !explicit_ns.is_empty() {
                for imp in explicit_ns {
                    if let TsResolveOutcome::Resolved(next) = self.resolve_ts_module(&file, imp.view.module, allow_path)
                        && !targets.contains(&next)
                    {
                        targets.push(next);
                    }
                }
                continue;
            }
            for imp in entry.imps().filter(|i| i.is_reexport && i.view.local == "*" && i.view.imported == "*") {
                if let TsResolveOutcome::Resolved(next) = self.resolve_ts_module(&file, imp.view.module, allow_path)
                    && seen.insert(next.clone())
                {
                    queue.push_back((next, depth + 1));
                }
            }
        }
        targets
    }

    fn walk_ts_barrel(
        &self,
        start_file: &str,
        start_name: &str,
        ns_export: Option<&str>,
        allow_path: &impl Fn(&str) -> bool,
        mut on_visit: impl FnMut(&str, &str) -> bool,
    ) -> bool {
        let mut queue = VecDeque::new();
        let mut seen = HashSet::new();
        let mut seed = |file: String, name: String, depth: usize| -> bool {
            if on_visit(&file, &name) {
                return true;
            }
            if seen.insert((file.clone(), name.clone())) {
                queue.push_back((file, name, depth));
            }
            false
        };
        let ns_files = ns_export.map(|ns| self.follow_ns_export_step(start_file, ns, allow_path)).unwrap_or_default();
        if !ns_files.is_empty() {
            for ns_file in ns_files {
                if seed(ns_file, start_name.to_owned(), 1) {
                    return true;
                }
            }
        } else if seed(start_file.to_owned(), start_name.to_owned(), 0) {
            return true;
        }
        while let Some((file, wanted, depth)) = queue.pop_front() {
            if depth >= MAX_BARREL_DEPTH || seen.len() >= MAX_BARREL_STATES || !allow_path(&file) {
                continue;
            }
            let Some(entry) = self.entry(&file) else { continue };
            let has_explicit =
                entry.imps().any(|i| i.is_reexport && i.view.local == wanted && i.view.imported != "*");
            for imp in entry.imps().filter(|i| i.is_reexport) {
                let next_wanted = if imp.view.local == wanted && imp.view.imported != "*" {
                    last_segment(imp.view.imported)
                } else if !has_explicit && imp.view.local == "*" && imp.view.imported == "*" {
                    wanted.as_str()
                } else {
                    continue;
                };
                if next_wanted.is_empty() {
                    continue;
                }
                if let TsResolveOutcome::Resolved(next_file) = self.resolve_ts_module(&file, imp.view.module, allow_path) {
                    if on_visit(&next_file, next_wanted) {
                        return true;
                    }
                    if depth < MAX_BARREL_DEPTH
                        && seen.len() < MAX_BARREL_STATES
                        && seen.insert((next_file.clone(), next_wanted.to_owned()))
                    {
                        queue.push_back((next_file, next_wanted.to_owned(), depth + 1));
                    }
                }
            }
        }
        false
    }

    fn ts_barrel_reaches(
        &self,
        start_file: &str,
        start_name: &str,
        ns_export: Option<&str>,
        target_path: &str,
        target_name: &str,
        allow_path: &impl Fn(&str) -> bool,
    ) -> bool {
        self.walk_ts_barrel(start_file, start_name, ns_export, allow_path, |file, wanted| {
            file == target_path && wanted == target_name
        })
    }

    /// Original symbol names (distinct from `start_name`) reached by following JS/TS barrel re-exports.
    pub(super) fn ts_barrel_targets(
        &self,
        importer: &str,
        module: &str,
        start_name: &str,
        receiver: Option<&str>,
        allow_path: &impl Fn(&str) -> bool,
    ) -> Vec<String> {
        if !is_js_ts_path(importer) {
            return Vec::new();
        }
        let TsResolveOutcome::Resolved(start_file) = self.resolve_ts_module(importer, module, allow_path) else {
            return Vec::new();
        };
        let ns_export = receiver.and_then(|r| self.named_import_for_receiver(importer, r, module));
        let mut extra_names = Vec::new();
        self.walk_ts_barrel(&start_file, start_name, ns_export, allow_path, |_, wanted| {
            if wanted != start_name && is_plain_name(wanted) && !extra_names.iter().any(|n| n == wanted) {
                extra_names.push(wanted.to_owned());
            }
            false
        });
        extra_names
    }

    /// Exported alias names (distinct from `def_name`) under which admitted JS/TS barrels re-export `def_name`
    /// from `def_path` (e.g. `export { foo as bar } from "./impl"` -> `["bar"]`).
    pub(super) fn reexport_aliases_for(
        &self,
        def_path: &str,
        def_name: &str,
        allow_path: &impl Fn(&str) -> bool,
    ) -> Vec<String> {
        if !is_js_ts_path(def_path) {
            return Vec::new();
        }
        let mut queue = VecDeque::from([(def_path.to_owned(), def_name.to_owned(), 0usize)]);
        let mut seen = HashSet::from([(def_path.to_owned(), def_name.to_owned())]);
        let mut aliases = Vec::new();
        while let Some((cur_file, cur_name, depth)) = queue.pop_front() {
            if depth >= MAX_BARREL_DEPTH || seen.len() >= MAX_BARREL_STATES {
                break;
            }
            for (file, imp) in self.reexports_named(&cur_name) {
                if file == cur_file || !allow_path(file) || !is_js_ts_path(file) {
                    continue;
                }
                if !is_plain_name(imp.view.local) {
                    continue;
                }
                let matched = self.resolve_module_evidence(
                    file,
                    imp.view.module,
                    &cur_name,
                    None,
                    &cur_file,
                    &cur_name,
                    allow_path,
                ) == ModuleEvidence::Matched;
                if !matched {
                    continue;
                }
                if imp.view.local != def_name && !aliases.iter().any(|a| a == imp.view.local) {
                    aliases.push(imp.view.local.to_owned());
                }
                if seen.len() < MAX_BARREL_STATES && seen.insert((file.to_owned(), imp.view.local.to_owned())) {
                    queue.push_back((file.to_owned(), imp.view.local.to_owned(), depth + 1));
                }
            }
        }
        aliases
    }

    /// `path`'s symbols as `(name, kind, start, end, is_test)`, `None` where it has no graph entry.
    pub(crate) fn file_symbols_iter(
        &self,
        path: &str,
    ) -> Option<impl Iterator<Item = (&'a str, SymbolKind, usize, usize, bool)> + use<'a>> {
        let file = self.entry(path)?;
        Some(file.syms().map(|s| (s.name, s.kind, s.start(), s.end(), s.is_test)))
    }

    /// `path`'s symbols as the extractor produced them, empty where it has no graph entry.
    pub(crate) fn file_symbol_defs(&self, path: &str) -> Vec<SymbolDef> {
        self.entry(path).map_or_else(Vec::new, FileH::defs)
    }

    /// The imports `path` declares, empty when it contributes nothing.
    pub(crate) fn imports_of(&self, path: &str) -> Vec<ImportEntry> {
        self.entry(path).map_or_else(Vec::new, FileH::import_entries)
    }

    /// The container of `symbol`, defined in `path`, matched as [`Self::symbol_graph`] matches it.
    pub(crate) fn container_of(&self, path: &str, symbol: &SymbolDef) -> Option<&'a str> {
        let file = self.entry(path)?;
        file.sym(self.symbol_index(file, symbol)?)?.container
    }

    /// The type `self`/`this` names on `line` of `path`: the container of the innermost symbol spanning it that
    /// has one, or that symbol's own name when it is a type.
    pub(crate) fn container_at(&self, path: &str, line: usize) -> Option<&'a str> {
        let file = self.entry(path)?;
        let mut spanning: Vec<SymRec<'a>> = file.syms().filter(|s| s.start() <= line && line <= s.end()).collect();
        spanning.sort_by_key(|s| s.end() - s.start());
        spanning.into_iter().find_map(|s| s.container.or_else(|| TYPE_KINDS.contains(&s.kind).then_some(s.name)))
    }

    /// Whether `name` is a known type: a type definition, or the container of some definition of `method`, in a
    /// file `allow_path` admits. A rejected file's definitions never decide it.
    pub(crate) fn is_known_type(&self, name: &str, method: &str, allow_path: &impl Fn(&str) -> bool) -> bool {
        self.defs_named(method).any(|d| d.container == Some(name) && allow_path(d.path))
            || self.defs_named(name).any(|d| TYPE_KINDS.contains(&d.sym.kind) && allow_path(d.path))
    }

    /// Every live file's graph as a shard's [`SEC_GRAPH`] input: a delta file under the doc id `delta_doc` gives
    /// its path, a live base doc under `base_offset` plus its id. `None` where a delta file has no doc.
    ///
    /// [`SEC_GRAPH`]: super::super::shard::SEC_GRAPH
    pub(crate) fn shard_input(&self, base_offset: u32, delta_doc: impl Fn(&str) -> Option<u32>) -> Option<ShardGraphInput<'a>> {
        let mut input = ShardGraphInput::default();
        for (path, file) in self.all_live_files() {
            let doc_id = match file {
                FileH::Delta(..) => delta_doc(path)?,
                FileH::Base(_, doc) => base_offset.checked_add(doc)?,
            };
            let symbols: Vec<GraphSymbolInput<'a>> = file
                .syms()
                .map(|s| GraphSymbolInput {
                    name: s.name,
                    kind: s.kind,
                    is_test: s.is_test,
                    start_line: s.start_line,
                    end_line: s.end_line,
                    container: s.container,
                })
                .collect();
            let imports: Vec<ImpRec<'a>> = file.imps().collect();
            for (sym_idx, s) in symbols.iter().enumerate() {
                input.defs.push(GraphDefInput { name: s.name, doc_id, sym_idx: to_u32(sym_idx) });
            }
            for (imp_idx, imp) in imports.iter().enumerate().filter(|(_, imp)| imp.is_reexport) {
                let name = last_segment(imp.view.imported);
                if is_plain_name(name) {
                    input.reexports.push(GraphReexportInput { name, doc_id, imp_idx: to_u32(imp_idx) });
                }
            }
            input.files.push(ShardGraphFileInput {
                doc_id,
                symbols,
                imports: imports
                    .iter()
                    .map(|i| GraphImportInput {
                        local_name: i.view.local,
                        imported_name: i.view.imported,
                        module_path: i.view.module,
                        line: i.line,
                        is_reexport: i.is_reexport,
                    })
                    .collect(),
                refs: file
                    .sites()
                    .map(|r| GraphRefInput {
                        target_name: file.s(r.target_name),
                        receiver: r.receiver.map(|x| file.s(x)),
                        enclosing_idx: r.enclosing().map(to_u32),
                        line_and_flags: r.line_and_flags,
                    })
                    .collect(),
            });
        }
        if let (Some(base), Some(shard)) = (self.base, self.shard) {
            for sym in 1..=shard.sym_count() {
                let Some(name) = shard.sym_str(sym) else { continue };
                for site in shard.refs_by_name(sym).filter(|site| !base.is_tombstoned(site.file_id)) {
                    input.refs.push(GraphRefSiteInput {
                        name,
                        doc_id: base_offset.checked_add(site.file_id)?,
                        ref_idx: site.ref_idx,
                        receiver: site.receiver.and_then(|r| shard.sym_str(r.get())),
                        import_module_path: site.import_module_path.and_then(|m| shard.sym_str(m.get())),
                    });
                }
            }
        }
        let delta = self.delta;
        for (name, sites) in delta.refs_by_name_iter() {
            for site in sites {
                input.refs.push(GraphRefSiteInput {
                    name: delta.s(name),
                    doc_id: delta_doc(delta.file_path(site.file_id)?)?,
                    ref_idx: site.ref_idx,
                    receiver: site.receiver.map(|r| delta.s(r)),
                    import_module_path: site.import_module_path.map(|m| delta.s(m)),
                });
            }
        }
        Some(input)
    }
}

impl<'a> DefRef<'a> {
    fn of(path: &'a str, sym: SymRec<'a>) -> Self {
        Self { path, name: sym.name, sym, container: sym.container }
    }
}

/// Base doc `doc`'s symbols as its [`SEC_GRAPH`] holds them, empty where it has no graph entry.
///
/// [`SEC_GRAPH`]: super::super::shard::SEC_GRAPH
pub(crate) fn base_symbol_defs(base: &BaseLayer, doc: u32) -> Vec<SymbolDef> {
    let shard = base.shard.graph();
    if !shard.has_file_graph(doc) {
        return Vec::new();
    }
    FileH::Base(shard, doc).defs()
}

/// The queries of a graph with no base, as the tests ask them of a bare [`CallGraph`].
#[cfg(test)]
impl CallGraph {
    fn view_only(&self) -> GraphView<'_> {
        GraphView::new(None, self)
    }

    pub fn find_defs(&self, query: &str, allow_path: impl Fn(&str) -> bool) -> Vec<super::SymbolLocation> {
        self.view_only().find_defs(query, allow_path)
    }

    pub fn shortest_route(
        &self, from: &str, to: &str, max_depth: usize, allow_path: impl Fn(&str) -> bool,
    ) -> super::RouteReport {
        self.view_only().shortest_route(from, to, max_depth, allow_path)
    }
    pub fn symbol_graph(
        &self, path: &str, symbol: &SymbolDef, caps: super::GraphCaps, allow_path: impl Fn(&str) -> bool,
    ) -> super::SymbolGraph {
        self.view_only().symbol_graph(path, symbol, caps, allow_path)
    }

    pub fn transitive_callers(
        &self, def_path: &str, def: &SymbolDef, max_depth: u8, cap: usize, allow_path: impl Fn(&str) -> bool,
    ) -> super::TransitiveCallersReport {
        self.view_only().transitive_callers(def_path, def, max_depth, cap, allow_path)
    }

    pub fn file_impact(&self, rel_path: &str, cap: usize, allow_path: impl Fn(&str) -> bool) -> super::FileImpactReport {
        self.view_only().file_impact(rel_path, cap, allow_path)
    }

    pub fn removed_symbols(
        &self, diffs: &[super::FileDiff], max_sites_per_symbol: usize, allow_path: impl Fn(&str) -> bool,
    ) -> super::RemovedSymbolsReport {
        self.view_only().removed_symbols(diffs, max_sites_per_symbol, allow_path)
    }

}
