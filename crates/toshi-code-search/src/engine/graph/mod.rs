//! Incremental 1-hop call and reference graph over the tree-sitter analysis of every indexed file.
//!
//! Each file's definitions and reference sites are indexed by name; an import alias is indexed under both the
//! name the file uses and the name it imports. Upserting or removing a file drops every entry it held first, so
//! no edge or definition outlives the text it was read from.
//!
//! Names, containers, receivers and module paths are interned once in an internal `SymPool`; a file keeps compact
//! records over the pool's ids and the by-name indexes hold `(file, index)` pairs, so the graph owns each string
//! once however many sites name it.
//!
//! A query resolves a symbol's callers, tests and callees with static hints only: the receiver or path qualifier
//! of a call, the enclosing container, the import a name came through, and locality. A call naming a different
//! known type is no edge, and an ultra-generic method name (`new`, `get`, `clone`, ...) is an edge only where a
//! receiver, container or import ties it to the symbol. Every edge's path passes the caller's `allow_path`.

use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use super::ast::{AstFileAnalysis, last_segment};
use super::ast_arena::CompactAstAnalysis;
use super::symbols::{SymbolDef, SymbolKind};

mod callees;
mod depth2;
mod file_impact;
mod implements;
mod module;
mod overlay;
mod pool;
mod removed_symbols;
mod routes;
mod score_cache;
mod table;
mod test_reach;
mod ts_paths;
#[cfg(test)]
mod compact_tests;
#[cfg(test)]
mod implements_tests;
#[cfg(test)]
mod mod_qual_tests;
#[cfg(test)]
mod reaching_tests;
#[cfg(test)]
mod routes_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod ts_paths_tests;

#[cfg(test)]
use module::module_evidence;
use module::{
    ImportView, ModuleEvidence, is_js_ts_path, is_plain_name, is_relative_module, module_matches, parent,
    resolve_ref_in, starts_upper,
};
pub(crate) use overlay::{GraphView, ShardFileRefs, ShardSites, base_symbol_defs};
use overlay::{FileH, GraphRef, SymRec};
pub(crate) use pool::{
    CompactImport, CompactRef, CompactSymbol, FileGraphEntry, GlobalRefSite, REF_LINE_BITS, REF_LINE_MASK, SymId, SymPool,
};
use pool::{OneOrMany, to_u32};
use score_cache::{PreparedTarget, ScoreCache};
use table::{FileId, FileTable, drop_keys, is_test_file, is_test_file_path, rank_sites, sort_edges};
pub(crate) use ts_paths::{
    MAX_CONFIG_BYTES as MAX_TS_CONFIG_BYTES, TsPathIndex, is_ts_config_candidate,
};

pub use callees::{TRANSITIVE_CALLEES_NOTE, TransitiveCalleeEdge, TransitiveCalleesReport};
pub use depth2::{
    MAX_TRANSITIVE_DEPTH, TRANSITIVE_CALLERS_NOTE, TransitiveCallerEdge, TransitiveCallersReport, verify_call_line_fresh,
};
pub use file_impact::{DependentFile, FileImpactReport};
pub(crate) use implements::SupertypeNames;
pub use implements::{Implementer, TraitDispatch};
pub use removed_symbols::{
    DEFAULT_MAX_SITES_PER_SYMBOL, FileDiff, RemovedSymbolImpact, RemovedSymbolsReport, SurvivingSite,
    SurvivingSiteKind,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub use routes::{MAX_ROUTE_DEPTH, MAX_ROUTE_NODES, RouteHop, RouteOutcome, RouteReport};
pub use test_reach::{ReachingTest, ReachingTests, StoppedHub, TestHop};
/// A definition found by name, with its file, enclosing container and test flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolLocation {
    pub path: String,
    pub def: SymbolDef,
    pub container: Option<String>,
    pub is_test: bool,
}

/// One edge of a [`SymbolGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphEdge {
    pub path: String,
    pub line: usize,
    /// The enclosing symbol's name for a caller or test, the target definition's name for a callee.
    pub symbol: Option<String>,
    pub container: Option<String>,
    /// 1 to 100: how strongly the static hints tie the edge to the symbol.
    pub confidence: u8,
}

/// How many edges of each kind a [`SymbolGraph`] keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphCaps {
    pub callers: usize,
    pub tests: usize,
    pub callees: usize,
}

impl GraphCaps {
    pub const SEARCH: Self = Self { callers: 6, tests: 4, callees: 6 };
    pub const TRACE: Self = Self { callers: 15, tests: 8, callees: 12 };
}

/// A symbol's 1-hop neighbourhood: production callers, test callers and the definitions it calls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolGraph {
    pub callers: Vec<GraphEdge>,
    pub tests: Vec<GraphEdge>,
    pub callees: Vec<GraphEdge>,
}

/// Method names so common that an unqualified call is no evidence of which definition it reaches.
const GENERIC_NAMES: &[&str] = &[
    "new", "get", "set", "clone", "len", "ok", "err", "from", "into", "default", "fmt", "drop", "eq", "to_string",
    "push", "pop", "next", "iter", "map", "collect", "unwrap", "expect",
];

/// Receivers naming the enclosing instance or type, which the extractor leaves as is outside a container.
const SELF_RECEIVERS: &[&str] = &["self", "Self", "this", "super", "cls"];

/// Symbol kinds that name a type, so a receiver naming one is a known container.
const TYPE_KINDS: &[SymbolKind] = &[
    SymbolKind::Struct,
    SymbolKind::Enum,
    SymbolKind::Trait,
    SymbolKind::Impl,
    SymbolKind::Type,
    SymbolKind::Class,
    SymbolKind::Interface,
    SymbolKind::Message,
    SymbolKind::Service,
];

/// The workspace's definitions and reference sites, indexed by name and maintained file by file.
#[derive(Debug, Default)]
pub struct CallGraph {
    /// Every name, container, receiver and module path the files below mention.
    pool: SymPool,
    /// Interns the path of every file in `files`, so ref sites and re-exports name a file by id.
    file_table: FileTable,
    files: HashMap<FileId, FileGraphEntry>,
    /// Definitions by name: the file and the index into its symbols.
    defs_by_name: HashMap<SymId, OneOrMany<(FileId, u32)>>,
    refs_by_name: HashMap<SymId, OneOrMany<GlobalRefSite>>,
    /// `pub use`s and JS/TS `export ... from` re-exports by the name they re-export: `(file, import_idx)`.
    reexports_by_name: HashMap<SymId, OneOrMany<(FileId, u32)>>,
    /// In-memory parsed `tsconfig*.json`, `jsconfig*.json`, and `package.json` configs for delta files.
    ts_paths: TsPathIndex,
}

/// A definition in the graph with its file and resolved strings.
#[derive(Debug, Clone, Copy)]
struct DefRef<'a> {
    path: &'a str,
    name: &'a str,
    sym: SymRec<'a>,
    container: Option<&'a str>,
}

/// The definition an edge is scored against.
struct Target<'a> {
    path: &'a str,
    name: &'a str,
    container: Option<&'a str>,
    start_line: usize,
}

/// A reference site with its file and resolved hints, as scoring reads it.
struct RefView<'path, 'a> {
    path: &'path str,
    site: CompactRef,
    receiver: Option<&'a str>,
    module: Option<&'a str>,
    enclosing: Option<SymRec<'a>>,
    /// The enclosing symbol's container, resolved.
    caller_container: Option<&'a str>,
}

impl CallGraph {
    /// Replaces everything `path` contributed with what `analysis` holds.
    pub fn upsert_file(&mut self, path: &str, analysis: &AstFileAnalysis) {
        self.remove_file(path);
        // A file of imports alone (a re-export facade) still names aliases the caller check follows.
        if analysis.symbols.is_empty() && analysis.refs.is_empty() && analysis.imports.is_empty() {
            return;
        }
        let file_id = self.file_table.intern(path);
        let symbols: Box<[CompactSymbol]> = analysis.symbols.iter().map(|s| self.pool.compact_symbol(s)).collect();
        let imports: Box<[_]> = analysis.imports.iter().map(|i| self.pool.compact_import(i)).collect();
        let js_ts = is_js_ts_path(path);
        let views: Vec<ImportView<'_>> = analysis
            .imports
            .iter()
            .filter(|i| !(js_ts && i.is_reexport))
            .map(ImportView::from_entry)
            .collect();
        let mut refs = Vec::with_capacity(analysis.refs.len());
        let mut ref_targets = Vec::with_capacity(analysis.refs.len());
        for site in &analysis.refs {
            refs.push(self.pool.compact_ref(site));
            ref_targets.push((site.target_name.as_str(), site.receiver.as_deref()));
        }
        let reexports = analysis
            .imports
            .iter()
            .enumerate()
            .filter(|(_, imp)| imp.is_reexport)
            .map(|(imp_idx, imp)| (imp_idx, imp.imported_name.as_str()));
        self.finish_upsert_file(file_id, symbols, imports, refs, &views, &ref_targets, reexports);
    }

    /// Replaces everything `path` contributed using a flat arena-backed analysis without allocating per-item `String`s.
    pub fn upsert_compact_file(&mut self, path: &str, analysis: &CompactAstAnalysis) {
        self.remove_file(path);
        if analysis.is_empty() {
            return;
        }
        let file_id = self.file_table.intern(path);
        let symbols: Box<[CompactSymbol]> = analysis
            .symbols
            .iter()
            .map(|s| self.pool.compact_arena_symbol(analysis, s))
            .collect();
        let imports: Box<[_]> = analysis
            .imports
            .iter()
            .map(|i| self.pool.compact_arena_import(analysis, i))
            .collect();
        let js_ts = is_js_ts_path(path);
        let views: Vec<ImportView<'_>> = analysis
            .imports
            .iter()
            .filter(|i| !(js_ts && i.is_reexport))
            .map(|i| ImportView::from_arena(analysis, i))
            .collect();
        let mut refs = Vec::with_capacity(analysis.refs.len());
        let mut ref_targets = Vec::with_capacity(analysis.refs.len());
        for site in &analysis.refs {
            refs.push(self.pool.compact_arena_ref(analysis, site));
            ref_targets.push((analysis.str(site.target_name), analysis.opt_str(site.receiver)));
        }
        let reexports = analysis
            .imports
            .iter()
            .enumerate()
            .filter(|(_, imp)| imp.is_reexport)
            .map(|(imp_idx, imp)| (imp_idx, analysis.str(imp.imported_name)));
        self.finish_upsert_file(file_id, symbols, imports, refs, &views, &ref_targets, reexports);
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_upsert_file<'a>(
        &mut self,
        file_id: FileId,
        symbols: Box<[CompactSymbol]>,
        imports: Box<[CompactImport]>,
        refs: Vec<CompactRef>,
        views: &[ImportView<'a>],
        ref_targets: &[(&'a str, Option<&'a str>)],
        reexports: impl Iterator<Item = (usize, &'a str)>,
    ) {
        let mut def_keys = HashSet::new();
        for (idx, sym) in symbols.iter().enumerate() {
            match self.defs_by_name.entry(sym.name) {
                Entry::Occupied(mut e) => e.get_mut().push((file_id, to_u32(idx))),
                Entry::Vacant(e) => {
                    e.insert(OneOrMany::One((file_id, to_u32(idx))));
                }
            }
            def_keys.insert(sym.name);
        }
        let mut ref_keys = HashSet::new();
        for (ref_idx, &(target_name, recv)) in ref_targets.iter().enumerate() {
            let resolved = resolve_ref_in(target_name, recv, views);
            let receiver = resolved.receiver.map(|r| self.pool.intern(r));
            let import_module_path = resolved.module.as_deref().map(|m| self.pool.intern(m));
            for name in resolved.names {
                let key = self.pool.intern(name);
                let site = GlobalRefSite { file_id, ref_idx: to_u32(ref_idx), receiver, import_module_path };
                match self.refs_by_name.entry(key) {
                    Entry::Occupied(mut e) => e.get_mut().push(site),
                    Entry::Vacant(e) => {
                        e.insert(OneOrMany::One(site));
                    }
                }
                ref_keys.insert(key);
            }
        }
        let mut reexport_keys = HashSet::new();
        for (imp_idx, imported_name) in reexports {
            let name = last_segment(imported_name);
            if is_plain_name(name) {
                let key = self.pool.intern(name);
                match self.reexports_by_name.entry(key) {
                    Entry::Occupied(mut e) => e.get_mut().push((file_id, to_u32(imp_idx))),
                    Entry::Vacant(e) => {
                        e.insert(OneOrMany::One((file_id, to_u32(imp_idx))));
                    }
                }
                reexport_keys.insert(key);
            }
        }
        self.files.insert(
            file_id,
            FileGraphEntry {
                symbols,
                imports,
                refs: refs.into_boxed_slice(),
                def_keys: def_keys.into_iter().collect(),
                ref_keys: ref_keys.into_iter().collect(),
                reexport_keys: reexport_keys.into_iter().collect(),
            },
        );
    }

    /// Inserts or replaces an indexed JS/TS config file (`tsconfig*.json`, `jsconfig*.json`, `package.json`).
    pub(crate) fn upsert_ts_config(&mut self, path: &str, content: Option<&str>) {
        self.ts_paths.upsert(path, content);
    }

    /// Whether no file contributes anything.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.defs_by_name.is_empty()
            && self.refs_by_name.is_empty()
            && self.files.is_empty()
            && self.ts_paths.is_empty()
    }

    /// Drops every definition and reference site `path` contributed. With the last file gone the graph resets,
    /// which also frees the string pool and the index tables' spare capacity.
    pub fn remove_file(&mut self, path: &str) {
        self.ts_paths.remove(path);
        let Some(id) = self.file_table.lookup(path) else {
            return;
        };
        let Some(entry) = self.files.remove(&id) else {
            return;
        };
        self.file_table.remove(path);
        drop_keys(&mut self.defs_by_name, &entry.def_keys, |(file, _)| *file != id);
        drop_keys(&mut self.refs_by_name, &entry.ref_keys, |site| site.file_id != id);
        drop_keys(&mut self.reexports_by_name, &entry.reexport_keys, |(file, _)| *file != id);
        if self.files.is_empty() {
            if self.ts_paths.is_empty() {
                *self = Self::default();
            } else {
                self.pool = SymPool::default();
                self.file_table = FileTable::default();
                self.defs_by_name = HashMap::default();
                self.refs_by_name = HashMap::default();
                self.reexports_by_name = HashMap::default();
            }
        }
    }

    /// The path `id` names, `None` once its file is removed.
    pub(crate) fn file_path(&self, id: FileId) -> Option<&str> {
        self.file_table.path(id)
    }

    /// The string `id` names.
    fn s(&self, id: SymId) -> &str {
        self.pool.resolve(id)
    }

    /// What `path` contributed, `None` when it contributes nothing.
    fn entry(&self, path: &str) -> Option<&FileGraphEntry> {
        self.files.get(&self.file_table.lookup(path)?)
    }

    #[allow(dead_code)]
    pub(crate) fn shrink_to_fit(&mut self) {
        self.pool.shrink_to_fit();
        self.file_table.shrink_to_fit();
        self.files.shrink_to_fit();
        for v in self.defs_by_name.values_mut() {
            v.shrink_to_fit();
        }
        for v in self.refs_by_name.values_mut() {
            v.shrink_to_fit();
        }
        for v in self.reexports_by_name.values_mut() {
            v.shrink_to_fit();
        }
        self.defs_by_name.shrink_to_fit();
        self.refs_by_name.shrink_to_fit();
        self.reexports_by_name.shrink_to_fit();
        self.ts_paths.shrink_to_fit();
    }

    /// A definition found by name in a test, as the extractor produced it.
    #[cfg(test)]
    fn test_def(&self, path: &str, name: &str) -> Option<SymbolDef> {
        let entry = self.entry(path)?;
        entry.symbols.iter().find(|s| self.s(s.name) == name).map(|s| self.pool.symbol_def(s))
    }
}

fn file_stem(file: &str) -> &str {
    file.split('.').next().unwrap_or(file)
}

fn is_index_root(stem: &str) -> bool {
    matches!(stem, "mod" | "lib" | "index" | "__init__")
}

/// Whether `path` is the file for module `module`: its stem, or its parent directory for an index/module root.
fn path_matches_module(path: &str, module: &str) -> bool {
    let mut parts = path.rsplit('/');
    let Some(file) = parts.next() else { return false };
    let stem = file_stem(file);
    stem == module || (is_index_root(stem) && parts.next().is_some_and(|p| p == module))
}

const FILE_QUAL_EXTS: &[&str] =
    &["rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "java", "c", "h", "astro", "vue", "svelte"];

fn looks_like_file_qual(qual: &str) -> bool {
    let q = qual.trim();
    !q.is_empty()
        && !q.contains("::")
        && (q.contains('/') || q.rsplit_once('.').is_some_and(|(s, e)| !s.is_empty() && FILE_QUAL_EXTS.contains(&e)))
}

fn path_matches_file_qual(path: &str, qual: &str) -> bool {
    let qual = qual.trim().trim_start_matches("./").trim_start_matches('/');
    !qual.is_empty() && (path == qual || path.ends_with(&format!("/{qual}")))
}

fn module_prefix_matches(path: &str, prefix_segs: &[&str]) -> usize {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return 0;
    }
    let module_idx = if is_index_root(file_stem(parts[parts.len() - 1])) {
        if parts.len() < 2 {
            return 0;
        }
        parts.len() - 2
    } else {
        parts.len() - 1
    };
    let preceding = &parts[..module_idx];
    let mut count = 0;
    for (expected, actual) in prefix_segs.iter().rev().zip(preceding.iter().rev()) {
        if expected == actual {
            count += 1;
        } else {
            break;
        }
    }
    count
}

impl<'a> GraphView<'a> {
    fn location(&self, d: &DefRef<'_>) -> SymbolLocation {
        SymbolLocation {
            path: d.path.to_owned(),
            def: d.sym.def(),
            container: d.container.map(str::to_owned),
            is_test: d.sym.is_test,
        }
    }

    /// The index of `symbol` among `file`'s symbols: an exact match, else the same name on the same start line.
    fn symbol_index(&self, file: FileH<'_>, symbol: &SymbolDef) -> Option<usize> {
        let at = |pred: &dyn Fn(&SymRec<'_>) -> bool| (0..file.sym_count()).find(|&i| file.sym(i).is_some_and(|s| pred(&s)));
        at(&|s| s.name == symbol.name && s.kind == symbol.kind && s.start() == symbol.start_line && s.end() == symbol.end_line)
            .or_else(|| at(&|s| s.name == symbol.name && s.start() == symbol.start_line))
    }

    /// Whether `sym` is the definition `def` describes.
    fn is_def(&self, sym: &SymRec<'_>, def: &SymbolDef) -> bool {
        sym.name == def.name && sym.kind == def.kind && sym.start() == def.start_line && sym.end() == def.end_line
    }

    /// The definitions `query` names (`parse`, `Foo::parse` or `Foo.parse`) in paths `allow_path` admits,
    /// production code first, then the one most other files call, then by path and line. An `impl` block is returned
    /// only when no other definition matches.
    pub fn find_defs(&self, query: &str, allow_path: impl Fn(&str) -> bool) -> Vec<SymbolLocation> {
        let query = query.trim();
        let split = query
            .rfind("::")
            .map(|i| (&query[..i], &query[i + 2..]))
            .or_else(|| query.rfind('.').map(|i| (&query[..i], &query[i + 1..])));
        let (raw_qual, container, name) = match split {
            Some((c, n)) => (Some(c.trim()), Some(last_segment(c)), n.trim()),
            None => (None, None, query),
        };
        if name.is_empty() || container.is_some_and(str::is_empty) {
            return Vec::new();
        }
        let file_qual = raw_qual.and_then(|q| {
            if looks_like_file_qual(q) {
                Some((q, None))
            } else {
                q.rsplit_once("::").filter(|(p, _)| looks_like_file_qual(p)).map(|(p, c)| (p, Some(c.trim())))
            }
        });
        let (mut non_impl, mut impls): (Vec<DefRef<'_>>, Vec<DefRef<'_>>) = self
            .defs_named(name)
            .filter(|d| allow_path(d.path))
            .filter(|d| match file_qual {
                Some((p, cont)) => path_matches_file_qual(d.path, p) && cont.is_none_or(|c| d.container == Some(c)),
                None => container.is_none_or(|c| d.container == Some(c)),
            })
            .partition(|d| d.sym.kind != SymbolKind::Impl);
        // Module-qualified fallback (`mod::fn`, `mod.fn`, `a::b::fn`): only when no type/impl container matched.
        if non_impl.is_empty() && impls.is_empty() && let Some(qual) = raw_qual {
            let segments: Vec<&str> = qual
                .split([':', '.'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let Some((&target_mod, prefix_segs)) = segments.split_last() {
                let mut candidates: Vec<DefRef<'_>> = self
                    .defs_named(name)
                    .filter(|d| allow_path(d.path) && path_matches_module(d.path, target_mod))
                    .collect();
                if !prefix_segs.is_empty() {
                    let max_match =
                        candidates.iter().map(|d| module_prefix_matches(d.path, prefix_segs)).max().unwrap_or(0);
                    if max_match > 0 {
                        candidates.retain(|d| module_prefix_matches(d.path, prefix_segs) == max_match);
                    }
                }
                (non_impl, impls) = candidates.into_iter().partition(|d| d.sym.kind != SymbolKind::Impl);
            }
        }
        // An `impl` block shares its type's name; it only answers when no declaration (struct, enum, trait, ...)
        // does, so extension impls without a local declaration stay findable.
        let out = if non_impl.is_empty() { impls } else { non_impl };
        if out.len() < 2 {
            return out.iter().map(|d| self.location(d)).collect();
        }
        let counts = self.external_caller_counts(name, &out, &allow_path);
        let mut ranked: Vec<(usize, DefRef<'_>)> = counts.into_iter().zip(out).collect();
        ranked.sort_by(|(n, a), (m, b)| {
            (a.sym.is_test, Reverse(n), a.path, a.sym.start_line).cmp(&(b.sym.is_test, Reverse(m), b.path, b.sym.start_line))
        });
        ranked.iter().map(|(_, d)| self.location(d)).collect()
    }

    pub(crate) fn sibling_defs(&self, name: &str) -> impl Iterator<Item = (&'a str, SymbolDef)> {
        self.defs_named(name).map(|d| (d.path, d.sym.def()))
    }

    /// Admitted containers of definitions named `method`, the container half of `is_known_type`.
    pub(crate) fn method_containers(&self, method: &str, allow_path: &impl Fn(&str) -> bool) -> HashSet<&'a str> {
        self.defs_named(method).filter_map(|d| d.container.filter(|_| allow_path(d.path))).collect()
    }

    /// Whether `name` names a type definition in any admitted path.
    pub(crate) fn is_type_def(&self, name: &str, allow_path: &impl Fn(&str) -> bool) -> bool {
        self.defs_named(name).any(|d| TYPE_KINDS.contains(&d.sym.kind) && allow_path(d.path))
    }

    /// For each of `locs`, all named `name`, how many non-test files other than its own refer to it. A reference
    /// counts only for the definitions it scores best, and only with a confidence of at least 50.
    fn external_caller_counts(&self, name: &str, locs: &[DefRef<'_>], allow: &impl Fn(&str) -> bool) -> Vec<usize> {
        let mut files: Vec<HashSet<&str>> = vec![HashSet::new(); locs.len()];
        let mut cache = ScoreCache::new(allow);
        let targets: Vec<_> = locs.iter().map(|loc| {
            let target = Target { path: loc.path, name: loc.name, container: loc.container, start_line: loc.sym.start() };
            let prepared = cache.prepared_target(self, &target);
            (target, prepared)
        }).collect();
        let mut scores = Vec::with_capacity(targets.len());
        for g in self.refs_named(name) {
            let g_path = g.path;
            if !cache.allows(g_path) {
                continue;
            }
            let production = !g.file.is_test_file(g_path);
            let counted = |v: &RefView| production && !v.site.is_in_test() && !v.enclosing.is_some_and(|e| e.is_test);
            let Some(view) = self.view(&g).filter(counted) else {
                continue;
            };
            scores.clear();
            scores.extend(targets.iter().map(|(target, prepared)| cache.score_named(self, target, prepared, &view, target.name)));
            let Some(best) = scores.iter().copied().flatten().max().filter(|&c| c >= 50) else {
                continue;
            };
            for (idx, (&score, loc)) in scores.iter().zip(locs).enumerate() {
                if score == Some(best) && g_path != loc.path {
                    files[idx].insert(g_path);
                }
            }
        }
        files.into_iter().map(|s| s.len()).collect()
    }

    /// The callers, tests and callees of `symbol`, defined in `path`, whose paths `allow_path` admits, best first
    /// and cut to `caps`. Callers and tests list each file's best site before any file's second.
    pub fn symbol_graph(
        &self,
        path: &str,
        symbol: &SymbolDef,
        caps: GraphCaps,
        allow_path: impl Fn(&str) -> bool,
    ) -> SymbolGraph {
        let mut graph = SymbolGraph::default();
        let Some(entry) = self.entry(path) else {
            return graph;
        };
        let target_idx = self.symbol_index(entry, symbol);
        let target = Target {
            path,
            name: &symbol.name,
            container: target_idx.and_then(|i| entry.sym(i)).and_then(|s| s.container),
            start_line: symbol.start_line,
        };

        let mut cache = ScoreCache::new(&allow_path);
        let prepared = cache.prepared_target(self, &target);
        let mut callers = Vec::new();
        let mut tests = Vec::new();
        let reexport_aliases = self.reexport_aliases_for(path, &symbol.name, &|p| cache.admits(p));
        let mut seen_refs = (!reexport_aliases.is_empty()).then(HashSet::new);
        let search_names = std::iter::once(symbol.name.as_str()).chain(reexport_aliases.iter().map(String::as_str));
        for ref_name in search_names {
            for g in self.refs_named(ref_name) {
                let g_path = g.path;
                if !cache.allows(g_path) || seen_refs.as_mut().is_some_and(|seen| !seen.insert((g_path, g.ref_idx))) {
                    continue;
                }
                let Some(view) = self.view(&g) else {
                    continue;
                };
                let in_target = g_path == path
                    && match target_idx {
                        Some(_) => view.site.enclosing() == target_idx,
                        None => view.site.line() == symbol.start_line,
                    };
                if in_target {
                    continue;
                }
                let Some(confidence) = cache.score_named(self, &target, &prepared, &view, ref_name) else {
                    continue;
                };
                let is_test = view.site.is_in_test() || view.enclosing.is_some_and(|e| e.is_test);
                let edge = GraphEdge {
                    path: g_path.to_owned(),
                    line: view.site.line(),
                    symbol: view.enclosing.map(|e| e.name.to_owned()),
                    container: view.caller_container.map(str::to_owned),
                    confidence,
                };
                let site = (edge, view.site.enclosing());
                if is_test {
                    tests.push(site);
                } else {
                    callers.push(site);
                }
            }
        }
        for edge in self.reexport_sites(path, &symbol.name, &|p| cache.admits(p)) {
            let sites = if is_test_file_path(&edge.path) { &mut tests } else { &mut callers };
            sites.push((edge, None));
        }
        graph.callers = rank_sites(callers, caps.callers);
        graph.tests = rank_sites(tests, caps.tests);

        if let Some(idx) = target_idx {
            graph.callees = self.callees(path, entry, idx, symbol, caps.callees, &mut cache);
        }
        graph
    }

    /// The `pub use`s and JS/TS `export ... from` re-exports of `name` in other files that reach `path`.
    fn reexport_sites(&self, path: &str, name: &str, allow_path: &impl Fn(&str) -> bool) -> Vec<GraphEdge> {
        self.reexports_named(name)
            .filter_map(|(file, imp)| {
                if file == path || !allow_path(file) {
                    return None;
                }
                let confidence = match self.resolve_module_evidence(file, imp.view.module, name, None, path, name, allow_path) {
                    ModuleEvidence::Matched => 65,
                    ModuleEvidence::Neutral => 45,
                    ModuleEvidence::Mismatch | ModuleEvidence::DefiniteMismatch => return None,
                };
                Some(GraphEdge {
                    path: file.to_owned(),
                    line: (imp.line as usize).max(1),
                    symbol: None,
                    container: None,
                    confidence,
                })
            })
            .collect()
    }

    /// The definitions the references inside symbol `idx` of `path` resolve to.
    fn callees<'q>(
        &self,
        path: &'q str,
        entry: FileH<'a>,
        idx: usize,
        symbol: &SymbolDef,
        cap: usize,
        cache: &mut ScoreCache<'q, impl Fn(&str) -> bool>,
    ) -> Vec<GraphEdge>
    where
        'a: 'q,
    {
        let mut edges: Vec<_> = self.resolved_callees(path, entry, idx, symbol, cache)
            .into_iter()
            .map(|(confidence, def)| GraphEdge {
                path: def.path.to_owned(),
                line: def.sym.start(),
                symbol: Some(def.name.to_owned()),
                container: def.container.map(str::to_owned),
                confidence,
            })
            .collect();
        sort_edges(&mut edges);
        let mut seen = HashSet::new();
        edges.retain(|e| seen.insert((e.symbol.clone(), e.path.clone(), e.line)));
        edges.truncate(cap);
        edges
    }

    fn view(&self, g: &GraphRef<'a>) -> Option<RefView<'a, 'a>> {
        let site = g.file.site(g.ref_idx as usize)?;
        let enclosing = site.enclosing().and_then(|i| g.file.sym(i));
        Some(RefView {
            path: g.path,
            site,
            receiver: g.receiver,
            module: g.module,
            enclosing,
            caller_container: enclosing.and_then(|e| e.container),
        })
    }

    /// How strongly `view` ties to `target`, 1 to 100, or `None` where it plainly reaches something else.
    fn score(&self, target: &Target<'_>, view: &RefView<'_, '_>, allow_path: &impl Fn(&str) -> bool) -> Option<u8> {
        self.score_named(target, view, target.name, allow_path)
    }

    /// Use direct lookups for one-off scores without a shared query cache.
    fn score_named(
        &self,
        target: &Target<'_>,
        view: &RefView<'_, '_>,
        ref_name: &str,
        allow_path: &impl Fn(&str) -> bool,
    ) -> Option<u8> {
        let prepared = PreparedTarget::new(self, target);
        if let Some(in_scope) = prepared.rust_nested_fn_in_scope(target, view) {
            return in_scope.then_some(if view.site.is_call() { 85 } else { 80 });
        }
        let evidence = view.module.map(|m| {
            self.resolve_module_evidence(view.path, m, ref_name, view.receiver, target.path, target.name, allow_path)
        });
        if ref_name != target.name && evidence != Some(ModuleEvidence::Matched) {
            return None;
        }
        if evidence == Some(ModuleEvidence::DefiniteMismatch) {
            return None;
        }
        let is_ns_recv = view.receiver.is_some_and(|r| self.is_namespace_import(view.path, r, view.module));
        prepared.score(target, view, evidence, is_ns_recv, |r| self.is_known_type(r, target.name, allow_path))
    }
}
