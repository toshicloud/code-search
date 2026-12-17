//! The symbols a diff removes, and every surviving site that still names one of them.
//!
//! A diff's `before` and `after` texts are parsed in memory; the graph holds the workspace as it stood, so a
//! deleted file's entry is ignored and a modified file's entry is replaced by its `after` analysis. A surviving
//! site is then a call, type reference, re-export or import that the same static hints the 1-hop graph uses tie
//! to the removed definition.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use super::super::ast::{AstFileAnalysis, analyze_file, last_segment};
use super::super::symbols::SymbolKind;
use super::overlay::FileH;
use super::{
    GENERIC_NAMES, GraphView, ImportView, SELF_RECEIVERS, TYPE_KINDS, is_relative_module, is_test_file,
    module_matches, resolve_ref_in, starts_upper,
};

/// How many surviving sites a report keeps for each removed symbol unless the caller says otherwise.
pub const DEFAULT_MAX_SITES_PER_SYMBOL: usize = 5;

/// One file's text before and after a change: `None` where the change creates or deletes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// How a surviving site names a removed symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SurvivingSiteKind {
    /// A call, the strongest evidence the removal breaks the site.
    Call,
    /// A reference that is not a call, such as a type annotation.
    TypeRef,
    /// A re-export of the symbol from a barrel file.
    Reexport,
    /// An import of the symbol.
    Import,
}

/// One surviving site that still names a removed symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivingSite {
    pub path: String,
    pub line: usize,
    /// The enclosing symbol's name, where the site sits inside one.
    pub symbol: Option<String>,
    pub kind: SurvivingSiteKind,
    pub is_test: bool,
}

/// One symbol a diff removes, with the surviving sites that still name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedSymbolImpact {
    pub path: String,
    pub name: String,
    pub container: Option<String>,
    pub kind: SymbolKind,
    pub old_line: usize,
    pub file_deleted: bool,
    /// The surviving sites, best first and cut to the caller's cap.
    pub used_by: Vec<SurvivingSite>,
    /// How many surviving sites it has, before the cap.
    pub used_by_total: usize,
}

/// What one change removes, and what still names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemovedSymbolsReport {
    pub removed: Vec<RemovedSymbolImpact>,
    pub removed_total: usize,
    /// How many of `removed` still have a surviving site.
    pub still_used_total: usize,
}

impl GraphView<'_> {
    /// The symbols `diffs` remove, each with up to `max_sites_per_symbol` surviving sites in paths
    /// `allow_path` admits.
    pub fn removed_symbols(
        &self,
        diffs: &[FileDiff],
        max_sites_per_symbol: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> RemovedSymbolsReport {
        let ctx = Ctx::new(*self, diffs, &allow_path);
        let mut removed = ctx.collect_removed(diffs);
        if removed.is_empty() {
            return RemovedSymbolsReport::default();
        }
        let index = Index::build(&ctx);
        for rem in &mut removed {
            let mut sites = ctx.surviving_sites(rem, &index);
            sites.sort_by(|a, b| {
                (a.is_test, a.kind, &a.path, a.line, &a.symbol).cmp(&(b.is_test, b.kind, &b.path, b.line, &b.symbol))
            });
            rem.used_by_total = sites.len();
            sites.truncate(max_sites_per_symbol);
            rem.used_by = sites;
        }
        removed.sort_by(|a, b| {
            (a.used_by_total == 0, Reverse(a.used_by_total), &a.path, a.old_line, &a.name).cmp(&(
                b.used_by_total == 0,
                Reverse(b.used_by_total),
                &b.path,
                b.old_line,
                &b.name,
            ))
        });
        let still_used_total = removed.iter().filter(|r| r.used_by_total > 0).count();
        RemovedSymbolsReport { removed_total: removed.len(), still_used_total, removed }
    }
}

/// The workspace as it stands after the diffs: the graph, less the deleted files, with each modified file
/// replaced by its `after` analysis.
struct Ctx<'a> {
    graph: GraphView<'a>,
    allow: &'a dyn Fn(&str) -> bool,
    deleted: HashSet<&'a str>,
    overlays: HashMap<&'a str, AstFileAnalysis>,
}

/// A surviving file's analysis, from the graph or an overlay.
#[derive(Clone, Copy)]
enum FileView<'a> {
    Graph(FileH<'a>),
    Overlay(&'a AstFileAnalysis),
}

/// One symbol of a [`FileView`], with its strings resolved.
#[derive(Clone, Copy)]
struct SymView<'a> {
    name: &'a str,
    kind: SymbolKind,
    container: Option<&'a str>,
    is_test: bool,
}

/// One reference site of a [`FileView`].
#[derive(Clone, Copy)]
struct SiteView {
    line: usize,
    is_call: bool,
    is_in_test: bool,
    /// Index of the innermost enclosing symbol.
    enclosing: Option<usize>,
}

impl<'a> FileView<'a> {
    fn symbol(self, i: usize) -> Option<SymView<'a>> {
        match self {
            Self::Graph(file) => file.sym(i).map(|s| SymView {
                name: s.name,
                kind: s.kind,
                container: s.container,
                is_test: s.is_test,
            }),
            Self::Overlay(a) => a.symbols.get(i).map(|s| SymView {
                name: &s.def.name,
                kind: s.def.kind,
                container: s.container.as_deref(),
                is_test: s.is_test,
            }),
        }
    }

    fn symbol_count(self) -> usize {
        match self {
            Self::Graph(file) => file.sym_count(),
            Self::Overlay(a) => a.symbols.len(),
        }
    }

    fn symbols(self) -> impl Iterator<Item = SymView<'a>> {
        (0..self.symbol_count()).filter_map(move |i| self.symbol(i))
    }

    fn site(self, i: usize) -> Option<SiteView> {
        match self {
            Self::Graph(file) => file.site(i).map(|r| SiteView {
                line: r.line(),
                is_call: r.is_call(),
                is_in_test: r.is_in_test(),
                enclosing: r.enclosing(),
            }),
            Self::Overlay(a) => a.refs.get(i).map(|r| SiteView {
                line: r.line,
                is_call: r.is_call,
                is_in_test: r.is_in_test,
                enclosing: r.enclosing_symbol,
            }),
        }
    }

    /// Whether `path` is a test file by its path alone, or every symbol it defines is a test.
    fn is_test_file(self, path: &str) -> bool {
        is_test_file(path, self.symbols().map(|s| s.is_test))
    }
}

/// A reference site in an overlay file, resolved the way the graph resolves its own.
struct OverlayRef<'a> {
    path: &'a str,
    ref_idx: usize,
    receiver: Option<String>,
    module: Option<String>,
}

/// A reference site that names a removed symbol, wherever it lives.
struct RefHit<'a> {
    path: &'a str,
    ref_idx: usize,
    receiver: Option<&'a str>,
    module: Option<&'a str>,
}

/// What the scan looks up by name: surviving imports, and the resolved references of the overlay files.
struct Index<'a> {
    imports: HashMap<&'a str, Vec<(&'a str, ImportView<'a>)>>,
    overlay_refs: HashMap<String, Vec<OverlayRef<'a>>>,
}

impl<'a> Index<'a> {
    fn build(ctx: &'a Ctx<'_>) -> Self {
        let graph = ctx.graph;
        let mut imports: HashMap<&str, Vec<(&str, ImportView<'_>)>> = HashMap::new();
        let mut add_import = |path: &'a str, imp: ImportView<'a>| {
            let mut keys = vec![imp.imported, last_segment(imp.imported)];
            if imp.imported == "*" {
                keys.push(imp.local);
            }
            keys.dedup();
            for key in keys {
                imports.entry(key).or_default().push((path, imp));
            }
        };
        for (path, file) in graph.all_live_files() {
            if !ctx.graph_file_survives(path) {
                continue;
            }
            for imp in file.imps() {
                add_import(path, imp.view);
            }
        }
        for (path, analysis) in &ctx.overlays {
            for imp in &analysis.imports {
                add_import(path, ImportView::from_entry(imp));
            }
        }
        let mut overlay_refs: HashMap<String, Vec<OverlayRef<'_>>> = HashMap::new();
        for (path, analysis) in &ctx.overlays {
            let views: Vec<ImportView<'_>> = analysis.imports.iter().map(ImportView::from_entry).collect();
            for (ref_idx, site) in analysis.refs.iter().enumerate() {
                let resolved = resolve_ref_in(&site.target_name, site.receiver.as_deref(), &views);
                let receiver = resolved.receiver.map(str::to_owned);
                let module = resolved.module.as_deref().map(str::to_owned);
                for name in resolved.names {
                    overlay_refs.entry(name.to_owned()).or_default().push(OverlayRef {
                        path,
                        ref_idx,
                        receiver: receiver.clone(),
                        module: module.clone(),
                    });
                }
            }
        }
        Self { imports, overlay_refs }
    }
}

impl<'a> Ctx<'a> {
    fn new(graph: GraphView<'a>, diffs: &'a [FileDiff], allow: &'a dyn Fn(&str) -> bool) -> Self {
        let mut deleted = HashSet::new();
        let mut overlays = HashMap::new();
        for diff in diffs.iter().filter(|d| allow(&d.path)) {
            match &diff.after {
                None => {
                    deleted.insert(diff.path.as_str());
                }
                Some(after) if diff.before.as_deref() != Some(after.as_str()) => {
                    overlays.insert(diff.path.as_str(), analyze_file(&diff.path, after));
                }
                Some(_) => {}
            }
        }
        Self { graph, allow, deleted, overlays }
    }

    /// Whether the graph's entry for `path` still describes a surviving, admitted file.
    fn graph_file_survives(&self, path: &str) -> bool {
        !self.deleted.contains(path) && !self.overlays.contains_key(path) && (self.allow)(path)
    }

    /// The surviving analysis of `path`, or `None` where the file is gone, replaced by nothing or not admitted.
    fn view(&self, path: &str) -> Option<FileView<'_>> {
        if !(self.allow)(path) {
            return None;
        }
        if let Some(analysis) = self.overlays.get(path) {
            return Some(FileView::Overlay(analysis));
        }
        if self.deleted.contains(path) {
            return None;
        }
        Some(FileView::Graph(self.graph.entry(path)?))
    }

    /// Every symbol the diffs remove, one per `(path, container, name, kind)` at its earliest line.
    fn collect_removed(&self, diffs: &[FileDiff]) -> Vec<RemovedSymbolImpact> {
        let mut found: HashMap<(&str, Option<String>, String, SymbolKind), RemovedSymbolImpact> = HashMap::new();
        for diff in diffs {
            let Some(before) = diff.before.as_deref().filter(|b| !b.is_empty()) else { continue };
            if diff.after.as_deref() == Some(before) || !(self.allow)(&diff.path) {
                continue;
            }
            let before_analysis = analyze_file(&diff.path, before);
            let kept: HashSet<(Option<&str>, &str, SymbolKind)> = self
                .overlays
                .get(diff.path.as_str())
                .map(|after| {
                    after.symbols.iter().map(|s| (s.container.as_deref(), s.def.name.as_str(), s.def.kind)).collect()
                })
                .unwrap_or_default();
            let file_deleted = diff.after.is_none();
            for sym in before_analysis.symbols.iter().filter(|s| s.def.kind != SymbolKind::Impl) {
                let key = (sym.container.as_deref(), sym.def.name.as_str(), sym.def.kind);
                if !file_deleted && kept.contains(&key) {
                    continue;
                }
                let line = sym.def.start_line;
                found
                    .entry((diff.path.as_str(), sym.container.clone(), sym.def.name.clone(), sym.def.kind))
                    .and_modify(|r| r.old_line = r.old_line.min(line))
                    .or_insert_with(|| RemovedSymbolImpact {
                        path: diff.path.clone(),
                        name: sym.def.name.clone(),
                        container: sym.container.clone(),
                        kind: sym.def.kind,
                        old_line: line,
                        file_deleted,
                        used_by: Vec::new(),
                        used_by_total: 0,
                    });
            }
        }
        found.into_values().collect()
    }

    /// Every surviving site that names `rem`, one per `(path, line, symbol)` at its strongest kind.
    fn surviving_sites(&self, rem: &RemovedSymbolImpact, index: &Index<'_>) -> Vec<SurvivingSite> {
        let mut best: HashMap<(String, usize, Option<String>), SurvivingSite> = HashMap::new();
        let mut keep = |site: SurvivingSite| {
            let key = (site.path.clone(), site.line, site.symbol.clone());
            match best.get_mut(&key) {
                Some(existing) if existing.kind <= site.kind => {}
                Some(existing) => *existing = site,
                None => {
                    best.insert(key, site);
                }
            }
        };
        for (path, imp) in index.imports.get(rem.name.as_str()).into_iter().flatten() {
            if let Some(site) = self.import_site(rem, path, *imp) {
                keep(site);
            }
        }
        for hit in self.ref_hits(rem, index) {
            if let Some(site) = self.ref_site(rem, &hit) {
                keep(site);
            }
        }
        best.into_values().collect()
    }

    fn import_site(&self, rem: &RemovedSymbolImpact, path: &str, imp: ImportView<'_>) -> Option<SurvivingSite> {
        let names_it = imp.imported == rem.name
            || last_segment(imp.imported) == rem.name
            || (imp.local == rem.name && imp.imported == "*");
        if !names_it || !module_matches(path, imp.module, &rem.path) {
            return None;
        }
        let view = self.view(path)?;
        Some(SurvivingSite {
            path: path.to_owned(),
            line: 1,
            symbol: None,
            kind: if is_barrel_file(path) { SurvivingSiteKind::Reexport } else { SurvivingSiteKind::Import },
            is_test: view.is_test_file(path),
        })
    }

    /// The surviving reference sites indexed under `rem`'s name, from live graph files and the overlays.
    fn ref_hits<'s>(&'s self, rem: &RemovedSymbolImpact, index: &'s Index<'_>) -> Vec<RefHit<'s>> {
        let mut hits = Vec::new();
        for site in self.graph.refs_named(&rem.name) {
            if self.graph_file_survives(site.path) {
                hits.push(RefHit {
                    path: site.path,
                    ref_idx: site.ref_idx as usize,
                    receiver: site.receiver,
                    module: site.module,
                });
            }
        }
        for site in index.overlay_refs.get(rem.name.as_str()).into_iter().flatten() {
            hits.push(RefHit {
                path: site.path,
                ref_idx: site.ref_idx,
                receiver: site.receiver.as_deref(),
                module: site.module.as_deref(),
            });
        }
        hits
    }

    /// Whether `name` is a known type, or the container of a definition of `method`, among surviving files.
    fn is_known_type(&self, name: &str, method: &str) -> bool {
        let graph = self.graph;
        graph.defs_named(method).any(|d| d.container == Some(name) && self.graph_file_survives(d.path))
            || graph.defs_named(name).any(|d| TYPE_KINDS.contains(&d.sym.kind) && self.graph_file_survives(d.path))
            || self.overlays.values().any(|a| {
            a.symbols.iter().any(|s| {
                (s.def.name == method && s.container.as_deref() == Some(name))
                    || (s.def.name == name && TYPE_KINDS.contains(&s.def.kind))
            })
        })
    }

    /// The call or type reference `hit` is, unless the static hints show it reaches something else.
    fn ref_site(&self, rem: &RemovedSymbolImpact, hit: &RefHit<'_>) -> Option<SurvivingSite> {
        let view = self.view(hit.path)?;
        let site = view.site(hit.ref_idx)?;
        let same_file = hit.path == rem.path;
        let module_match = hit.module.map(|m| module_matches(hit.path, m, &rem.path));
        // A relative or workspace-local import names one file: no other file is reached through it.
        if module_match == Some(false) && hit.module.is_some_and(is_local_module) {
            return None;
        }
        if !same_file && module_match != Some(true) && defines_locally(view, rem) {
            return None;
        }
        let enclosing = site.enclosing.and_then(|i| view.symbol(i));
        let caller_container = enclosing.and_then(|e| e.container);
        let mut disambiguated = module_match == Some(true);
        match (hit.receiver, rem.container.as_deref()) {
            (Some(r), Some(tc)) if r == tc => disambiguated = true,
            (Some(r), Some(tc)) if SELF_RECEIVERS.contains(&r) => {
                disambiguated |= same_file && caller_container == Some(tc);
            }
            (Some(r), Some(_)) => {
                if starts_upper(r) || self.is_known_type(r, &rem.name) {
                    return None;
                }
            }
            (Some(r), None) => {
                if !SELF_RECEIVERS.contains(&r) && self.is_known_type(r, &rem.name) {
                    return None;
                }
            }
            (None, Some(tc)) => disambiguated |= same_file && caller_container == Some(tc),
            (None, None) => disambiguated |= same_file,
        }
        if (GENERIC_NAMES.contains(&rem.name.as_str()) || rem.name == "close") && !disambiguated {
            return None;
        }
        Some(SurvivingSite {
            path: hit.path.to_owned(),
            line: site.line,
            symbol: enclosing.map(|e| e.name.to_owned()),
            kind: if site.is_call { SurvivingSiteKind::Call } else { SurvivingSiteKind::TypeRef },
            is_test: site.is_in_test || view.is_test_file(hit.path),
        })
    }
}

/// Whether the file defines its own copy of `rem`'s container type (for a member) or top-level name (for a free
/// definition), so an unimported mention of the name there is its own.
fn defines_locally(view: FileView<'_>, rem: &RemovedSymbolImpact) -> bool {
    view.symbols().any(|s| match rem.container.as_deref() {
        Some(tc) => s.name == tc && s.kind != SymbolKind::Impl && TYPE_KINDS.contains(&s.kind),
        None => s.container.is_none() && s.name == rem.name,
    })
}

/// Whether `module` is a relative import or starts with an explicit local prefix, so it can only name a file of
/// this workspace.
fn is_local_module(module: &str) -> bool {
    let m = module.trim_matches(|c| c == '"' || c == '\'' || c == '`');
    is_relative_module(m) || ["crate::", "self::", "super::", "@/"].iter().any(|p| m.starts_with(p))
}

/// Whether `path` is a barrel file, where an import of a name is a re-export of it.
fn is_barrel_file(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    matches!(name, "mod.rs" | "lib.rs" | "__init__.py") || name.starts_with("index.")
}

