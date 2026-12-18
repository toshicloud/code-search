//! Static AST callees, resolved identically for the one-hop and transitive graphs.

use std::cmp::Reverse;
use std::collections::HashSet;

use super::depth2::{cap_by_depth, walk};
use super::{
    DefRef, FileH, GraphView, ImportView, MAX_TRANSITIVE_DEPTH, RefView, ScoreCache, SymbolDef, SymbolKind,
    Target, is_js_ts_path, is_test_file_path, resolve_ref_in,
};

pub const TRANSITIVE_CALLEES_NOTE: &str = "static AST transitive callees graph";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitiveCalleeEdge {
    pub path: String,
    pub line: usize,
    pub symbol: String,
    pub container: Option<String>,
    /// 1 for a direct callee, up to [`super::MAX_TRANSITIVE_DEPTH`].
    pub depth: u8,
    /// The caller symbol through which this callee was reached.
    pub via_caller: String,
    /// The file containing `via_caller`.
    pub via_path: String,
    pub is_test: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitiveCalleesReport {
    pub callees: Vec<TransitiveCalleeEdge>,
    /// How many callees the per-depth cap left out.
    pub truncated: usize,
    pub note: &'static str,
}

impl Default for TransitiveCalleesReport {
    fn default() -> Self {
        Self { callees: Vec::new(), truncated: 0, note: TRANSITIVE_CALLEES_NOTE }
    }
}

impl<'a> GraphView<'a> {
    /// Callees up to [`MAX_TRANSITIVE_DEPTH`] hops out, admitted by `allow_path` and capped per depth.
    pub fn transitive_callees(
        &self,
        def_path: &str,
        def: &SymbolDef,
        max_depth: u8,
        cap: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> TransitiveCalleesReport {
        let mut cache = ScoreCache::new(&allow_path);
        if max_depth == 0 || !cache.allows(def_path) || self.entry(def_path).is_none() {
            return TransitiveCalleesReport::default();
        }
        let max_depth = max_depth.min(MAX_TRANSITIVE_DEPTH);
        let mut ranked = Vec::new();
        walk(def_path, def, max_depth, |hop, walk| {
            let Some(entry) = self.entry(hop.path) else { return };
            let Some(idx) = self.symbol_index(entry, &hop.def) else { return };
            let mut candidates: Vec<_> = self.resolved_callees(hop.path, entry, idx, &hop.def, &mut cache)
                .into_iter()
                .map(|(confidence, d)| (d.sym.is_test || is_test_file_path(d.path), confidence, d))
                .collect();
            candidates.sort_by_key(|&(test, confidence, d)| (test, Reverse(confidence), d.path, d.sym.start(), d.name));
            for (is_test, confidence, def) in candidates {
                if !walk.visit(def.path, def.sym, confidence, is_test) {
                    continue;
                }
                let edge = TransitiveCalleeEdge {
                    path: def.path.to_owned(),
                    line: def.sym.start(),
                    symbol: def.name.to_owned(),
                    container: def.container.map(str::to_owned),
                    depth: walk.depth,
                    via_caller: hop.def.name.clone(),
                    via_path: hop.path.to_owned(),
                    is_test,
                };
                ranked.push((confidence, edge));
            }
        });
        fn key(r: &(u8, TransitiveCalleeEdge)) -> (u8, bool, Reverse<u8>, &str, usize, &str, &str) {
            let (confidence, e) = r;
            (e.depth, e.is_test, Reverse(*confidence), &e.path, e.line, &e.symbol, &e.via_caller)
        }
        ranked.sort_by(|a, b| key(a).cmp(&key(b)));
        let mut seen = HashSet::new();
        let edges = ranked.into_iter().map(|(_, e)| e)
            .filter(|e| seen.insert((e.path.clone(), e.line, e.symbol.clone(), e.via_caller.clone())));
        let (callees, truncated) = cap_by_depth(edges, |e| e.depth, cap);
        TransitiveCalleesReport { callees, truncated, note: TRANSITIVE_CALLEES_NOTE }
    }

    /// Resolve each reference before applying either report's ranking and display budget.
    pub(super) fn resolved_callees<'q>(
        &self,
        path: &'q str,
        entry: FileH<'a>,
        idx: usize,
        symbol: &SymbolDef,
        cache: &mut ScoreCache<'q, impl Fn(&str) -> bool>,
    ) -> Vec<(u8, DefRef<'a>)>
    where
        'a: 'q,
    {
        if entry.sites().all(|site| site.enclosing() != Some(idx)) {
            return Vec::new();
        }
        let js_ts = is_js_ts_path(path);
        let imports: Vec<ImportView<'_>> = entry.imps().filter(|i| !(js_ts && i.is_reexport)).map(|i| i.view).collect();
        let enclosing = entry.sym(idx);
        let caller_container = enclosing.and_then(|e| e.container);
        let mut edges = Vec::new();
        let mut extra_defs = Vec::new();
        for site in entry.sites().filter(|site| site.enclosing() == Some(idx)) {
            let resolved = resolve_ref_in(entry.s(site.target_name), site.receiver.map(|r| entry.s(r)), &imports);
            let view = RefView {
                path,
                site,
                receiver: resolved.receiver,
                module: resolved.module.as_deref(),
                enclosing,
                caller_container,
            };
            for &ref_name in &resolved.names {
                if let Some(m) = view.module {
                    // Resolve borrowed barrel names before scoring needs the cache again.
                    let extra = cache.ts_barrel_targets(self, path, m, ref_name, view.receiver);
                    extra_defs.extend(extra.iter().flat_map(|name| self.defs_named(name)));
                }
                let mut scored = Vec::new();
                for def in self.defs_named(ref_name).chain(extra_defs.drain(..)) {
                    if def.sym.kind == SymbolKind::Impl || !cache.allows(def.path) {
                        continue;
                    }
                    if def.path == path && self.is_def(&def.sym, symbol) {
                        continue;
                    }
                    let target = Target { path: def.path, name: def.name, container: def.container, start_line: def.sym.start() };
                    let prepared = cache.prepared_target(self, &target);
                    if let Some(confidence) = cache.score_named(self, &target, &prepared, &view, ref_name) {
                        scored.push((confidence, def));
                    }
                }
                // Of several candidates, keep only those close to the best.
                let best = scored.iter().map(|(c, _)| *c).max().unwrap_or(0);
                edges.extend(scored.into_iter().filter(|(c, _)| c.saturating_add(15) >= best));
            }
        }
        edges
    }
}
