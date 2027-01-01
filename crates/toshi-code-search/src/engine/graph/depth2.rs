//! Transitive callers and the bounded breadth-first walk shared with transitive callees.

use std::cmp::Reverse;
use std::collections::HashSet;

use super::super::symbols::{SymbolDef, SymbolKind};
use super::{GraphView, PreparedTarget, ScoreCache, SymRec, Target};

#[cfg(test)]
#[path = "depth2_tests.rs"]
mod depth2_tests;

impl crate::engine::CodeSearchIndex {
    /// Admitted files with an impl of `name`, from its definition postings rather than a workspace scan.
    pub fn impl_files_for(
        &self,
        name: &str,
        max_files: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        let mut files: Vec<_> = self
            .graph_view(&Default::default())
            .defs_named(name)
            .filter(|d| d.sym.kind == SymbolKind::Impl && allow_path(d.path))
            .map(|d| d.path.to_owned())
            .collect();
        files.sort_unstable();
        files.dedup();
        files.truncate(max_files);
        files
    }
}

pub const MAX_TRANSITIVE_DEPTH: u8 = 10;
pub(super) const MAX_FRONTIER_PER_DEPTH: usize = 24;
pub(super) const MAX_TOTAL_VISITED: usize = 256;

/// How a transitive-caller report says which graph it came from.
pub const TRANSITIVE_CALLERS_NOTE: &str = "static AST depth-2 call graph";

/// One caller of a definition, reached through `via_callee` in `via_path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitiveCallerEdge {
    pub path: String,
    pub line: usize,
    pub symbol: Option<String>,
    /// 1 for a direct caller, up to [`MAX_TRANSITIVE_DEPTH`].
    pub depth: u8,
    /// The definition the caller was reached through.
    pub via_callee: String,
    /// The file the definition reached through lives in.
    pub via_path: String,
    pub is_test: bool,
}

/// A definition's callers, best first and capped separately at each depth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitiveCallersReport {
    pub callers: Vec<TransitiveCallerEdge>,
    /// How many callers the cap left out.
    pub truncated: usize,
    pub note: &'static str,
}

impl Default for TransitiveCallersReport {
    fn default() -> Self {
        Self { callers: Vec::new(), truncated: 0, note: TRANSITIVE_CALLERS_NOTE }
    }
}

/// Whether a call site still names `expected_callee` as a whole identifier, so a stale line proves nothing.
pub fn verify_call_line_fresh(line_text: &str, expected_callee: &str) -> bool {
    if expected_callee.is_empty() {
        return false;
    }
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    line_text.match_indices(expected_callee).any(|(start, matched)| {
        let before = line_text[..start].chars().next_back();
        let after = line_text[start + matched.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// A caller edge with the confidence it was ranked by.
struct RankedEdge {
    edge: TransitiveCallerEdge,
    confidence: u8,
}

pub(super) struct Hop<'a> {
    pub(super) path: &'a str,
    pub(super) def: SymbolDef,
}

pub(super) struct Walk<'a> {
    pub(super) depth: u8,
    max_depth: u8,
    bound_visited: bool,
    visited: HashSet<(String, String, usize)>,
    next: Vec<(u8, Hop<'a>)>,
}

impl<'a> Walk<'a> {
    /// Keep all direct edges for accurate truncation, even if a hub exhausts the deeper walk's budget.
    pub(super) fn visit(&mut self, path: &'a str, sym: SymRec<'a>, confidence: u8, is_test: bool) -> bool {
        if self.bound_visited && self.depth >= 2 && self.visited.len() >= MAX_TOTAL_VISITED {
            return false;
        }
        if !self.visited.insert((path.to_owned(), sym.name.to_owned(), sym.start())) {
            return false;
        }
        if self.depth < self.max_depth && !is_test {
            self.next.push((confidence, Hop { path, def: sym.def() }));
        }
        true
    }
}

pub(super) fn walk<'a>(
    path: &'a str,
    def: &SymbolDef,
    max_depth: u8,
    mut resolve: impl FnMut(&Hop<'a>, &mut Walk<'a>),
) {
    fn key<'h>(candidate: &'h (u8, Hop<'_>)) -> (Reverse<u8>, &'h str, usize, &'h str) {
        let (confidence, hop) = candidate;
        (Reverse(*confidence), hop.path, hop.def.start_line, &hop.def.name)
    }
    let mut walk = Walk {
        depth: 1,
        max_depth,
        // The original two-hop walk expanded every production caller, even on large hubs.
        bound_visited: max_depth > 2,
        visited: HashSet::from([(path.to_owned(), def.name.clone(), def.start_line)]),
        next: Vec::new(),
    };
    resolve(&Hop { path, def: def.clone() }, &mut walk);
    while !walk.next.is_empty() && (!walk.bound_visited || walk.visited.len() < MAX_TOTAL_VISITED) {
        let mut frontier = std::mem::take(&mut walk.next);
        frontier.sort_by(|a, b| key(a).cmp(&key(b)));
        if walk.bound_visited {
            frontier.truncate(MAX_FRONTIER_PER_DEPTH);
        }
        walk.depth += 1;
        for (_, hop) in frontier {
            resolve(&hop, &mut walk);
        }
    }
}

/// Apply the display budget only after ranking and global deduplication.
pub(super) fn cap_by_depth<E>(
    edges: impl Iterator<Item = E>,
    depth: impl Fn(&E) -> u8,
    cap: usize,
) -> (Vec<E>, usize) {
    let mut counts = [0; MAX_TRANSITIVE_DEPTH as usize + 1];
    let mut truncated = 0;
    let kept = edges.filter(|edge| {
        let count = &mut counts[usize::from(depth(edge))];
        *count += 1;
        truncated += usize::from(*count > cap);
        *count <= cap
    }).collect();
    (kept, truncated)
}

impl<'a> GraphView<'a> {
    /// Callers up to [`MAX_TRANSITIVE_DEPTH`] hops out, admitted by `allow_path` and capped per depth.
    pub fn transitive_callers(
        &self,
        def_path: &str,
        def: &SymbolDef,
        max_depth: u8,
        cap: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> TransitiveCallersReport {
        let mut cache = ScoreCache::new(&allow_path);
        if max_depth == 0 || !cache.allows(def_path) || self.entry(def_path).is_none() {
            return TransitiveCallersReport::default();
        }
        let max_depth = max_depth.min(MAX_TRANSITIVE_DEPTH);
        let mut ranked = Vec::new();
        walk(def_path, def, max_depth, |hop, walk| {
            self.callers_of(hop, walk, &mut cache, &mut ranked);
        });
        fn key(r: &RankedEdge) -> (u8, bool, Reverse<u8>, &str, usize, &str) {
            let e = &r.edge;
            (e.depth, e.is_test, Reverse(r.confidence), &e.path, e.line, &e.via_callee)
        }
        ranked.sort_by(|a, b| key(a).cmp(&key(b)));
        let mut seen = HashSet::new();
        let edges = ranked.into_iter().map(|r| r.edge)
            .filter(|e| seen.insert((e.path.clone(), e.line, e.via_callee.clone())));
        let (callers, truncated) = cap_by_depth(edges, |e| e.depth, cap);
        TransitiveCallersReport { callers, truncated, note: TRANSITIVE_CALLERS_NOTE }
    }

    /// Emit the best site per enclosing symbol (or per line outside one).
    fn callers_of<'q>(
        &self,
        hop: &Hop<'q>,
        walk: &mut Walk<'q>,
        cache: &mut ScoreCache<'q, impl Fn(&str) -> bool>,
        out: &mut Vec<RankedEdge>,
    ) where
        'a: 'q,
    {
        let Some(entry) = self.entry(hop.path) else {
            return;
        };
        let target_idx = self.symbol_index(entry, &hop.def);
        let target = Target {
            path: hop.path,
            name: &hop.def.name,
            container: target_idx.and_then(|i| entry.sym(i)).and_then(|s| s.container),
            start_line: hop.def.start_line,
        };
        let prepared = PreparedTarget::new(self, &target);
        // (confidence, is_test, site) candidates, one entry per reference site that scores.
        let mut sites = Vec::new();
        for g in self.refs_named(&hop.def.name) {
            let g_path = g.path;
            if !cache.allows(g_path) {
                continue;
            }
            let Some(view) = self.view(&g) else {
                continue;
            };
            let in_target = g_path == hop.path
                && match target_idx {
                    Some(_) => view.site.enclosing() == target_idx,
                    None => view.site.line() == hop.def.start_line,
                };
            if in_target {
                continue;
            }
            let Some(confidence) = cache.score_named(self, &target, &prepared, &view, target.name) else {
                continue;
            };
            let is_test = view.site.is_in_test() || view.enclosing.is_some_and(|e| e.is_test);
            sites.push((
                is_test,
                confidence,
                g_path,
                view.site.line(),
                view.site.enclosing(),
                view.enclosing,
            ));
        }
        sites.sort_by(|a, b| (a.0, Reverse(a.1), a.2, a.3).cmp(&(b.0, Reverse(b.1), b.2, b.3)));
        let mut best = HashSet::new();
        for (is_test, confidence, path, line, enc_idx, enclosing) in sites {
            if !best.insert((path, enc_idx.ok_or(line))) {
                continue;
            }
            if let Some(enc) = enclosing && !walk.visit(path, enc, confidence, is_test) {
                continue;
            }
            out.push(RankedEdge {
                edge: TransitiveCallerEdge {
                    path: path.to_owned(),
                    line,
                    symbol: enclosing.map(|e| e.name.to_owned()),
                    depth: walk.depth,
                    via_callee: hop.def.name.clone(),
                    via_path: hop.path.to_owned(),
                    is_test,
                },
                confidence,
            });
        }
    }
}

