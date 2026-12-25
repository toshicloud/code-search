//! Ranking, best-hit body, graph and footer helpers for `code_search`'s symbol view.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use super::super::format::bounded_numbered_to;
use super::super::{
    CodeSearchArgs, LINE_BYTES, SEARCH_CANDIDATES, SearchMode, TOP_HIT_BODY_BYTES, body_fold, clip,
    diff, glob::kept_hits, skeleton,
};
use super::impact::{def_hit, looks_like_unified_diff, symbol_tokens};
use super::{DEFS_PER_TOKEN, MAX_TRACE_DEFS, Scope, TraceMeta, ecosystem_of};
use crate::code_search::{
    ConfidenceTier, DirGroupCount, GraphCaps, GraphEdge, SearchHit, SymbolDef, SymbolGraph,
    SymbolKind, SymbolLocation, WorkspaceCodeSearch, classify_search,
};
use crate::pack::provenance::{PathRole, Provenance};

/// The hits `args` asks for: in `mode: "search"` the best ranked, at least [`SEARCH_CANDIDATES`] of them so the
/// answer can be shaped and the ones past `limit` rolled up. In `mode: "trace"` at most `limit` (and
/// [`MAX_TRACE_DEFS`]) definitions in paths `scope` admits: those the query names; else, for a query of several
/// names, those its names name, the rest noted unresolved; else the one clearly best ranked hit matching a symbol,
/// noted as a fallback; else the ranked hits, answered as `mode: "search"` would. A diff or file path query that
/// resolves to no definition keeps the ranked hits that match a symbol, for its own view to answer.
pub(crate) fn ranked(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    limit: usize,
    scope: &Scope<'_>,
) -> Vec<SearchHit> {
    scope.trace_meta.replace(TraceMeta::default());
    // These views render their own results, but their indexed inputs still
    // participate in the warm index's drift check and refresh loop.
    let refresh_hit = |path| SearchHit {
        path,
        score: 1.0,
        matched_symbols: Vec::new(),
        snippet: String::new(),
        snippet_start_line: 1,
        snippet_end_line: 1,
        total_lines: 0,
        is_test_file: false,
        demoted: false,
    };
    if matches!(args.mode(), Ok(SearchMode::Skeleton)) {
        return skeleton::refresh_candidate_paths(search, args, scope)
            .into_iter()
            .map(refresh_hit)
            .collect();
    }
    if let Ok(Some(kind)) = args.diff_kind() {
        return diff::refresh_candidate_paths(search, kind, scope)
            .into_iter()
            .map(refresh_hit)
            .collect();
    }
    if (args.is_trace() || args.is_auto())
        && let Some(to) = args.to.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        scope.trace_meta.borrow_mut().route_to = Some(to.to_owned());
        if args.is_trace() {
            return Vec::new();
        }
    }
    let kept = |limit| {
        kept_hits(
            search,
            &args.query,
            limit,
            scope.prefix,
            scope.policy,
            scope.gone,
            scope.glob,
        )
    };
    if !args.is_trace() {
        return kept(limit.max(SEARCH_CANDIDATES));
    }
    let trace_limit = limit.min(MAX_TRACE_DEFS);
    let allow = |rel: &str| scope.allows(search, rel);
    let defs = search.find_defs(&args.query, allow);
    if !defs.is_empty() {
        if defs.len() >= 2 && defs.iter().all(|loc| loc.def.name == defs[0].def.name) {
            scope.trace_meta.borrow_mut().single_query_defs = defs.clone();
        }
        return defs.into_iter().take(trace_limit).map(def_hit).collect();
    }
    let query = args.query.trim();
    if looks_like_unified_diff(&args.query) || query.contains('/') || ecosystem_of(query).is_some()
    {
        let mut hits = kept(limit);
        hits.retain(|hit| !hit.matched_symbols.is_empty());
        return hits;
    }
    let tokens = symbol_tokens(query);
    if tokens.len() >= 2 {
        let (mut resolved, mut unresolved) = (Vec::new(), Vec::new());
        for token in tokens {
            let defs = search.find_defs(&token, allow);
            if defs.is_empty() {
                unresolved.push(token);
            } else {
                resolved.push(defs);
            }
        }
        let found = co_located(resolved, trace_limit);
        if !found.is_empty() {
            scope.trace_meta.borrow_mut().unresolved = unresolved;
            return found;
        }
    }
    let mut hits = kept(limit.max(SEARCH_CANDIDATES));
    if classify_search(&hits, &args.query, limit).tier == ConfidenceTier::HighConfidence {
        hits.retain(|hit| !hit.matched_symbols.is_empty());
        hits.truncate(1);
        if !hits.is_empty() {
            scope.trace_meta.borrow_mut().fallback_note =
                Some(format!("no exact def for {query}; tracing top match"));
        }
    } else if !hits.is_empty() {
        scope.trace_meta.borrow_mut().downgrade_to_search = Some(limit);
    }
    hits
}

fn overflow_dir_bucket(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./");
    let parts: Vec<&str> = trimmed.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() < 2 {
        return ".".to_string();
    }
    let depth = if parts[0] == "agent" && parts.len() > 2 {
        3
    } else {
        (parts.len() - 1).min(2)
    };
    format!("{}/", parts[..depth].join("/"))
}

/// Group definition paths by leading directory bucket, sorted by count then directory name.
pub(super) fn overflow_group_dirs<'a>(
    paths: impl IntoIterator<Item = &'a str>,
) -> Vec<DirGroupCount> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for path in paths {
        *counts.entry(overflow_dir_bucket(path)).or_default() += 1;
    }
    let mut groups: Vec<DirGroupCount> = counts
        .into_iter()
        .map(|(dir, count)| DirGroupCount { dir, count })
        .collect();
    groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.dir.cmp(&b.dir)));
    groups.truncate(6);
    groups
}

/// The definitions of several names, each name's in `resolved`, at most `limit`: first those sharing a type or a file
/// with the other names' definitions, production code first. Every name's best comes before any name's second, and a
/// second is kept only where no definition of its name is co-located at all, or it ties the best.
fn co_located(mut resolved: Vec<Vec<SymbolLocation>>, limit: usize) -> Vec<SearchHit> {
    // How many names have a definition in each file, and in or as each type.
    let mut in_file: HashMap<String, usize> = HashMap::new();
    let mut in_group: HashMap<String, usize> = HashMap::new();
    for defs in &resolved {
        let files: HashSet<&str> = defs.iter().map(|loc| loc.path.as_str()).collect();
        let groups: HashSet<&str> = defs
            .iter()
            .flat_map(|loc| [loc.container.as_deref(), own_type(loc)])
            .flatten()
            .collect();
        for path in files {
            *in_file.entry(path.to_owned()).or_default() += 1;
        }
        for group in groups {
            *in_group.entry(group.to_owned()).or_default() += 1;
        }
    }
    // (other names in the definition's type, other names in its file).
    let shared = |loc: &SymbolLocation| {
        let group = |name: Option<&str>| {
            name.and_then(|name| in_group.get(name))
                .copied()
                .unwrap_or(0)
        };
        let types = group(loc.container.as_deref()).max(group(own_type(loc)));
        (
            types.saturating_sub(1),
            in_file
                .get(&loc.path)
                .copied()
                .unwrap_or(0)
                .saturating_sub(1),
        )
    };
    for defs in &mut resolved {
        defs.sort_by(|a, b| {
            (a.is_test, Reverse(shared(a)), &a.path, a.def.start_line).cmp(&(
                b.is_test,
                Reverse(shared(b)),
                &b.path,
                b.def.start_line,
            ))
        });
        let best = defs.first().map(shared).unwrap_or_default();
        let mut rank = 0;
        defs.truncate(DEFS_PER_TOKEN);
        defs.retain(|loc| {
            rank += 1;
            rank == 1 || best == (0, 0) || shared(loc) == best
        });
    }
    let (mut found, mut seen) = (Vec::new(), HashSet::new());
    for round in 0..DEFS_PER_TOKEN {
        for loc in resolved.iter().filter_map(|defs| defs.get(round)) {
            if found.len() < limit
                && seen.insert((loc.path.clone(), loc.def.start_line, loc.def.name.clone()))
            {
                found.push(def_hit(loc.clone()));
            }
        }
    }
    found
}

/// `loc`'s name, where it defines a type other definitions can sit in.
fn own_type(loc: &SymbolLocation) -> Option<&str> {
    use SymbolKind::{Class, Enum, Interface, Struct, Trait};
    matches!(loc.def.kind, Struct | Enum | Trait | Class | Interface)
        .then_some(loc.def.name.as_str())
}

/// The best hit's lines: `symbol`, its matched symbol shown. Where it spans at most
/// [`body_fold::VERBATIM_LINE_THRESHOLD`] lines it is shown whole, unless `wide`, the window [`super::widen`] gave,
/// already holds it all; where it spans up to [`body_fold::FOLD_MAX_LINES`] it is folded around the hit's snippet and
/// the keywords of `query` ([`body_fold::fold_symbol_body`]); else `wide`.
pub(crate) fn top_body(
    search: &WorkspaceCodeSearch,
    hit: &SearchHit,
    symbol: Option<&SymbolDef>,
    wide: Option<(usize, usize, String)>,
    query: &str,
) -> Option<(usize, usize, String)> {
    let Some(symbol) = symbol.filter(|symbol| symbol.end_line >= symbol.start_line) else {
        return wide;
    };
    let span = symbol.end_line - symbol.start_line + 1;
    if span > body_fold::FOLD_MAX_LINES {
        return wide;
    }
    if span <= body_fold::VERBATIM_LINE_THRESHOLD {
        let held = wide
            .as_ref()
            .is_some_and(|(start, end, _)| *start <= symbol.start_line && symbol.end_line <= *end);
        return if held {
            wide
        } else {
            symbol_body(search, &hit.path, symbol, &[], &[], TOP_HIT_BODY_BYTES).or(wide)
        };
    }
    // The hit's own lines, a few of them, are what the fold keeps whole.
    let first = hit.snippet_start_line.max(symbol.start_line);
    let last = hit.snippet_end_line.min(symbol.end_line);
    let focus_lines: Vec<usize> = (first..=last).take(TOP_HIT_FOCUS_LINES).collect();
    let keywords = body_fold::extract_keywords(&[query]);
    symbol_body(
        search,
        &hit.path,
        symbol,
        &focus_lines,
        &keywords,
        TOP_HIT_BODY_BYTES,
    )
    .or(wide)
}

/// Most lines of the hit's snippet a folded body keeps whole.
const TOP_HIT_FOCUS_LINES: usize = 16;

/// `symbol`'s lines in the indexed file at `path` in `max_bytes`, each cut to [`LINE_BYTES`]: its first and
/// last line shown, and the text. A symbol of at most [`body_fold::VERBATIM_LINE_THRESHOLD`] lines is shown whole; a
/// longer one is folded ([`body_fold::fold_symbol_body`]) around `focus_lines` and the lines naming a word of
/// `keywords`, at most [`body_fold::FOLD_MAX_LINES`] of its lines. `None` where the index no longer holds the file
/// or the symbol starts past its end.
pub(crate) fn symbol_body(
    search: &WorkspaceCodeSearch,
    path: &str,
    symbol: &SymbolDef,
    focus_lines: &[usize],
    keywords: &[String],
    max_bytes: usize,
) -> Option<(usize, usize, String)> {
    let content = search.file_content(path)?;
    let lines: Vec<&str> = content.lines().collect();
    let start = symbol.start_line.max(1);
    if start > lines.len() {
        return None;
    }
    let end = symbol.end_line.min(lines.len()).max(start);
    if end - start < body_fold::VERBATIM_LINE_THRESHOLD {
        let (shown, body) = bounded_numbered_to(start, &lines[start - 1..end], max_bytes);
        return Some((start, start + shown.max(1) - 1, body));
    }
    let end = end.min(start + body_fold::FOLD_MAX_LINES - 1);
    let opts = body_fold::FoldOptions {
        focus_lines,
        keywords,
        max_bytes: Some(max_bytes),
        max_line_bytes: LINE_BYTES,
        line_numbers: true,
        ..body_fold::FoldOptions::new(start, end)
    };
    let folded = body_fold::fold_symbol_body(path, &content, &opts);
    Some((start, end, folded.text))
}

/// Certainty tier of a caller or test edge derived from [`GraphEdge::confidence`].
///
/// Ordered from lowest to highest (`Name < Indirect < Direct`) so `Reverse(tier)` sorts
/// direct proven edges ahead of indirect hints and bare name matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CertaintyTier {
    /// Bare name match without container or import proof (`confidence < 50`).
    Name,
    /// Module-evidence, receiver-hint, or re-export match (`50..80`).
    Indirect,
    /// Exact LSP, direct import, matching container, or same-file proven call (`>= 80`).
    Direct,
}

impl CertaintyTier {
    /// Lowest [`GraphEdge::confidence`] classified as [`Self::Direct`].
    pub(crate) const DIRECT_MIN: u8 = 80;
    /// Lowest [`GraphEdge::confidence`] classified as [`Self::Indirect`].
    pub(crate) const INDIRECT_MIN: u8 = 50;

    /// Maps a [`GraphEdge::confidence`] (`1..=100`) to its tier.
    pub(crate) const fn of(confidence: u8) -> Self {
        if confidence >= Self::DIRECT_MIN {
            Self::Direct
        } else if confidence >= Self::INDIRECT_MIN {
            Self::Indirect
        } else {
            Self::Name
        }
    }

    /// Compact inline tag for lower-certainty edges; `Direct` edges stay undecorated.
    pub(crate) const fn tag(self) -> Option<&'static str> {
        match self {
            Self::Direct => None,
            Self::Indirect => Some("indirect"),
            Self::Name => Some("name"),
        }
    }
}

/// Stably orders `edges` by certainty tier descending (`Direct > Indirect > Name`), then by
/// confidence descending within each tier, preserving original order on ties.
fn sort_by_certainty(edges: &mut [GraphEdge]) {
    edges.sort_by_key(|edge| {
        (
            Reverse(CertaintyTier::of(edge.confidence)),
            Reverse(edge.confidence),
        )
    });
}

/// `symbol`'s 1-hop graph in the indexed file at `path`, cut to `caps`: every edge at a path `scope` admits whose
/// file reads back through its backend as indexed, with callers and tests ordered by certainty tier descending.
pub(crate) fn graph_of(
    search: &WorkspaceCodeSearch,
    path: &str,
    symbol: &SymbolDef,
    caps: GraphCaps,
    scope: &Scope<'_>,
) -> SymbolGraph {
    let mut graph = search.symbol_graph(path, symbol, caps, |rel| scope.allows(search, rel));
    scope.read_back(search, &mut graph);
    sort_by_certainty(&mut graph.callers);
    sort_by_certainty(&mut graph.tests);
    graph
}

/// Display name for `symbol` declared in `path`: stays the short name unless `symbol` is a
/// Rust nested `fn` inside another `fn` AND another declaration in `path` shares its short name,
/// in which case it disambiguates as `outer::name`.
pub(crate) fn display_symbol_name(
    search: &WorkspaceCodeSearch,
    path: &str,
    symbol: &SymbolDef,
) -> String {
    if !path.ends_with(".rs") || symbol.kind != SymbolKind::Function {
        return symbol.name.clone();
    }
    let syms = search.symbols_in(path);
    if syms.iter().filter(|s| s.name == symbol.name).count() < 2 {
        return symbol.name.clone();
    }
    let container = search
        .find_defs(&symbol.name, |rel| rel == path)
        .into_iter()
        .find(|loc| loc.def.start_line == symbol.start_line && loc.def.kind == symbol.kind)
        .and_then(|loc| loc.container);
    let Some(container) = container else {
        return symbol.name.clone();
    };
    let is_enclosing_fn = syms.iter().any(|s| {
        s.kind == SymbolKind::Function
            && s.name == container
            && s.start_line < symbol.start_line
            && s.end_line >= symbol.end_line
    });
    if is_enclosing_fn {
        format!("{container}::{}", symbol.name)
    } else {
        symbol.name.clone()
    }
}

/// Display name for a graph edge's symbol (caller/test/callee): disambiguates colliding Rust
/// nested `fn`s in `edge.path` as `outer::name`, keeping unique symbols concise.
fn display_edge_name(search: &WorkspaceCodeSearch, edge: &GraphEdge) -> Option<String> {
    let name = edge.symbol.as_deref()?;
    if !edge.path.ends_with(".rs") {
        return Some(name.to_owned());
    }
    let Some(container) = edge.container.as_deref() else {
        return Some(name.to_owned());
    };
    let syms = search.symbols_in(&edge.path);
    if syms.iter().filter(|s| s.name == name).count() < 2 {
        return Some(name.to_owned());
    }
    let is_enclosing_fn = syms.iter().any(|s| {
        s.kind == SymbolKind::Function
            && s.name == container
            && s.start_line <= edge.line
            && s.end_line >= edge.line
    });
    if is_enclosing_fn {
        Some(format!("{container}::{name}"))
    } else {
        Some(name.to_owned())
    }
}

/// `graph` ([`graph_of`]) as up to three lines: `callers: path:line symbol, ...`, `tests: path:line test, ...` and
/// `callees: symbol (path:line), ...`, each only where it names any edge, and every edge's path one `scope`
/// admits, shown below `under` as the hits' are. Callers and tests are sorted by certainty tier descending
/// (`Direct > Indirect > Name`), keeping direct proven callers undecorated and tagging lower tiers (`[indirect]`,
/// `[name]`).
pub(crate) fn footer(
    search: &WorkspaceCodeSearch,
    graph: &SymbolGraph,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    footer_for(search, SymbolKind::Function, graph, under, scope)
}

/// Label incoming edges by the target they reference; tests and outgoing calls keep their own labels.
pub(crate) fn footer_for(
    search: &WorkspaceCodeSearch,
    kind: SymbolKind,
    graph: &SymbolGraph,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    footer_lines(search, kind, graph, under, scope)
        .into_iter()
        .map(|(line, provenance)| {
            scope.absorb(provenance);
            line
        })
        .collect()
}

/// [`footer_for`]'s lines, each with the files it names, for a caller that may drop some.
pub(crate) fn footer_lines(
    search: &WorkspaceCodeSearch,
    kind: SymbolKind,
    graph: &SymbolGraph,
    under: &str,
    scope: &Scope<'_>,
) -> Vec<(String, Provenance)> {
    let incoming = match kind {
        SymbolKind::Const => "accesses",
        SymbolKind::Struct
        | SymbolKind::Enum
        | SymbolKind::Trait
        | SymbolKind::Type
        | SymbolKind::Class
        | SymbolKind::Interface => "usages",
        _ => "callers",
    };
    let site = |edge: &GraphEdge| {
        let shown = scope.shown(PathRole::Via, under, &edge.path);
        format!("{shown}:{}", edge.line)
    };
    let caller = |edge: &GraphEdge| {
        let base = match display_edge_name(search, edge) {
            Some(name) => format!("{} {name}", site(edge)),
            None => site(edge),
        };
        match CertaintyTier::of(edge.confidence).tag() {
            Some(tag) => format!("{base} [{tag}]"),
            None => base,
        }
    };
    let callee = |edge: &GraphEdge| match display_edge_name(search, edge) {
        Some(name) => format!("{name} ({})", site(edge)),
        None => site(edge),
    };
    let mut lines = Vec::new();
    for (label, edges) in [(incoming, &graph.callers), ("tests", &graph.tests)] {
        // The graph already holds each edge to `scope`; held again here, so no edge it missed is ever named.
        // Re-sort stably so LSP `Direct` edges appended after `graph_of` still sort ahead of lower tiers.
        let mut ordered: Vec<&GraphEdge> = edges
            .iter()
            .filter(|edge| scope.allows(search, &edge.path))
            .collect();
        ordered.sort_by_key(|edge| {
            (
                Reverse(CertaintyTier::of(edge.confidence)),
                Reverse(edge.confidence),
            )
        });
        let (shown, provenance) = scope.capture(|| {
            ordered
                .into_iter()
                .map(|edge| clip(&caller(edge), LINE_BYTES).into_owned())
                .collect::<Vec<String>>()
        });
        if !shown.is_empty() {
            lines.push((format!("{label}: {}\n", shown.join(", ")), provenance));
        }
    }
    let (callees, provenance) = scope.capture(|| {
        graph
            .callees
            .iter()
            .filter(|edge| scope.allows(search, &edge.path))
            .map(|edge| clip(&callee(edge), LINE_BYTES).into_owned())
            .collect::<Vec<String>>()
    });
    if !callees.is_empty() {
        lines.push((format!("callees: {}\n", callees.join(", ")), provenance));
    }
    lines
}

#[cfg(test)]
mod certainty_tests {
    use super::*;
    use crate::pack::fs::test_fs::MemFs;

    fn edge(path: &str, line: usize, symbol: Option<&str>, confidence: u8) -> GraphEdge {
        GraphEdge {
            path: path.to_owned(),
            line,
            symbol: symbol.map(str::to_owned),
            container: None,
            confidence,
        }
    }

    #[test]
    fn certainty_tier_maps_confidence_ranges_and_lsp_cleanly() {
        assert_eq!(CertaintyTier::of(95), CertaintyTier::Direct);
        assert_eq!(CertaintyTier::of(100), CertaintyTier::Direct);
        assert_eq!(CertaintyTier::of(80), CertaintyTier::Direct);
        assert_eq!(CertaintyTier::of(79), CertaintyTier::Indirect);
        assert_eq!(CertaintyTier::of(65), CertaintyTier::Indirect);
        assert_eq!(CertaintyTier::of(50), CertaintyTier::Indirect);
        assert_eq!(CertaintyTier::of(49), CertaintyTier::Name);
        assert_eq!(CertaintyTier::of(40), CertaintyTier::Name);
        assert_eq!(CertaintyTier::of(1), CertaintyTier::Name);
        assert!(CertaintyTier::Direct > CertaintyTier::Indirect);
        assert!(CertaintyTier::Indirect > CertaintyTier::Name);
        assert_eq!(CertaintyTier::Direct.tag(), None);
        assert_eq!(CertaintyTier::Indirect.tag(), Some("indirect"));
        assert_eq!(CertaintyTier::Name.tag(), Some("name"));
    }

    #[test]
    fn incoming_edges_distinguish_reads_and_type_usages() {
        let search = WorkspaceCodeSearch::new("/w").expect("root");
        let fs = MemFs::default();
        let scope = Scope::new(None, &[], None, &fs);
        let graph = SymbolGraph {
            callers: vec![edge("src/lib.rs", 7, Some("load"), 85)],
            tests: vec![],
            callees: vec![],
        };
        for (kind, label) in [
            (SymbolKind::Const, "accesses"),
            (SymbolKind::Struct, "usages"),
        ] {
            assert_eq!(
                footer_for(&search, kind, &graph, "", &scope),
                format!("{label}: src/lib.rs:7 load\n")
            );
        }
    }

    #[test]
    fn footer_sorts_callers_and_tests_by_certainty_descending_and_tags_only_lower_tiers() {
        let search = WorkspaceCodeSearch::new("/w").expect("root");
        let fs = MemFs::default();
        let scope = Scope::new(None, &[], None, &fs);
        let graph = SymbolGraph {
            callers: vec![
                edge("src/name_only.rs", 10, Some("loose"), 40),
                edge("src/indirect_b.rs", 20, Some("mid_b"), 65),
                edge("src/indirect_a.rs", 12, Some("mid_a"), 65),
                edge("src/direct_ast.rs", 5, Some("proven"), 85),
                edge("src/direct_lsp.rs", 8, Some("via_lsp"), 95),
            ],
            tests: vec![
                edge("tests/t_name.rs", 3, Some("test_loose"), 45),
                edge("tests/t_indirect.rs", 4, Some("test_mid"), 75),
                edge("tests/t_direct.rs", 5, Some("test_exact"), 90),
            ],
            callees: vec![edge("src/util.rs", 2, Some("helper"), 60)],
        };
        let rendered = footer(&search, &graph, "", &scope);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(
            lines,
            vec![
                "callers: src/direct_lsp.rs:8 via_lsp, src/direct_ast.rs:5 proven, src/indirect_b.rs:20 mid_b [indirect], src/indirect_a.rs:12 mid_a [indirect], src/name_only.rs:10 loose [name]",
                "tests: tests/t_direct.rs:5 test_exact, tests/t_indirect.rs:4 test_mid [indirect], tests/t_name.rs:3 test_loose [name]",
                "callees: helper (src/util.rs:2)",
            ]
        );
    }
}
