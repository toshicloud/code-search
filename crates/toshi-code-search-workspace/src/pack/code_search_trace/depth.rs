//! Directional trace levels. The default keeps the historical depth-2 callers section byte for byte.

use std::collections::{BTreeMap, HashSet};

use super::impact::{also_changed_line, bounded_list, indexed_line};
use super::snippets::format_thin_d2_sites;
use super::{LINE_BYTES, Scope, TraceDirection, TraceOptions};
use crate::code_search::{
    GraphCaps, GraphEdge, SymbolDef, SymbolGraph, WorkspaceCodeSearch, verify_call_line_fresh,
};
use crate::pack::provenance::{PathRole, Provenance};

/// Maximum edges requested per level in either direction.
const DEPTH2_CAP: usize = 12;

pub(super) fn graph_caps(direction: TraceDirection) -> GraphCaps {
    match direction {
        TraceDirection::Callers => GraphCaps {
            callees: 0,
            ..GraphCaps::TRACE
        },
        TraceDirection::Callees => GraphCaps {
            callers: 0,
            tests: 0,
            callees: GraphCaps::TRACE.callees,
        },
        TraceDirection::Both => GraphCaps::TRACE,
    }
}

/// Skip sites already in the footer and confirm both endpoints in one read-back batch per direction.
fn confirmed_edges<'a, E>(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    edges: &'a [E],
    direct: impl Iterator<Item = &'a GraphEdge>,
    site: impl Fn(&'a E) -> (u8, &'a str, usize, &'a str),
) -> Vec<&'a E> {
    let known: HashSet<_> = direct.map(|edge| (edge.path.as_str(), edge.line)).collect();
    let candidates: Vec<_> = edges
        .iter()
        .filter_map(|edge| {
            let (depth, path, line, via) = site(edge);
            (depth >= 2 && !known.contains(&(path, line))).then_some((edge, [path, via]))
        })
        .collect();
    scope.confirm(search, candidates.iter().flat_map(|(_, paths)| *paths));
    candidates
        .into_iter()
        .filter(|(_, paths)| {
            paths
                .iter()
                .all(|rel| scope.allows(search, rel) && scope.read_back_ok(rel))
        })
        .map(|(edge, _)| edge)
        .collect()
}

pub(super) fn depth_section(
    search: &WorkspaceCodeSearch,
    path: &str,
    symbol: &SymbolDef,
    graph: &SymbolGraph,
    under: &str,
    scope: &Scope<'_>,
    options: TraceOptions,
) -> Vec<(String, Provenance)> {
    let depth = options.effective_depth();
    let mut section = Vec::new();
    let mut thin_sites = Vec::new();
    if depth >= 2 && options.direction != TraceDirection::Callees {
        let report = search.transitive_callers(path, symbol, depth, DEPTH2_CAP, |rel| {
            scope.allows(search, rel)
        });
        let confirmed = confirmed_edges(
            search,
            scope,
            &report.callers,
            graph.callers.iter().chain(&graph.tests),
            |edge| (edge.depth, &edge.path, edge.line, &edge.via_path),
        );
        let mut seen = HashSet::new();
        let mut levels = BTreeMap::<u8, Vec<(String, Provenance)>>::new();
        let mut thin = Vec::new();
        for edge in confirmed {
            if !seen.insert((&edge.path, edge.line, &edge.via_callee)) {
                continue;
            }
            let Some(text) = indexed_line(search, &edge.path, edge.line) else {
                continue;
            };
            if !verify_call_line_fresh(&text, &edge.via_callee) {
                continue;
            }
            let item = scope.capture(|| {
                scope.note(PathRole::Via, &edge.via_path);
                let shown = scope.shown(PathRole::Via, under, &edge.path);
                let site = format!("{shown}:{}", edge.line);
                match &edge.symbol {
                    Some(name) => format!("{site} {name} (via {})", edge.via_callee),
                    None => format!("{site} (via {})", edge.via_callee),
                }
            });
            levels.entry(edge.depth).or_default().push(item);
            if edge.depth == 2 && graph.callers.len() <= 2 {
                thin.push((edge, text));
            }
        }
        for (level, items) in levels {
            let label = if level == 2 {
                "callers_d2 (static AST depth-2): ".to_owned()
            } else {
                format!("callers_d{level}: ")
            };
            section.push(bounded_list(&label, &items, 0, LINE_BYTES));
        }
        thin_sites = format_thin_d2_sites(&thin, under, scope);
    }
    // Both at the legacy depth includes direct callees only.
    if depth >= 2
        && (options.direction == TraceDirection::Callees
            || (options.direction == TraceDirection::Both && depth >= 3))
    {
        let report = search.transitive_callees(path, symbol, depth, DEPTH2_CAP, |rel| {
            scope.allows(search, rel)
        });
        let confirmed = confirmed_edges(
            search,
            scope,
            &report.callees,
            graph.callees.iter(),
            |edge| (edge.depth, &edge.path, edge.line, &edge.via_path),
        );
        let mut seen = HashSet::new();
        let mut levels = BTreeMap::<u8, Vec<(String, Provenance)>>::new();
        for edge in confirmed {
            if !seen.insert((&edge.path, edge.line, &edge.symbol, &edge.via_caller)) {
                continue;
            }
            let display = match &edge.container {
                Some(container) => format!("{container}::{}", edge.symbol),
                None => edge.symbol.clone(),
            };
            levels
                .entry(edge.depth)
                .or_default()
                .push(scope.capture(|| {
                    scope.note(PathRole::Via, &edge.via_path);
                    let shown = scope.shown(PathRole::Via, under, &edge.path);
                    format!("{display} ({shown}:{}, via {})", edge.line, edge.via_caller)
                }));
        }
        for (level, items) in levels {
            section.push(bounded_list(
                &format!("callees_d{level}: "),
                &items,
                0,
                LINE_BYTES,
            ));
        }
    }
    section.extend(also_changed_line(search, path, under, scope));
    section.extend(thin_sites);
    section
}

/// Co-change and thin-site lines share the legacy depth-2 budget.
fn line_depth(line: &str) -> u8 {
    line.strip_prefix("callers_d")
        .or_else(|| line.strip_prefix("callees_d"))
        .and_then(|tail| tail.split_once([':', ' ']))
        .filter(|(digits, _)| digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|(digits, _)| digits.parse().ok())
        .unwrap_or(2)
}

/// Remove the deepest level across both directions, before the direct footer is trimmed.
/// Answers whether anything was left to remove.
pub(super) fn trim_deepest_level(depth2: &mut Vec<(String, Provenance)>) -> bool {
    let Some(deepest) = depth2.iter().map(|(line, _)| line_depth(line)).max() else {
        return false;
    };
    depth2.retain(|(line, _)| deepest > 2 && line_depth(line) < deepest);
    true
}
