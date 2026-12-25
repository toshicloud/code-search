//! Two-phase, uncertainty-first call-site & open-frontier snippet packer for `mode: "trace"`.
//!
//! - **Phase 1 (structural-first reservation):** Reserves 100% of compact 1-line confirmed caller
//!   headers (`  path:line | call line`, up to a detail-tier caller cap) BEFORE allocating any
//!   multi-line source context, so verbose snippets never starve caller locations.
//! - **Phase 2 (uncertainty-first multi-line snippets):**
//!   1. Spends remaining budget on **open-frontier & `FunctionValue` (`value_ref`) sites FIRST**
//!      (enclosing symbol header + ±3 line window, overlapping windows merged/deduped per file).
//!   2. Packs **confirmed caller snippets SECOND** gradually across tiers (Tier A wide: whole
//!      enclosing `fn` when `<= 10` lines else header + ±2; Tier B tight: header + ±1; Tier C:
//!      compact 1-line only), skipping oversized callers instead of cliff-dropping later smaller
//!      callers.
//!
//! Security invariant: every file read uses ONLY `search.file_content(path)` after verifying BOTH
//! `scope.allows(search, path)` AND `scope.read_back_ok(path)`. Zero direct OS/FS calls.

use std::collections::HashSet;

use super::super::{LINE_BYTES, clip, shown_path};
use super::Scope;
use super::frontier::confirmed_open_sites;
use crate::code_search::{
    CallerCheckReport, FrontierReason, GraphEdge, SymbolDef, SymbolGraph, SymbolKind,
    TransitiveCallerEdge, WorkspaceCodeSearch,
};
use crate::pack::provenance::{PathRole, Provenance};

/// Maximum compact confirmed caller lines reserved in Phase 1 per detail tier.
const MAX_COMPACT_CALLERS_FULL: usize = 15;
const MAX_COMPACT_CALLERS_MEDIUM: usize = 8;
/// Default byte budget for `Detail::Medium` sites + snippets.
const MEDIUM_TOTAL_BUDGET: usize = 1_100;
/// Maximum lines in an enclosing function to render whole in Tier A.
const WHOLE_FN_MAX_LINES: usize = 10;
/// Context radius around open-frontier sites (±3 lines) and max merged cluster span.
const OPEN_WINDOW_RADIUS: usize = 3;
const MAX_OPEN_CLUSTER_LINES: usize = 12;
/// Context radii for confirmed caller tiers: Tier A (±2) and Tier B (±1).
const TIER_A_RADIUS: usize = 2;
const TIER_B_RADIUS: usize = 1;
/// Hard cap on multi-line open-frontier snippets inside a single trace block.
const MAX_OPEN_SNIPPETS_BYTES_FULL: usize = 2_400;
const MAX_OPEN_SNIPPETS_BYTES_MEDIUM: usize = 500;

/// Compact production sites for a thin wrapper, using the same confirmed lines as the depth-2 summary.
pub(super) fn format_thin_d2_sites(
    confirmed: &[(&TransitiveCallerEdge, String)],
    under: &str,
    scope: &Scope<'_>,
) -> Vec<(String, Provenance)> {
    let mut rows = Vec::new();
    for (edge, text) in confirmed.iter().filter(|(edge, _)| !edge.is_test).take(3) {
        let suffix = format!(" // via {}", edge.via_callee);
        let clipped = clip(text.trim(), LINE_BYTES.saturating_sub(suffix.len()).max(32));
        rows.push(scope.capture(|| {
            scope.note(PathRole::Via, &edge.via_path);
            let shown = scope.shown(PathRole::Via, under, &edge.path);
            format!("  {shown}:{} | {clipped}{suffix}\n", edge.line)
        }));
    }
    rows
}

/// Budget parameters for [`pack_trace_snippets`].
#[derive(Clone, Copy, Debug)]
pub(super) struct SnippetLimits {
    pub(super) max_callers: usize,
    pub(super) total_budget: usize,
    pub(super) open_snippet_cap: usize,
}

impl SnippetLimits {
    pub(super) fn full(total_budget: usize) -> Self {
        Self {
            max_callers: MAX_COMPACT_CALLERS_FULL,
            total_budget,
            open_snippet_cap: MAX_OPEN_SNIPPETS_BYTES_FULL.min(total_budget),
        }
    }

    pub(super) fn medium() -> Self {
        Self {
            max_callers: MAX_COMPACT_CALLERS_MEDIUM,
            total_budget: MEDIUM_TOTAL_BUDGET,
            open_snippet_cap: MAX_OPEN_SNIPPETS_BYTES_MEDIUM,
        }
    }
}

/// Output of [`pack_trace_snippets`], split so [`super::impact::Block::trim_to`] can shed confirmed
/// snippets before open-frontier snippets, and shed all multi-line snippets before EVER dropping
/// Phase 1 compact call-site lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct PackedSnippets {
    /// Phase 1 compact 1-line call-site headers (`  path:line | call line`).
    pub(super) compact_sites: String,
    /// Phase 2 combined multi-line snippets (open-frontier first, then confirmed callers).
    pub(super) context_snippets: String,
    /// Step-down fallback containing ONLY open-frontier snippets (when both open & confirmed exist).
    pub(super) open_snippets_only: Option<String>,
    /// The files each part above names.
    pub(super) compact_paths: Provenance,
    pub(super) context_paths: Provenance,
    pub(super) open_paths: Provenance,
}

/// Narrowest symbol in `search.symbols_in(path)` whose `start_line..=end_line` contains `line`,
/// preferring `SymbolKind::Function` over outer containers (`Impl`, `Class`, `Struct`, `Module`, etc.).
pub(super) fn enclosing_symbol(
    search: &WorkspaceCodeSearch,
    path: &str,
    line: usize,
) -> Option<SymbolDef> {
    if line == 0 {
        return None;
    }
    let symbols = search.symbols_in(path);
    let narrowest = |only_fn: bool| {
        symbols
            .iter()
            .filter(|def| def.start_line > 0 && def.start_line <= line && line <= def.end_line)
            .filter(|def| !only_fn || def.kind == SymbolKind::Function)
            .min_by_key(|def| (def.end_line.saturating_sub(def.start_line), def.start_line))
            .cloned()
    };
    narrowest(true).or_else(|| narrowest(false))
}

/// Pack Phase 1 compact call sites and Phase 2 uncertainty-first multi-line snippets within `limits`.
pub(super) fn pack_trace_snippets(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    graph: &SymbolGraph,
    report: &CallerCheckReport,
    under: &str,
    limits: SnippetLimits,
) -> PackedSnippets {
    if limits.total_budget == 0 || limits.max_callers == 0 {
        return PackedSnippets::default();
    }

    // Phase 1: reserve 100% of compact confirmed caller lines first (deduped by path + line).
    let mut compact_sites = String::new();
    let mut compact_paths = Provenance::default();
    let mut kept_callers: Vec<&GraphEdge> = Vec::new();
    let mut seen_callers: HashSet<(&str, usize)> = HashSet::new();
    let mut budget_dropped_compact = false;

    for edge in &graph.callers {
        if kept_callers.len() >= limits.max_callers {
            break;
        }
        if !seen_callers.insert((edge.path.as_str(), edge.line)) {
            continue;
        }
        if !scope.allows(search, &edge.path) || !scope.read_back_ok(&edge.path) {
            continue;
        }
        let Some(line_text) = search.file_content(&edge.path).and_then(|held| {
            held.lines()
                .nth(edge.line.checked_sub(1)?)
                .map(str::to_owned)
        }) else {
            continue;
        };
        let row = format!(
            "  {}:{} | {}\n",
            shown_path(under, &edge.path),
            edge.line,
            clip(line_text.trim(), LINE_BYTES)
        );
        if compact_sites.len() + row.len() > limits.total_budget {
            budget_dropped_compact = true;
            break;
        }
        compact_sites.push_str(&row);
        compact_paths.note(PathRole::Via, &edge.path);
        kept_callers.push(edge);
    }

    // Phase 2: only spend remaining budget on multi-line snippets when Phase 1 kept all eligible
    // compact call lines without hitting the byte cap.
    let remaining = limits.total_budget.saturating_sub(compact_sites.len());
    if budget_dropped_compact || remaining == 0 {
        return PackedSnippets {
            compact_sites,
            compact_paths,
            ..PackedSnippets::default()
        };
    }

    // Phase 2a: open-frontier & `FunctionValue` (`value_ref`) snippets FIRST.
    let open_budget = remaining.min(limits.open_snippet_cap);
    let (open_snippets, open_paths) =
        scope.capture(|| render_open_frontier_snippets(search, scope, report, under, open_budget));

    // Phase 2b: confirmed caller snippets SECOND, packed gradually across tiers.
    let confirmed_budget = remaining.saturating_sub(open_snippets.len());
    let (confirmed_snippets, confirmed_paths) = scope.capture(|| {
        render_confirmed_caller_snippets(search, scope, &kept_callers, under, confirmed_budget)
    });

    let open_snippets_only = if !open_snippets.is_empty() && !confirmed_snippets.is_empty() {
        Some(open_snippets.clone())
    } else {
        None
    };
    let mut context_snippets = open_snippets;
    context_snippets.push_str(&confirmed_snippets);
    let mut context_paths = open_paths.clone();
    context_paths.absorb(confirmed_paths);

    PackedSnippets {
        compact_sites,
        context_snippets,
        open_snippets_only,
        compact_paths,
        context_paths,
        open_paths,
    }
}

struct OpenCluster<'a> {
    path: &'a str,
    start: usize,
    end: usize,
    targets: Vec<(usize, FrontierReason)>,
}

/// Render open-frontier and `FunctionValue` (`value_ref`) multi-line snippets within `budget`,
/// deduplicating overlapping ±3 windows in the same file and preserving priority order.
fn render_open_frontier_snippets(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    report: &CallerCheckReport,
    under: &str,
    budget: usize,
) -> String {
    const HEADER: &str = "open_frontier_context:\n";
    if report.complete || report.frontier.is_empty() || budget <= HEADER.len() {
        return String::new();
    }
    let (open_sites, _) = confirmed_open_sites(search, scope, report);
    if open_sites.is_empty() {
        return String::new();
    }

    // Build deduplicated window clusters in strict priority order.
    let mut clusters: Vec<OpenCluster<'_>> = Vec::new();
    for site in open_sites {
        if site.line == 0 || site.reason == FrontierReason::UnreadableOrDrifted {
            continue;
        }
        let Some(held) = search.file_content(&site.path) else {
            continue;
        };
        let total_lines = held.lines().count();
        if total_lines == 0 || site.line > total_lines {
            continue;
        }
        let win_start = site.line.saturating_sub(OPEN_WINDOW_RADIUS).max(1);
        let win_end = site
            .line
            .saturating_add(OPEN_WINDOW_RADIUS)
            .min(total_lines);
        if let Some(existing) = clusters.iter_mut().find(|c| {
            c.path == site.path.as_str()
                && win_start <= c.end.saturating_add(1)
                && win_end >= c.start.saturating_sub(1)
                && c.end.max(win_end).saturating_sub(c.start.min(win_start))
                    < MAX_OPEN_CLUSTER_LINES
        }) {
            existing.start = existing.start.min(win_start);
            existing.end = existing.end.max(win_end).min(total_lines);
            if !existing
                .targets
                .iter()
                .any(|(l, r)| *l == site.line && *r == site.reason)
            {
                existing.targets.push((site.line, site.reason));
            }
        } else {
            clusters.push(OpenCluster {
                path: site.path.as_str(),
                start: win_start,
                end: win_end,
                targets: vec![(site.line, site.reason)],
            });
        }
    }

    let mut body = String::new();
    let body_budget = budget - HEADER.len();
    for cluster in &clusters {
        let Some(block) = format_open_cluster(search, cluster, under) else {
            continue;
        };
        if body.len() + block.len() <= body_budget {
            scope.note(PathRole::Evidence, cluster.path);
            body.push_str(&block);
        }
    }
    if body.is_empty() {
        String::new()
    } else {
        format!("{HEADER}{body}")
    }
}

fn format_open_cluster(
    search: &WorkspaceCodeSearch,
    cluster: &OpenCluster<'_>,
    under: &str,
) -> Option<String> {
    let held = search.file_content(cluster.path)?;
    let lines: Vec<&str> = held.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let primary_line = cluster.targets[0].0;
    let primary_reason = cluster.targets[0].1;
    let enclosing = enclosing_symbol(search, cluster.path, primary_line);
    let labels: Vec<String> = cluster
        .targets
        .iter()
        .map(|(line, reason)| match reason {
            FrontierReason::FunctionValue => format!("value_ref:{line}"),
            other => format!("{}:{line}", other.as_str()),
        })
        .collect();
    let tag = match primary_reason {
        FrontierReason::FunctionValue => "function_value/value_ref",
        other => other.as_str(),
    };
    let in_sym = enclosing
        .as_ref()
        .map(|s| format!(" (in {})", s.name))
        .unwrap_or_default();
    let head = if cluster.targets.len() == 1 {
        format!(
            "  [{tag}] {}:{primary_line}{in_sym}",
            shown_path(under, cluster.path)
        )
    } else {
        format!(
            "  [{tag}] {} [{}]{in_sym}",
            shown_path(under, cluster.path),
            labels.join(", ")
        )
    };
    let mut out = format!("{}\n", clip(&head, LINE_BYTES));
    let target_lines: Vec<usize> = cluster.targets.iter().map(|(l, _)| *l).collect();
    append_window(
        &mut out,
        &lines,
        enclosing.as_ref(),
        cluster.start,
        cluster.end,
        &target_lines,
    );
    Some(out)
}

struct CallerTiers {
    path: String,
    wide: String,
    tight: String,
}

/// Render confirmed caller multi-line snippets within `budget`, stepping smoothly from uniform
/// Tier A -> upgraded Tier B/A mix -> uniform Tier B -> gradual per-caller Tier B (skipping
/// oversized callers so later smaller callers are never starved).
fn render_confirmed_caller_snippets(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    callers: &[&GraphEdge],
    under: &str,
    budget: usize,
) -> String {
    const HEADER: &str = "caller_context:\n";
    if callers.is_empty() || budget <= HEADER.len() {
        return String::new();
    }
    let built: Vec<CallerTiers> = callers
        .iter()
        .filter(|edge| scope.allows(search, &edge.path) && scope.read_back_ok(&edge.path))
        .filter_map(|edge| build_caller_tiers(search, edge, under))
        .collect();
    if built.is_empty() {
        return String::new();
    }

    let body_budget = budget - HEADER.len();
    let sum_wide: usize = built.iter().map(|t| t.wide.len()).sum();
    let note_all = || {
        for item in &built {
            scope.note(PathRole::Via, &item.path);
        }
    };
    if sum_wide <= body_budget {
        note_all();
        let mut out = String::with_capacity(HEADER.len() + sum_wide);
        out.push_str(HEADER);
        for item in &built {
            out.push_str(&item.wide);
        }
        return out;
    }

    let sum_tight: usize = built.iter().map(|t| t.tight.len()).sum();
    if sum_tight <= body_budget {
        // All callers fit at Tier B; smoothly upgrade leading callers to Tier A while room remains.
        note_all();
        let mut use_wide = vec![false; built.len()];
        let mut used = sum_tight;
        for (idx, item) in built.iter().enumerate() {
            if item.wide.len() <= item.tight.len() {
                use_wide[idx] = true;
            } else {
                let delta = item.wide.len() - item.tight.len();
                if used + delta <= body_budget {
                    used += delta;
                    use_wide[idx] = true;
                }
            }
        }
        let mut out = String::with_capacity(HEADER.len() + used);
        out.push_str(HEADER);
        for (item, wide) in built.iter().zip(use_wide) {
            out.push_str(if wide { &item.wide } else { &item.tight });
        }
        return out;
    }

    // Even uniform Tier B exceeds budget: pack per-caller gradually, skipping any oversized caller
    // so smaller subsequent callers still receive context.
    let mut body = String::new();
    for item in &built {
        if body.len() + item.tight.len() <= body_budget {
            scope.note(PathRole::Via, &item.path);
            body.push_str(&item.tight);
        }
    }
    if body.is_empty() {
        String::new()
    } else {
        format!("{HEADER}{body}")
    }
}

fn build_caller_tiers(
    search: &WorkspaceCodeSearch,
    edge: &GraphEdge,
    under: &str,
) -> Option<CallerTiers> {
    let held = search.file_content(&edge.path)?;
    let lines: Vec<&str> = held.lines().collect();
    let total = lines.len();
    if total == 0 || edge.line == 0 || edge.line > total {
        return None;
    }
    let enclosing = enclosing_symbol(search, &edge.path, edge.line);
    let sym_label = enclosing
        .as_ref()
        .map(|s| format!(" {}", s.name))
        .or_else(|| edge.symbol.as_deref().map(|s| format!(" {s}")))
        .unwrap_or_default();
    let head_line = format!(
        "{}\n",
        clip(
            &format!(
                "  {}:{}{sym_label}",
                shown_path(under, &edge.path),
                edge.line
            ),
            LINE_BYTES
        )
    );

    // Tier A (wide): whole enclosing fn when `<= WHOLE_FN_MAX_LINES`, else header + ±2.
    let mut wide = head_line.clone();
    if let Some(sym) = enclosing.as_ref()
        && sym.kind == SymbolKind::Function
        && sym.end_line.saturating_sub(sym.start_line) < WHOLE_FN_MAX_LINES
    {
        append_window(
            &mut wide,
            &lines,
            None,
            sym.start_line,
            sym.end_line.min(total),
            &[edge.line],
        );
    } else {
        let start = edge.line.saturating_sub(TIER_A_RADIUS).max(1);
        let end = edge.line.saturating_add(TIER_A_RADIUS).min(total);
        append_window(
            &mut wide,
            &lines,
            enclosing.as_ref(),
            start,
            end,
            &[edge.line],
        );
    }

    // Tier B (tight): enclosing header + ±1.
    let mut tight = head_line;
    let t_start = edge.line.saturating_sub(TIER_B_RADIUS).max(1);
    let t_end = edge.line.saturating_add(TIER_B_RADIUS).min(total);
    append_window(
        &mut tight,
        &lines,
        enclosing.as_ref(),
        t_start,
        t_end,
        &[edge.line],
    );

    Some(CallerTiers {
        path: edge.path.clone(),
        wide,
        tight,
    })
}

/// Append numbered source lines for `start..=end` (1-based inclusive), optionally preceded by
/// `enclosing`'s signature line when it lies above `start`. Marks `targets` with `>`.
fn append_window(
    out: &mut String,
    lines: &[&str],
    enclosing: Option<&SymbolDef>,
    start: usize,
    end: usize,
    targets: &[usize],
) {
    if let Some(sym) = enclosing
        && sym.start_line > 0
        && sym.start_line < start
        && let Some(sig) = lines.get(sym.start_line - 1)
    {
        out.push_str(&format!(
            "    {}| {}\n",
            sym.start_line,
            clip(sig, LINE_BYTES)
        ));
        if sym.start_line + 1 < start {
            out.push_str("    ...\n");
        }
    }
    let start = start.max(1);
    let end = end.min(lines.len());
    for line_no in start..=end {
        if let Some(text) = lines.get(line_no - 1) {
            let marker = if targets.contains(&line_no) {
                "  > "
            } else {
                "    "
            };
            out.push_str(&format!("{marker}{line_no}| {}\n", clip(text, LINE_BYTES)));
        }
    }
}
