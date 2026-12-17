//! Multi-level (`d1` -> `d2` -> `d3`) `caller_check` driver and verdict formatting.
//!
//! Starts from a verified depth-1 [`CallerCheckReport`]. Only when depth `k` (`k = 1`, then
//! `k = 2`) is complete and has bounded non-test, non-`docs/` callers does it follow each caller
//! to depth `k + 1` using the exact same sound 1-hop lexical census (reusing the caller's
//! already-confirmed `Scope` read-backs).
//!
//! Invariants:
//! - An open deeper level never hides a certified shallower level: headlines lead with both the
//!   failed depth and the highest certified depth (`not shown complete to depth 2; complete to depth 1`).
//! - Callers under `docs/` are never followed to deeper levels and never hold a check open.
//! - Cycles (`a -> b -> a`) and diamond graphs terminate via a visited `(path, start_line, name)` set.
//! - Fan-out caps ([`MAX_CALLERS_PER_LEVEL`], [`MAX_TOTAL_CHECKED_FNS`]) bound hub latency.

use std::borrow::Cow;
use std::collections::HashSet;

use super::super::graph::{GraphEdge, SymbolGraph};
use super::super::symbols::SymbolDef;
use super::{CallerCheckReport, FrontierReason};

/// Maximum call-graph depth checked (`d1` -> `d2` -> `d3`).
pub const MAX_MULTILEVEL_DEPTH: u8 = 3;
/// Maximum distinct non-test, non-`docs/` callers expanded at any single level.
pub const MAX_CALLERS_PER_LEVEL: usize = 8;
/// Maximum total functions checked across `d1` + `d2` + `d3` (including the target itself).
pub const MAX_TOTAL_CHECKED_FNS: usize = 16;

/// One resolved non-test, non-`docs/` caller definition eligible for next-level `caller_check`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerTarget {
    pub path: String,
    pub def: SymbolDef,
}

/// Resolution outcome for one non-`docs/` caller edge at depth `k`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallerResolve {
    /// Resolved to a production caller definition to verify at depth `k + 1`.
    Target(CallerTarget),
    /// Intentionally skipped (e.g. test-only symbol or anonymous top-level/re-export site).
    Skip,
    /// Named caller edge could not be resolved or verified (fails open at depth `k + 1`).
    /// `safe_path` is `Some(path)` only when the caller's scope allows and read-back confirmed it.
    Unresolved { caller_name: String, safe_path: Option<String>, line: usize },
}

/// One deeper-level caller whose own 1-hop `caller_check` remained open/partial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelOpen {
    pub depth: u8,
    pub caller_path: String,
    pub caller_name: String,
    pub report: CallerCheckReport,
}

/// Outcome of a multi-level (`d1` -> `d2` -> `d3`) `caller_check`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiLevelCallerCheck {
    /// Original depth-1 report for the traced target symbol.
    pub d1: CallerCheckReport,
    /// Highest depth proven complete (`0` if `d1` is partial, else `1..=3`).
    pub certified_depth: u8,
    /// Depth at which an open frontier stopped certification (`Some(1..=3)`), or `None` when
    /// every attempted depth was complete.
    pub failed_depth: Option<u8>,
    /// Deepest level at which at least one non-test, non-`docs/` caller edge existed (`0..=3`).
    pub max_caller_depth: u8,
    /// Total functions checked across all levels (always `>= 1`).
    pub checked_functions: usize,
    /// Sum of soundly set-aside mentions across all checked functions.
    pub total_set_aside: usize,
    /// Number of caller edges under `docs/` skipped without following.
    pub skipped_docs_callers: usize,
    /// True when fan-out caps halted expansion before [`MAX_MULTILEVEL_DEPTH`].
    pub fanout_capped: bool,
    /// Open/partial callers discovered at `failed_depth` (only populated when `failed_depth >= 2`).
    pub deeper_open: Vec<LevelOpen>,
    /// Merged open-frontier report for `failed_depth >= 2`, suitable for feeding into structured
    /// reason-grouped frontier reporting and uncertainty-first trace snippets.
    pub open_frontier_report: Option<CallerCheckReport>,
}

/// True when `path` lies under a `docs/` directory (excluded from production caller follow-up).
pub fn is_docs_path(path: &str) -> bool {
    let norm = if path.contains('\\') { Cow::Owned(path.replace('\\', "/")) } else { Cow::Borrowed(path) };
    let trimmed = norm.trim_start_matches("./").trim_start_matches('/');
    trimmed == "docs" || trimmed.starts_with("docs/") || trimmed.contains("/docs/")
}

/// Runs multi-level `caller_check` from a verified depth-1 `d1_report` and `d1_graph`, expanding
/// up to [`MAX_MULTILEVEL_DEPTH`] while levels remain complete and within fan-out caps.
pub fn run_multilevel(
    target_path: &str,
    target_symbol: &SymbolDef,
    d1_report: CallerCheckReport,
    d1_graph: &SymbolGraph,
    resolve_caller: impl Fn(&GraphEdge) -> CallerResolve,
    caller_graph: impl Fn(&str, &SymbolDef) -> SymbolGraph,
    check_one: impl Fn(&str, &SymbolDef, &SymbolGraph) -> CallerCheckReport,
) -> MultiLevelCallerCheck {
    let d1_set_aside = d1_report.set_aside_count;
    let d1_scanned = d1_report.scanned_files;
    if !d1_report.complete {
        return MultiLevelCallerCheck {
            d1: d1_report,
            certified_depth: 0,
            failed_depth: Some(1),
            max_caller_depth: 0,
            checked_functions: 1,
            total_set_aside: d1_set_aside,
            skipped_docs_callers: 0,
            fanout_capped: false,
            deeper_open: Vec::new(),
            open_frontier_report: None,
        };
    }

    let mut visited: HashSet<(String, usize, String)> = HashSet::new();
    visited.insert((
        target_path.to_owned(),
        target_symbol.start_line,
        target_symbol.name.clone(),
    ));

    let mut skipped_docs_callers = 0usize;
    let mut frontier_callers = Vec::new();
    let mut pending_unresolved: Vec<LevelOpen> = Vec::new();
    let mut has_d1_non_docs_caller = false;
    collect_next_callers(
        2,
        &d1_graph.callers,
        &resolve_caller,
        &mut visited,
        &mut frontier_callers,
        &mut pending_unresolved,
        &mut skipped_docs_callers,
        &mut has_d1_non_docs_caller,
    );

    let mut certified_depth: u8 = 1;
    let mut failed_depth: Option<u8> = None;
    let mut max_caller_depth: u8 = u8::from(has_d1_non_docs_caller);
    let mut checked_functions: usize = 1;
    let mut total_set_aside: usize = d1_set_aside;
    let mut fanout_capped = false;
    let mut deeper_open: Vec<LevelOpen> = Vec::new();
    let mut open_frontier_report: Option<CallerCheckReport> = None;

    for depth in 2..=MAX_MULTILEVEL_DEPTH {
        if frontier_callers.is_empty() && pending_unresolved.is_empty() {
            break;
        }
        if !pending_unresolved.is_empty() && frontier_callers.is_empty() {
            failed_depth = Some(depth);
            open_frontier_report = Some(merge_open_reports(&pending_unresolved, d1_scanned));
            deeper_open = pending_unresolved;
            break;
        }
        if frontier_callers.len() > MAX_CALLERS_PER_LEVEL
            || checked_functions.saturating_add(frontier_callers.len()) > MAX_TOTAL_CHECKED_FNS
        {
            fanout_capped = true;
            break;
        }

        let mut next_callers = Vec::new();
        let mut next_unresolved = Vec::new();
        let mut level_open = std::mem::take(&mut pending_unresolved);
        let mut has_next_caller = false;

        for caller in frontier_callers {
            let graph = caller_graph(&caller.path, &caller.def);
            let report = check_one(&caller.path, &caller.def, &graph);
            checked_functions += 1;
            total_set_aside = total_set_aside.saturating_add(report.set_aside_count);
            if !report.complete {
                level_open.push(LevelOpen {
                    depth,
                    caller_path: caller.path,
                    caller_name: caller.def.name,
                    report,
                });
            } else {
                collect_next_callers(
                    depth.saturating_add(1),
                    &graph.callers,
                    &resolve_caller,
                    &mut visited,
                    &mut next_callers,
                    &mut next_unresolved,
                    &mut skipped_docs_callers,
                    &mut has_next_caller,
                );
            }
        }

        if !level_open.is_empty() {
            failed_depth = Some(depth);
            open_frontier_report = Some(merge_open_reports(&level_open, d1_scanned));
            deeper_open = level_open;
            break;
        }

        certified_depth = depth;
        if has_next_caller {
            max_caller_depth = depth;
        }
        frontier_callers = next_callers;
        pending_unresolved = next_unresolved;
    }

    MultiLevelCallerCheck {
        d1: d1_report,
        certified_depth,
        failed_depth,
        max_caller_depth,
        checked_functions,
        total_set_aside,
        skipped_docs_callers,
        fanout_capped,
        deeper_open,
        open_frontier_report,
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_next_callers(
    next_depth: u8,
    edges: &[GraphEdge],
    resolve_caller: &impl Fn(&GraphEdge) -> CallerResolve,
    visited: &mut HashSet<(String, usize, String)>,
    out: &mut Vec<CallerTarget>,
    unresolved: &mut Vec<LevelOpen>,
    skipped_docs: &mut usize,
    saw_any: &mut bool,
) {
    for edge in edges {
        if is_docs_path(&edge.path) {
            *skipped_docs += 1;
            continue;
        }
        match resolve_caller(edge) {
            CallerResolve::Skip => continue,
            CallerResolve::Unresolved { caller_name, safe_path, line } => {
                *saw_any = true;
                let mut report = CallerCheckReport::empty();
                report.mark_unverified(safe_path.clone(), if safe_path.is_some() { line } else { 0 });
                unresolved.push(LevelOpen {
                    depth: next_depth,
                    caller_path: safe_path.unwrap_or_default(),
                    caller_name,
                    report,
                });
            }
            CallerResolve::Target(target) => {
                *saw_any = true;
                let key = (target.path.clone(), target.def.start_line, target.def.name.clone());
                if visited.insert(key) {
                    out.push(target);
                }
            }
        }
    }
}

fn merge_open_reports(entries: &[LevelOpen], scanned_files: usize) -> CallerCheckReport {
    let mut merged = CallerCheckReport::empty();
    merged.scanned_files = scanned_files;
    let mut seen: HashSet<(&str, usize, FrontierReason)> = HashSet::new();
    for entry in entries {
        merged.unverified_files += entry.report.unverified_files;
        merged.scope_capped |= entry.report.scope_capped;
        merged.set_aside_count += entry.report.set_aside_count;
        let iter = entry.report.frontier.iter().chain(
            if entry.report.scope_capped {
                [].as_slice()
            } else {
                entry.report.frontier_candidates.as_slice()
            }
            .iter(),
        );
        for site in iter {
            if seen.insert((site.path.as_str(), site.line, site.reason)) {
                merged.open(site.path.clone(), site.line, site.reason);
            }
        }
        if !entry.report.scope_capped {
            let listed_in_entry = entry.report.frontier.len() + entry.report.frontier_candidates.len();
            merged.total_open_sites += entry.report.total_open_sites.saturating_sub(listed_in_entry);
        }
    }
    merged.complete = false;
    merged
}

impl MultiLevelCallerCheck {
    /// Returns the report whose open frontier (if any) should be rendered in structured frontier
    /// groups and uncertainty-first snippets: `d1` when `d1` is partial or all levels are complete,
    /// or the merged deeper-level open report when `d2`/`d3` is open.
    pub fn frontier_report(&self) -> &CallerCheckReport {
        self.open_frontier_report.as_ref().unwrap_or(&self.d1)
    }

    /// Formats the single `caller_check:` headline line, preserving existing `d1` phrasing when
    /// `d1` is partial or when no depth-2 callers exist, and surfacing multi-level verdicts when
    /// `d2`/`d3` is certified or open.
    pub fn format_line(&self, show_path: impl Fn(&str) -> String) -> String {
        if !self.d1.complete {
            return self.d1.format_line(show_path);
        }
        if let Some(failed) = self.failed_depth {
            return self.format_deeper_open_line(failed, &show_path);
        }
        // Keep exact `d1` format when no depth-2 callers existed (preserves 1-hop & hub tests).
        if self.certified_depth <= 1 || self.max_caller_depth < 2 {
            return self.d1.format_line(show_path);
        }
        let depths = match self.certified_depth {
            2 => "d1+d2",
            _ => "d1+d2+d3",
        };
        let mut line = format!(
            "caller_check: complete to depth {} ({depths} lexical proof across {} files; {} functions checked",
            self.certified_depth, self.d1.scanned_files, self.checked_functions
        );
        if self.total_set_aside > 0 {
            line.push_str(&format!("; {} set aside", self.total_set_aside));
        }
        line.push(')');
        line
    }

    fn format_deeper_open_line(&self, failed: u8, show_path: &impl Fn(&str) -> String) -> String {
        let mut callers: Vec<&str> = Vec::new();
        for entry in &self.deeper_open {
            if !callers.contains(&entry.caller_name.as_str()) {
                callers.push(&entry.caller_name);
            }
        }
        let caller_label = match callers.as_slice() {
            [] => "caller".to_owned(),
            [only] => (*only).to_owned(),
            [first, second] => format!("{first}, {second}"),
            [first, second, rest @ ..] => format!("{first}, {second} (+{} more)", rest.len()),
        };

        let merged = self.frontier_report();
        let mut reasons: Vec<FrontierReason> = merged.frontier.iter().map(|s| s.reason).collect();
        reasons.sort_unstable();
        reasons.dedup();
        let mut causes: Vec<String> = reasons.iter().map(|r| r.as_str().to_owned()).collect();
        if merged.scope_capped {
            causes.push("scope_capped".to_owned());
        } else if merged.total_open_sites > merged.frontier.len() {
            causes.push(format!("capped_{}_more", merged.total_open_sites - merged.frontier.len()));
        }
        if causes.is_empty() {
            causes.push(if merged.unverified_files > 0 {
                FrontierReason::UnreadableOrDrifted.as_str().to_owned()
            } else {
                "no_files_scanned".to_owned()
            });
        }

        let mut line = format!(
            "caller_check: not shown complete to depth {failed}; complete to depth {} (d{failed} open in {caller_label}: {}",
            self.certified_depth,
            causes.join(", ")
        );
        if !merged.frontier.is_empty() {
            let sites: Vec<String> = merged
                .frontier
                .iter()
                .map(|s| match s.line {
                    0 => show_path(&s.path),
                    n => format!("{}:{n}", show_path(&s.path)),
                })
                .collect();
            line.push_str("; sites: ");
            line.push_str(&sites.join(", "));
        }
        if self.total_set_aside > 0 {
            line.push_str(&format!("; {} set aside", self.total_set_aside));
        }
        line.push(')');
        line
    }
}
