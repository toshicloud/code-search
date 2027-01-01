//! Structured reason-grouped open frontier reporting and verified caller-check admission.
//!
//! Keeps exact certified counts strictly separate from unresolved open-frontier groups,
//! groups open sites by [`FrontierReason`] in deterministic actionability order, surfaces
//! inline `file:line` `value_ref` (`FunctionValue`) sites, and strictly enforces
//! `scope.allows` + `scope.read_back_ok` on every named path (never revealing hidden counts
//! when `scope_capped` is true and never printing `: none` for budget-trimmed sections).

use std::collections::HashSet;

use super::super::{LINE_BYTES, clip};
use super::Scope;
use super::rank::graph_of;
use super::snippets::enclosing_symbol;
use crate::code_search::{
    CallerCheckReport, CallerResolve, CallerTarget, FrontierReason, FrontierSite, GraphCaps,
    GraphEdge, MultiLevelCallerCheck, SymbolDef, SymbolGraph, SymbolKind, WorkspaceCodeSearch,
    run_multilevel,
};
use crate::pack::provenance::PathRole;
use crate::pack::sandbox_fs::policy_may_withhold_below;

/// The most admitted files [`verified_caller_check`] reads back before it may prove a census complete.
pub(crate) const MAX_CONFIRM_FILES: usize = 2_048;
/// The most admitted files a search or auto caller check reads back before capping.
pub(crate) const SEARCH_CALLER_CHECK_CONFIRM_CAP: usize = 256;
/// Past [`MAX_CONFIRM_FILES`], the most frontier paths a caller check reads back (the engine keeps at most this
/// many) and the most sites it lists.
const CAPPED_CONFIRM_PATHS: usize = 16;
const CAPPED_FRONTIER_SHOWN: usize = 4;

/// Maximum sites displayed inline per reason group before summarizing `+N more`.
const MAX_GROUP_SITES: usize = 5;
/// Byte caps for the structured open-frontier breakdown section per trace detail tier.
pub(super) const MAX_FRONTIER_BYTES_FULL: usize = 700;
pub(super) const MAX_FRONTIER_BYTES_MEDIUM: usize = 360;

/// Deterministic priority order for open frontier reasons (highest actionability first).
pub(super) const REASON_ORDER: [FrontierReason; 5] = [
    FrontierReason::UnaccountedCall,
    FrontierReason::FunctionValue,
    FrontierReason::DynamicReceiver,
    FrontierReason::MacroOrUnparsed,
    FrontierReason::UnreadableOrDrifted,
];

/// Exact certified caller-check counts kept strictly separate from open frontier groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CertifiedSummary {
    pub(super) complete: bool,
    pub(super) scanned_files: usize,
    pub(super) confirmed_callers: usize,
    pub(super) confirmed_tests: usize,
    pub(super) set_aside_count: usize,
}

/// One reason-coded group of confirmed open-frontier sites sharing a [`FrontierReason`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OpenFrontierGroup {
    pub(super) reason: FrontierReason,
    /// Formatted site labels (`path:line` or `path:line (symbol)` for `FunctionValue`), capped to [`MAX_GROUP_SITES`].
    pub(super) sites: Vec<String>,
    /// Total confirmed sites observed in this group (`0` when `scope_capped` so hidden counts are never leaked).
    pub(super) seen_count: usize,
    /// Confirmed sites in this group omitted past [`MAX_GROUP_SITES`] (`0` when `scope_capped`).
    pub(super) omitted_count: usize,
    pub(super) scope_capped: bool,
}

/// Paired certified counts and deterministic reason-grouped open frontier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StructuredFrontier {
    pub(super) certified: CertifiedSummary,
    pub(super) groups: Vec<OpenFrontierGroup>,
    /// Additional open sites counted by `report.total_open_sites` beyond the confirmed listed sites
    /// (`0` when `scope_capped`).
    pub(super) omitted_open_total: usize,
    pub(super) scope_capped: bool,
}

/// The caller check of `symbol` in the indexed file at `rel_path` against `reported`, over the files `scope` admits.
/// Every admitted indexed file, up to [`MAX_CONFIRM_FILES`], is read back through `scope`'s backend first, so one
/// edited since indexing to call the symbol is caught too; one that doesn't read back as indexed (drifted, refused,
/// missing) is left out of the census and marks the report unverified without being named, so it never yields a
/// false complete and no path the backend refuses is shown. Past the cap the census runs on the index alone and
/// only its frontier's files, at most [`CAPPED_CONFIRM_PATHS`], are read back: the sites whose file reads back are
/// listed, the rest hidden, and the report is `scope_capped`, never complete and never counting what it hid.
pub(crate) fn verified_caller_check(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    rel_path: &str,
    symbol: &SymbolDef,
    reported: &SymbolGraph,
) -> CallerCheckReport {
    verified_caller_check_with_cap(search, scope, rel_path, symbol, reported, MAX_CONFIRM_FILES)
}

/// [`verified_caller_check`] with the cap on admitted files given, so a test reaches the capped path without
/// indexing [`MAX_CONFIRM_FILES`] files.
pub(crate) fn verified_caller_check_with_cap(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    rel_path: &str,
    symbol: &SymbolDef,
    reported: &SymbolGraph,
    max_confirm_files: usize,
) -> CallerCheckReport {
    let mut report =
        caller_check_of_admitted(search, scope, rel_path, symbol, reported, max_confirm_files);
    // The policy keeps files out before they are indexed, so the census can't see one that calls the symbol. What the
    // read lists could hide decides, never what they do hide: the answer is the same with the file denied or absent.
    let root = search.workspace_root().trim_end_matches('/');
    let folder = scope
        .prefix
        .map_or_else(|| root.to_owned(), |prefix| format!("{root}/{prefix}"));
    if search.is_walk_capped() || policy_may_withhold_below(scope.policy, &folder) {
        report.scope_capped = true;
        report.complete = false;
    }
    report
}

fn caller_check_of_admitted(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    rel_path: &str,
    symbol: &SymbolDef,
    reported: &SymbolGraph,
    max_confirm_files: usize,
) -> CallerCheckReport {
    let name = symbol.name.as_str();
    if name.is_empty() {
        return CallerCheckReport::unverified(None);
    }
    let capped = scope.unrestricted() && search.indexed_files() > max_confirm_files;
    if !capped && scope.admitted_paths(search).len() <= max_confirm_files {
        let admitted = scope.admitted_paths(search);
        scope.confirm(search, admitted.iter().map(String::as_str));
        let mut failed: Option<HashSet<&str>> = None;
        for rel in admitted.iter().map(String::as_str) {
            if !scope.read_back_ok(rel) {
                failed.get_or_insert_with(HashSet::new).insert(rel);
            }
        }
        let mut report = match failed.as_ref() {
            None => scope.caller_check(search, rel_path, symbol, reported),
            Some(failed_set) => search.caller_check(rel_path, symbol, reported, |rel| {
                scope.allows(search, rel) && !failed_set.contains(rel)
            }),
        };
        if let Some(failed_set) = failed {
            for _ in 0..failed_set.len() {
                report.mark_unverified(None, 0);
            }
        }
        return report;
    }
    let mut report =
        scope.caller_check(search, rel_path, symbol, reported);
    let mut candidates: Vec<&str> = Vec::new();
    for site in report.frontier.iter().chain(&report.frontier_candidates) {
        if candidates.len() < CAPPED_CONFIRM_PATHS && !candidates.contains(&site.path.as_str()) {
            candidates.push(&site.path);
        }
    }
    scope.confirm(search, candidates);
    let shown: Vec<FrontierSite> = report
        .frontier
        .drain(..)
        .chain(report.frontier_candidates.drain(..))
        .filter(|site| scope.read_back_ok(&site.path))
        .take(CAPPED_FRONTIER_SHOWN)
        .collect();
    report.frontier = shown;
    // Neither a failed read-back elsewhere in this trace nor a policy-hidden in-scope file
    // supports a claim of zero unaccounted mentions.
    if report.total_open_sites == 0 && report.unverified_files == 0 {
        let read_back_failed = scope.read_back.borrow().values().any(|&ok| !ok);
        let policy_withheld = scope.policy.is_some()
            && !search
                .indexed_paths(|rel| {
                    !scope.allows(search, rel)
                        && !scope.gone.iter().any(|gone| gone == rel)
                        && scope.prefix.is_none_or(|prefix| {
                            crate::code_search::is_same_or_descendant(rel, prefix)
                        })
                        && scope.glob.is_none_or(|g| g.matches(rel))
                })
                .is_empty();
        if read_back_failed || policy_withheld {
            report.unverified_files = 1;
        }
    }
    report.scope_capped = true;
    report.complete = false;
    report
}

/// Multi-level (`d1` -> `d2` -> `d3`) verified caller check for `Detail::Full` single-symbol traces.
///
/// Reuses `scope`'s already-confirmed read-back cache so deeper checks never re-read confirmed
/// files, enforces `scope.allows` and `scope.read_back_ok` on every resolved caller and graph edge,
/// and never follows `docs/` or test callers.
pub(crate) fn verified_multilevel_caller_check(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    rel_path: &str,
    symbol: &SymbolDef,
    reported: &SymbolGraph,
) -> MultiLevelCallerCheck {
    verified_multilevel_caller_check_with_cap(
        search,
        scope,
        rel_path,
        symbol,
        reported,
        MAX_CONFIRM_FILES,
    )
}

/// Apply the same admitted-file limit to the definition and every deeper caller.
pub(crate) fn verified_multilevel_caller_check_with_cap(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    rel_path: &str,
    symbol: &SymbolDef,
    reported: &SymbolGraph,
    max_confirm_files: usize,
) -> MultiLevelCallerCheck {
    let d1 = verified_caller_check_with_cap(
        search,
        scope,
        rel_path,
        symbol,
        reported,
        max_confirm_files,
    );
    run_multilevel(
        rel_path,
        symbol,
        d1,
        reported,
        |edge| resolve_verified_caller(search, scope, edge),
        |path, sym| graph_of(search, path, sym, GraphCaps::TRACE, scope),
        |path, sym, g| {
            verified_caller_check_with_cap(search, scope, path, sym, g, max_confirm_files)
        },
    )
}

fn resolve_verified_caller(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    edge: &GraphEdge,
) -> CallerResolve {
    let Some(name) = edge.symbol.as_deref().filter(|s| !s.is_empty()) else {
        return CallerResolve::Skip;
    };
    if !scope.allows(search, &edge.path) || !scope.read_back_ok(&edge.path) {
        return CallerResolve::Unresolved {
            caller_name: name.to_owned(),
            safe_path: None,
            line: 0,
        };
    }
    let defs = search.find_defs(name, |rel| rel == edge.path);
    if !defs.is_empty() && defs.iter().all(|loc| loc.is_test) {
        return CallerResolve::Skip;
    }
    let picked = defs
        .iter()
        .filter(|loc| {
            !loc.is_test && loc.def.start_line <= edge.line && edge.line <= loc.def.end_line
        })
        .min_by_key(|loc| {
            (
                loc.def.kind != SymbolKind::Function,
                loc.def.end_line.saturating_sub(loc.def.start_line),
                loc.def.start_line,
            )
        })
        .or_else(|| {
            defs.iter().find(|loc| {
                !loc.is_test
                    && edge
                        .container
                        .as_deref()
                        .is_none_or(|c| loc.container.as_deref() == Some(c))
            })
        });
    match picked {
        Some(loc) => CallerResolve::Target(CallerTarget {
            path: loc.path.clone(),
            def: loc.def.clone(),
        }),
        None => CallerResolve::Unresolved {
            caller_name: name.to_owned(),
            safe_path: Some(edge.path.clone()),
            line: edge.line,
        },
    }
}

/// [`verified_caller_check`]'s one `caller_check:` line, each site shown below `under`.
pub(crate) fn caller_check_line(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    rel_path: &str,
    symbol: &SymbolDef,
    reported: &SymbolGraph,
    under: &str,
) -> String {
    caller_check_line_with_cap(
        search,
        scope,
        rel_path,
        symbol,
        reported,
        under,
        MAX_CONFIRM_FILES,
    )
}

/// [`verified_caller_check_with_cap`]'s one `caller_check:` line, each site shown below `under`.
pub(crate) fn caller_check_line_with_cap(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    rel_path: &str,
    symbol: &SymbolDef,
    reported: &SymbolGraph,
    under: &str,
    max_confirm_files: usize,
) -> String {
    let report = verified_caller_check_with_cap(
        search,
        scope,
        rel_path,
        symbol,
        reported,
        max_confirm_files,
    );
    let shown = |p: &str| scope.shown(PathRole::Evidence, under, p);
    format!("{}\n", report.format_line(shown))
}

/// Confirmed, scope-allowed open-frontier sites ordered by [`REASON_ORDER`], then `(path, line)`.
/// Returns `(sites, any_filtered)` where `any_filtered` is true if any candidate site was withheld
/// by `scope.allows` or `scope.read_back_ok`, so callers never leak filtered counts.
///
/// Never includes any site whose path fails `scope.allows` or `scope.read_back_ok`, and never reads
/// `frontier_candidates` when `report.scope_capped` is true.
pub(super) fn confirmed_open_sites<'a>(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    report: &'a CallerCheckReport,
) -> (Vec<&'a FrontierSite>, bool) {
    if report.complete {
        return (Vec::new(), false);
    }
    let iter = report.frontier.iter().chain(
        if report.scope_capped {
            [].as_slice()
        } else {
            report.frontier_candidates.as_slice()
        }
        .iter(),
    );
    let mut seen: HashSet<(&str, usize, FrontierReason)> = HashSet::new();
    let mut sites: Vec<&FrontierSite> = Vec::new();
    let mut any_filtered = false;
    for site in iter {
        if !scope.allows(search, &site.path) || !scope.read_back_ok(&site.path) {
            any_filtered = true;
            continue;
        }
        if seen.insert((site.path.as_str(), site.line, site.reason)) {
            sites.push(site);
        }
    }
    sites.sort_by(|a, b| {
        reason_rank(a.reason)
            .cmp(&reason_rank(b.reason))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
    });
    (sites, any_filtered)
}

fn reason_rank(reason: FrontierReason) -> usize {
    REASON_ORDER
        .iter()
        .position(|r| *r == reason)
        .unwrap_or(REASON_ORDER.len())
}

/// Build a structured open-frontier view from `report` and `graph`, keeping certified counts separate
/// from unresolved open-frontier groups.
pub(super) fn build_structured_frontier(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    report: &CallerCheckReport,
    graph: &SymbolGraph,
    under: &str,
) -> StructuredFrontier {
    let certified = CertifiedSummary {
        complete: report.complete,
        scanned_files: report.scanned_files,
        confirmed_callers: graph.callers.len(),
        confirmed_tests: graph.tests.len(),
        set_aside_count: report.set_aside_count,
    };
    if report.complete || report.frontier.is_empty() {
        return StructuredFrontier {
            certified,
            groups: Vec::new(),
            omitted_open_total: 0,
            scope_capped: report.scope_capped,
        };
    }

    let (confirmed, any_filtered) = confirmed_open_sites(search, scope, report);
    let capped = report.scope_capped || any_filtered;
    let mut groups = Vec::new();
    let mut total_listed = 0usize;
    for reason in REASON_ORDER {
        let matching: Vec<&FrontierSite> = confirmed
            .iter()
            .copied()
            .filter(|s| s.reason == reason)
            .collect();
        if matching.is_empty() {
            continue;
        }
        let shown: Vec<String> = matching
            .iter()
            .take(MAX_GROUP_SITES)
            .map(|site| format_site_label(search, site, under, scope))
            .collect();
        total_listed += matching.len();
        let (seen_count, omitted_count) = if capped {
            (0, 0)
        } else {
            (matching.len(), matching.len().saturating_sub(shown.len()))
        };
        groups.push(OpenFrontierGroup {
            reason,
            sites: shown,
            seen_count,
            omitted_count,
            scope_capped: capped,
        });
    }

    let omitted_open_total = if capped {
        0
    } else {
        report.total_open_sites.saturating_sub(total_listed)
    };
    StructuredFrontier {
        certified,
        groups,
        omitted_open_total,
        scope_capped: capped,
    }
}

fn format_site_label(
    search: &WorkspaceCodeSearch,
    site: &FrontierSite,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    let shown = scope.shown(PathRole::Evidence, under, &site.path);
    let at = match site.line {
        0 => shown,
        line => format!("{shown}:{line}"),
    };
    if site.reason == FrontierReason::FunctionValue
        && let Some(sym) = enclosing_symbol(search, &site.path, site.line)
    {
        return format!("{at} ({})", sym.name);
    }
    at
}

/// Format one grouped frontier line within [`LINE_BYTES`], never printing `: none` and never leaking
/// counts when `group.scope_capped` is true.
fn format_group_line(group: &OpenFrontierGroup) -> String {
    let tag = group.reason.as_str();
    let prefix = match (group.reason, group.scope_capped) {
        (FrontierReason::FunctionValue, true) => format!("  [{tag}] value_ref: "),
        (FrontierReason::FunctionValue, false) => {
            format!("  [{tag}] value_ref ({}): ", group.seen_count)
        }
        (_, true) => format!("  [{tag}]: "),
        (_, false) => format!("  [{tag}] ({}): ", group.seen_count),
    };
    let mut line = prefix;
    let mut shown = 0usize;
    for site in &group.sites {
        let sep = if shown == 0 { "" } else { ", " };
        let remaining = group.omitted_count + group.sites.len().saturating_sub(shown + 1);
        let suffix = if group.scope_capped {
            ", ..."
        } else if remaining > 0 {
            ", +99 more"
        } else {
            ""
        };
        if shown > 0 && line.len() + sep.len() + site.len() + suffix.len() > LINE_BYTES {
            break;
        }
        line.push_str(sep);
        line.push_str(site);
        shown += 1;
    }
    let dropped = group.omitted_count + group.sites.len().saturating_sub(shown);
    if dropped > 0 {
        if group.scope_capped {
            line.push_str(", ...");
        } else {
            line.push_str(&format!(", +{dropped} more"));
        }
    }
    format!("{}\n", clip(&line, LINE_BYTES))
}

/// Render the structured reason-grouped open-frontier section within `max_bytes`.
///
/// Returns an empty string when `frontier.groups` is empty or the header itself cannot fit.
/// When trailing groups are trimmed by `max_bytes`, emits an explicit omitted-groups notice
/// instead of `: none`.
pub(super) fn format_frontier_section(frontier: &StructuredFrontier, max_bytes: usize) -> String {
    if frontier.groups.is_empty() || max_bytes == 0 {
        return String::new();
    }
    let header_body = if frontier.scope_capped {
        format!(
            "open_frontier (scope_capped; certified: {} callers, {} tests):",
            frontier.certified.confirmed_callers, frontier.certified.confirmed_tests
        )
    } else {
        let g = frontier.groups.len();
        let noun = if g == 1 { "group" } else { "groups" };
        let extra = if frontier.omitted_open_total > 0 {
            format!("; +{} more open", frontier.omitted_open_total)
        } else {
            String::new()
        };
        format!(
            "open_frontier ({g} {noun}{extra}; certified: {} callers, {} tests):",
            frontier.certified.confirmed_callers, frontier.certified.confirmed_tests
        )
    };
    let header = format!("{}\n", clip(&header_body, LINE_BYTES));
    if header.len() > max_bytes {
        return String::new();
    }
    let mut out = header;
    let mut shown_groups = 0usize;
    for (idx, group) in frontier.groups.iter().enumerate() {
        let line = format_group_line(group);
        let remaining_after = frontier.groups.len().saturating_sub(idx + 1);
        let reserve = if remaining_after > 0 {
            omitted_groups_notice(remaining_after, frontier.scope_capped).len()
        } else {
            0
        };
        if out.len() + line.len() + reserve > max_bytes {
            break;
        }
        out.push_str(&line);
        shown_groups += 1;
    }
    let omitted = frontier.groups.len().saturating_sub(shown_groups);
    if omitted > 0 {
        let notice = omitted_groups_notice(omitted, frontier.scope_capped);
        if out.len() + notice.len() <= max_bytes {
            out.push_str(&notice);
        } else if shown_groups == 0 {
            return String::new();
        }
    }
    out
}

fn omitted_groups_notice(omitted: usize, scope_capped: bool) -> String {
    if scope_capped {
        "  ... more open frontier groups omitted (budget)\n".to_owned()
    } else {
        let noun = if omitted == 1 { "group" } else { "groups" };
        format!("  ... +{omitted} more open frontier {noun} omitted (budget)\n")
    }
}
