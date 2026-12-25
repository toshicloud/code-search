//! Disambiguation blocks for `code_search` `mode: "search"` and `mode: "trace"`: upfront namesake signature
//! tables, a `>5` directory rollup with a concrete `glob=` hint, and the trace namesake overflow note.

use std::collections::HashSet;

use super::super::trace::Scope;
use super::{CodeSearchArgs, LINE_BYTES, clip, shown_dir};
use crate::code_search::{
    ConfidenceTier, DirGroupCount, SearchHit, ShapedSearch, SymbolDef, SymbolKind, SymbolLocation,
    WorkspaceCodeSearch,
};
use crate::pack::provenance::PathRole;

const MAX_SIG_BYTES: usize = 100;
const MAX_CLUSTER_HITS: usize = 5;

/// Whether `query` names a single code identifier, bare generic identifiers (`parse`, `Config`) included.
fn is_single_ident_query(query: &str) -> bool {
    if ShapedSearch::is_single_code_ident_query(query) {
        return true;
    }
    let trimmed = query.trim();
    let ident = trimmed.strip_suffix("()").unwrap_or(trimmed);
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn short_kind(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Function => "fn",
        SymbolKind::Struct => "struct",
        SymbolKind::Enum => "enum",
        SymbolKind::Trait => "trait",
        SymbolKind::Impl => "impl",
        SymbolKind::Type => "type",
        SymbolKind::Const => "const",
        SymbolKind::Module => "mod",
        SymbolKind::Class => "class",
        SymbolKind::Interface => "interface",
        SymbolKind::Message => "message",
        SymbolKind::Service => "service",
        SymbolKind::Rpc => "rpc",
        SymbolKind::Variant => "variant",
    }
}

fn sanitize_hint(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .collect()
}

/// The concrete narrowing hint for a directory bucket and test-file preference. When the hits include tests
/// and the query did not ask for tests, the hint excludes test paths.
pub(super) fn format_glob_hint(
    top_dir: Option<&str>,
    has_tests: bool,
    wants_tests: bool,
) -> String {
    let top = top_dir
        .map(|d| d.trim_end_matches('/'))
        .map(sanitize_hint)
        .filter(|d| !d.is_empty() && d != ".");
    match top {
        Some(clean) if has_tests && !wants_tests => {
            format!("glob=[\"{clean}/**\", \"!**/*test*\"]")
        }
        Some(clean) => format!("glob=\"{clean}/**\""),
        None if has_tests && !wants_tests => "glob=\"!**/*test*\"".to_string(),
        None => "glob or path_prefix".to_string(),
    }
}

/// The trimmed first line of the definition at `path`:`start_line`, clipped to `MAX_SIG_BYTES`, or empty
/// when the path is not allowed, does not read back as indexed, or the line is blank.
pub(super) fn trimmed_signature(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    path: &str,
    start_line: usize,
) -> String {
    if start_line == 0 || !(scope.allows(search, path) && scope.read_back_ok(path)) {
        return String::new();
    }
    let Some(content) = search.file_content(path) else {
        return String::new();
    };
    let Some(line) = content.lines().nth(start_line - 1) else {
        return String::new();
    };
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    clip(trimmed, MAX_SIG_BYTES).to_string()
}

fn container_of(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    path: &str,
    sym: &SymbolDef,
) -> Option<String> {
    search
        .find_defs(&sym.name, |rel| rel == path && scope.allows(search, rel))
        .into_iter()
        .find(|loc| loc.def.start_line == sym.start_line && loc.def.kind == sym.kind)
        .and_then(|loc| loc.container)
}

fn comparable_line(defs: &[SymbolLocation], under: &str, scope: &Scope<'_>) -> String {
    let parts = defs
        .iter()
        .take(MAX_CLUSTER_HITS)
        .map(|loc| {
            let path = scope.shown(PathRole::Evidence, under, &loc.path);
            let kind = short_kind(loc.def.kind);
            match &loc.container {
                Some(container) => format!("{path} [{kind} {container}]"),
                None => format!("{path} [{kind}]"),
            }
        })
        .collect::<Vec<_>>()
        .join(" vs ");
    format!(
        "{} comparable defs: {parts} — narrow with path_prefix or mode=\"trace\"",
        defs.len().min(MAX_CLUSTER_HITS)
    )
}

fn confirmed_namesake_defs(
    search: &WorkspaceCodeSearch,
    query: &str,
    scope: &Scope<'_>,
    wants_tests: bool,
    same_file_only: bool,
) -> Vec<SymbolLocation> {
    let mut defs = search.find_defs(query, |rel| scope.allows(search, rel));
    if defs.is_empty() {
        return Vec::new();
    }
    let name = defs[0].def.name.clone();
    defs.retain(|loc| loc.def.name == name);
    if !wants_tests && defs.iter().any(|loc| !loc.is_test) {
        defs.retain(|loc| !loc.is_test);
    }
    let mut seen = HashSet::new();
    defs.retain(|loc| seen.insert((loc.path.clone(), loc.def.start_line, loc.def.name.clone())));
    if defs.len() < 2 {
        return Vec::new();
    }
    let first_path = defs[0].path.as_str();
    if same_file_only && defs.iter().any(|loc| loc.path != first_path) {
        return Vec::new();
    }
    scope.confirm(search, defs.iter().map(|loc| loc.path.as_str()));
    defs.retain(|loc| scope.allows(search, &loc.path) && scope.read_back_ok(&loc.path));
    defs
}

fn namesake_rows(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    defs: &[SymbolLocation],
    under: &str,
) -> Vec<String> {
    defs.iter()
        .take(MAX_CLUSTER_HITS)
        .enumerate()
        .map(|(idx, loc)| {
            let sym = &loc.def;
            let qual = match &loc.container {
                Some(container) => format!("{container}::{}", sym.name),
                None => sym.name.clone(),
            };
            let shown = scope.shown(PathRole::Evidence, under, &loc.path);
            let at = format!("{shown}:{}", sym.start_line);
            let sig = trimmed_signature(search, scope, &loc.path, sym.start_line);
            let line = if sig.is_empty() {
                format!("  {}. {qual}  {at}", idx + 1)
            } else {
                format!("  {}. {qual}  {at}  {sig}", idx + 1)
            };
            clip(&line, LINE_BYTES).to_string()
        })
        .collect()
}

fn hit_rows(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    hits: &[SearchHit],
    under: &str,
) -> Vec<String> {
    let candidates: Vec<(&SearchHit, &SymbolDef)> = hits
        .iter()
        .filter_map(|hit| Some((hit, hit.matched_symbols.first()?)))
        .collect();
    let capped: Vec<(&SearchHit, &SymbolDef)> =
        candidates.into_iter().take(MAX_CLUSTER_HITS * 2).collect();
    scope.confirm(search, capped.iter().map(|(hit, _)| hit.path.as_str()));
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    for (hit, sym) in capped {
        if rows.len() >= MAX_CLUSTER_HITS {
            break;
        }
        if !(scope.allows(search, &hit.path) && scope.read_back_ok(&hit.path)) {
            continue;
        }
        if !seen.insert((hit.path.clone(), sym.start_line, sym.name.clone())) {
            continue;
        }
        let qual = match container_of(search, scope, &hit.path, sym) {
            Some(container) => format!("{container}::{}", sym.name),
            None => sym.name.clone(),
        };
        let shown = scope.shown(PathRole::Evidence, under, &hit.path);
        let at = format!("{shown}:{}", sym.start_line);
        let sig = trimmed_signature(search, scope, &hit.path, sym.start_line);
        let line = if sig.is_empty() {
            format!("  {}. {qual}  {at}", rows.len() + 1)
        } else {
            format!("  {}. {qual}  {at}  {sig}", rows.len() + 1)
        };
        rows.push(clip(&line, LINE_BYTES).to_string());
    }
    rows
}

/// Build the upfront namesake table for `mode: "trace"`: rows use `:`<start_line>` (not a range) so
/// trace hit headers stay unambiguous.
fn render_namesake_table(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    name: &str,
    display_total: usize,
    rows: &[(&str, &SymbolDef, Option<String>)],
    under: &str,
) -> String {
    let header = format!(
        "{display_total} definitions of {name} (narrow with Container::name, file::name, or glob):"
    );
    let mut lines = vec![clip(&header, LINE_BYTES).to_string()];
    for (idx, (path, sym, container)) in rows.iter().take(MAX_CLUSTER_HITS).enumerate() {
        let kind = short_kind(sym.kind);
        let label = match container {
            Some(container) => format!("{kind} {container}"),
            None => kind.to_string(),
        };
        let sig = trimmed_signature(search, scope, path, sym.start_line);
        let shown = scope.shown(PathRole::Evidence, under, path);
        let at = format!("{shown}:{}", sym.start_line);
        let line = if sig.is_empty() {
            format!("  {}. {at} [{label}]", idx + 1)
        } else {
            format!("  {}. {at} [{label}] {sig}", idx + 1)
        };
        lines.push(clip(&line, LINE_BYTES).to_string());
    }
    lines.join("\n")
}

/// The upfront namesake table for `mode: "trace"`: confirmed single-symbol definitions where the query
/// named namesakes (even when `limit` truncates `hits` to one), else the hits-based fallback.
pub(crate) fn format_namesake_table(
    search: &WorkspaceCodeSearch,
    hits: &[SearchHit],
    confirmed: &[SymbolLocation],
    total_defs: usize,
    under: &str,
    scope: &Scope<'_>,
) -> Option<String> {
    if confirmed.len() >= 2 {
        let name = confirmed[0].def.name.as_str();
        if confirmed.iter().any(|loc| loc.def.name != name) {
            return None;
        }
        let rows: Vec<(&str, &SymbolDef, Option<String>)> = confirmed
            .iter()
            .map(|loc| (loc.path.as_str(), &loc.def, loc.container.clone()))
            .collect();
        return Some(render_namesake_table(
            search,
            scope,
            name,
            confirmed.len(),
            &rows,
            under,
        ));
    }
    if hits.len() < 2 {
        return None;
    }
    let mut pairs: Vec<(&SearchHit, &SymbolDef)> = Vec::new();
    let mut name: Option<&str> = None;
    for hit in hits {
        let sym = hit.matched_symbols.first()?;
        match name {
            Some(expected) if sym.name != expected => return None,
            Some(_) => {}
            None => name = Some(sym.name.as_str()),
        }
        pairs.push((hit, sym));
    }
    let name = name?;
    scope.confirm(search, pairs.iter().map(|(hit, _)| hit.path.as_str()));
    let rows: Vec<(&str, &SymbolDef, Option<String>)> = pairs
        .into_iter()
        .filter(|(hit, _)| scope.allows(search, &hit.path) && scope.read_back_ok(&hit.path))
        .take(MAX_CLUSTER_HITS)
        .map(|(hit, sym)| {
            (
                hit.path.as_str(),
                sym,
                container_of(search, scope, &hit.path, sym),
            )
        })
        .collect();
    if rows.len() < 2 {
        return None;
    }
    let display_total = total_defs.max(rows.len());
    Some(render_namesake_table(
        search,
        scope,
        name,
        display_total,
        &rows,
        under,
    ))
}

/// The inputs for the one-line overflow rollup of a namesake trace answer.
pub(crate) struct TraceOverflow<'a> {
    pub name: &'a str,
    pub total_defs: usize,
    pub shown_defs: usize,
    pub overflow_dirs: &'a [DirGroupCount],
    pub overflow_top_dir: Option<&'a str>,
    pub has_tests: bool,
    pub wants_tests: bool,
    pub under: &'a str,
}

/// The one-line overflow rollup for namesake trace answers when definitions past the trace limit were dropped.
pub(crate) fn format_trace_overflow_rollup(overflow: TraceOverflow<'_>) -> Option<String> {
    if overflow.total_defs <= overflow.shown_defs {
        return None;
    }
    let dropped = overflow.total_defs - overflow.shown_defs;
    let groups = overflow
        .overflow_dirs
        .iter()
        .map(|group| {
            format!(
                "{} ({})",
                shown_dir(overflow.under, &group.dir),
                group.count
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let hint = format_glob_hint(
        overflow.overflow_top_dir,
        overflow.has_tests,
        overflow.wants_tests,
    );
    let name = overflow.name;
    let line = if groups.is_empty() {
        format!("... +{dropped} more definitions of {name}; narrow with {hint}")
    } else {
        format!("... +{dropped} more definitions of {name} across {groups}; narrow with {hint}")
    };
    Some(clip(&line, LINE_BYTES).to_string())
}

/// The search-mode disambiguation block: a one-line discriminator (or comparable-defs line) followed by
/// indented namesake definition rows with trimmed signatures. Never includes score markers.
pub(super) fn format_search_disambig(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    shaped: &ShapedSearch,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> Option<String> {
    let wants_tests = SearchHit::query_wants_tests(&args.query);
    let ambiguous = shaped.tier == ConfidenceTier::AmbiguousCluster;
    let ident_query = is_single_ident_query(&args.query);
    let bare_ident = ident_query && !ShapedSearch::is_single_code_ident_query(&args.query);
    let mut namesake = if ident_query {
        confirmed_namesake_defs(search, &args.query, scope, wants_tests, bare_ident)
    } else {
        Vec::new()
    };
    if namesake.len() < 2 || namesake.len() > MAX_CLUSTER_HITS {
        namesake.clear();
    }
    if !ambiguous && namesake.is_empty() {
        return None;
    }
    if ambiguous && namesake.is_empty() && shaped.shown_hits < 2 {
        return None;
    }
    let lookup_container = |path: &str, sym: &SymbolDef| container_of(search, scope, path, sym);
    let discriminator = shaped
        .format_few_discriminator(
            hits,
            &args.query,
            |path| scope.shown(PathRole::Evidence, under, path),
            lookup_container,
        )
        .map(|line| clip(&line, LINE_BYTES).to_string());
    let line1 = if let Some(line) = discriminator {
        line
    } else if !namesake.is_empty() {
        clip(&comparable_line(&namesake, under, scope), LINE_BYTES).to_string()
    } else {
        return None;
    };
    let rows = if !namesake.is_empty() {
        namesake_rows(search, scope, &namesake, under)
    } else {
        hit_rows(search, scope, hits, under)
    };
    let mut lines = vec![line1];
    lines.extend(rows);
    Some(lines.join("\n"))
}

/// The search-mode broad-result hint when more than `MAX_CLUSTER_HITS` hits matched: directory group counts,
/// a dropped count when some hits are hidden, and a concrete `glob=` narrowing hint.
pub(super) fn format_broad_glob_hint(
    shaped: &ShapedSearch,
    total: usize,
    shown: usize,
    has_tests: bool,
    wants_tests: bool,
    under: &str,
    retry_dir: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    if total <= MAX_CLUSTER_HITS {
        return None;
    }
    let hidden = total.saturating_sub(shown);
    let groups = shaped
        .all_dir_groups
        .iter()
        .map(|group| format!("{} ({})", shown_dir(under, &group.dir), group.count))
        .collect::<Vec<_>>()
        .join(", ");
    let top_dir = shaped
        .all_dir_groups
        .iter()
        .find_map(|group| retry_dir(&group.dir));
    let hint = format_glob_hint(top_dir.as_deref(), has_tests, wants_tests);
    let line = if hidden > 0 {
        if groups.is_empty() {
            format!("dirs ({total} total, {hidden} dropped); narrow with {hint}")
        } else {
            format!("dirs ({total} total, {hidden} dropped): {groups}; narrow with {hint}")
        }
    } else if groups.is_empty() {
        format!("{total} matches; narrow with {hint}")
    } else {
        format!("{total} matches across {groups}; narrow with {hint}")
    };
    Some(clip(&line, LINE_BYTES).to_string())
}

#[cfg(test)]
#[path = "code_search_disambig_tests.rs"]
mod tests;
