//! Bounded structural outlines, only for files confirmed through the requesting session.

use std::collections::HashSet;
use std::fmt::Write;

use super::{
    CodeSearchArgs, LINE_BYTES, SEARCH_CANDIDATES, Scope, WorkspaceCodeSearch, below_prefix, diff,
    format,
};
use crate::code_search::{SymbolDef, SymbolKind};
use crate::pack::provenance::{Answer, PathRole};

#[path = "code_search_enoent.rs"]
pub(super) mod enoent;

pub(crate) const SKELETON_MAX_BYTES: usize = 10_000;
const MAX_CONFIRM: usize = 128;

fn indexed_candidates<'a>(
    search: &WorkspaceCodeSearch,
    query: &str,
    under: &str,
    scope: &'a Scope<'_>,
) -> Vec<&'a str> {
    let admitted = scope.admitted_paths(search);
    if query.is_empty() {
        admitted.iter().map(String::as_str).collect()
    } else {
        select_paths(admitted, query, under)
    }
}

pub(super) fn refresh_candidate_paths(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    scope: &Scope<'_>,
) -> Vec<String> {
    let query = args.query.trim();
    let under = scope.prefix.unwrap_or_default();
    if let Ok(Some(kind)) = args.diff_kind() {
        let tokens = query_paths(query, under);
        return diff::refresh_candidate_paths(search, kind, scope)
            .into_iter()
            .filter(|path| query.is_empty() || tokens.iter().any(|token| token.matches(path)))
            .take(SEARCH_CANDIDATES)
            .collect();
    }
    indexed_candidates(search, query, under, scope)
        .into_iter()
        .take(SEARCH_CANDIDATES)
        .map(str::to_owned)
        .collect()
}

pub(crate) fn skeleton(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    under: &str,
    scope: &Scope<'_>,
) -> Answer {
    let query = args.query.trim();
    let changed;
    let mut candidates: Vec<&str> = if let Ok(Some(kind)) = args.diff_kind() {
        let text = match diff::resolve_diff(search, kind, scope) {
            Ok(text) => text,
            Err(msg) => return Answer::plain(msg),
        };
        changed = diff::diff_changed_paths(search, &text, scope);
        if changed.is_empty() {
            return Answer::plain(format!("No in-scope {} changed files found.", kind.label()));
        }
        // A query narrows the diff without reordering it.
        let tokens = query_paths(query, under);
        changed
            .iter()
            .map(String::as_str)
            .filter(|path| query.is_empty() || tokens.iter().any(|token| token.matches(path)))
            .collect()
    } else {
        indexed_candidates(search, query, under, scope)
    };

    let limit = args.display_limit();
    // Keep the display batch in the answer cache. Check additional candidates in
    // a bounded scratch cache so only readable files can contribute to the count.
    candidates.truncate(MAX_CONFIRM);
    let (first, rest) = candidates.split_at(limit.min(candidates.len()));
    scope.confirm(search, first.iter().copied());
    let extra = Scope::new(scope.prefix, scope.gone, scope.policy, scope.fs).with_glob(scope.glob);
    let known = scope.read_back.borrow();
    extra.confirm(
        search,
        rest.iter()
            .copied()
            .filter(|path| !known.contains_key(*path)),
    );
    candidates.retain(|path| {
        scope.allows(search, path) && (scope.read_back_ok(path) || extra.read_back_ok(path))
    });
    let omitted = candidates.len().saturating_sub(limit);
    candidates.truncate(limit);
    if candidates.is_empty() {
        let (text, provenance) =
            scope.capture(|| enoent::skeleton_no_match(search, args, under, scope));
        return Answer::of(text, provenance);
    }

    let mut out = Answer::default();
    let note = if omitted > 0 {
        format!("... ({omitted} more files omitted by limit)\n")
    } else {
        String::new()
    };
    let budget = SKELETON_MAX_BYTES - note.len();
    for path in candidates {
        let room = budget.saturating_sub(out.len());
        let (file, provenance) = scope.capture(|| render_file(search, under, path, scope, room));
        out.push(file, provenance);
        if out.len() > budget {
            let trailer = format!("... (truncated at {SKELETON_MAX_BYTES} bytes)\n");
            out.cut_to_lines(budget - trailer.len());
            out.push_str(&trailer);
            break;
        }
    }
    out.push_str(&note);
    out
}

struct QueryPath {
    raw: String,
    under: Option<String>,
}

impl QueryPath {
    fn matches(&self, path: &str) -> bool {
        below_prefix(path, &self.raw)
            || self.under.as_deref().is_some_and(|p| below_prefix(path, p))
    }
}

fn query_paths(query: &str, under: &str) -> Vec<QueryPath> {
    let under = under.trim_end_matches('/');
    query
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter_map(|token| {
            let normalized = token.replace('\\', "/");
            let raw = normalized.trim_start_matches("./").trim_end_matches('/');
            (!raw.is_empty()).then(|| QueryPath {
                raw: raw.to_owned(),
                under: (!under.is_empty()).then(|| format!("{under}/{raw}")),
            })
        })
        .collect()
}

/// Exact files take precedence over directories. Resolve only against the sorted,
/// admitted paths, keeping the first occurrence across overlapping selections.
fn select_paths<'a>(admitted: &'a [String], query: &str, under: &str) -> Vec<&'a str> {
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    let exact = |name: &str| {
        admitted
            .binary_search_by(|p| p.as_str().cmp(name))
            .ok()
            .map(|i| &admitted[i])
    };
    for token in query_paths(query, under) {
        if let Some(path) = exact(&token.raw).or_else(|| token.under.as_deref().and_then(exact)) {
            if seen.insert(path) {
                paths.push(path.as_str());
            }
        } else {
            for path in admitted {
                if token.matches(path) && seen.insert(path) {
                    paths.push(path.as_str());
                }
            }
        }
    }
    paths
}

fn symbol_signature(path: &str, sym: &SymbolDef, lines: &[&str]) -> Option<String> {
    let start = sym.start_line.saturating_sub(1);
    let first = lines
        .get(start)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())?;
    let ext = path.rsplit('.').next().unwrap_or_default();
    let stacked = ext.eq_ignore_ascii_case("wgsl") && first.starts_with('@');
    let rpc = ext.eq_ignore_ascii_case("proto")
        && sym.kind == SymbolKind::Rpc
        && !first.contains([';', '{']);
    if sym.start_line >= sym.end_line || !(stacked || rpc) {
        return Some(first.to_owned());
    }
    let mut parts = Vec::new();
    for line in lines[start..sym.end_line.min(lines.len())]
        .iter()
        .map(|s| s.trim())
        .take_while(|s| !s.is_empty())
        .take(if stacked { 6 } else { 4 })
    {
        if let Some(end) = line.find(['{', ';']) {
            parts.push(&line[..=end]);
            break;
        }
        parts.push(line);
        if stacked
            && (!line.starts_with('@')
                || line.split_whitespace().any(|word| {
                    matches!(
                        word,
                        "fn" | "struct" | "alias" | "const" | "override" | "var"
                    ) || word.starts_with("var<")
                }))
        {
            break;
        }
    }
    Some(
        parts
            .iter()
            .flat_map(|line| line.split_whitespace())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// The outline of `path`, given up once past `budget` bytes for the caller to cut.
fn render_file(
    search: &WorkspaceCodeSearch,
    under: &str,
    path: &str,
    scope: &Scope<'_>,
    budget: usize,
) -> String {
    let mut out = String::new();
    let content = search.file_content(path);
    let lines: Vec<_> = content.as_deref().unwrap_or_default().lines().collect();
    let shown = scope.shown(PathRole::Primary, under, path);
    let mut symbols = search.symbols_in(path).into_owned();
    if symbols.is_empty() {
        let _ = writeln!(out, "{shown} ({} lines, no indexed symbols)", lines.len());
        return out;
    }
    let _ = writeln!(out, "{shown} ({} lines)", lines.len());
    symbols.sort_unstable_by(|a, b| {
        (a.start_line, a.end_line, &a.name).cmp(&(b.start_line, b.end_line, &b.name))
    });
    for sym in symbols {
        if out.len() > budget {
            break;
        }
        let mut line = format!("  L{}", sym.start_line);
        if sym.start_line != sym.end_line {
            let _ = write!(line, "-{}", sym.end_line);
        }
        let _ = write!(line, " {} {}", kind_label(sym.kind), sym.name);
        if let Some(sig) = symbol_signature(path, &sym, &lines) {
            line.push_str(": ");
            line.push_str(&sig);
        }
        let _ = writeln!(out, "{}", format::clip(&line, LINE_BYTES));
    }
    out
}

fn kind_label(kind: SymbolKind) -> &'static str {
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
