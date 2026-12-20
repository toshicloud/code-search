//! Structured diffs share the trace parser and the requesting session's path restrictions.

use std::collections::HashSet;

use super::trace::{TRACE_MAX_BYTES, impact};
use super::{
    CodeSearchArgs, DiffKind, DiffSource, Scope, WorkspaceCodeSearch, format, is_not_found,
    shown_path,
};

pub(super) fn resolve_diff(
    search: &WorkspaceCodeSearch,
    kind: DiffKind<'_>,
    scope: &Scope<'_>,
) -> Result<String, String> {
    let text = match &scope.diff_source {
        DiffSource::Fetched(text) => text.clone(),
        DiffSource::Unresolved => search
            .git_history
            .as_ref()
            .and_then(|g| g.unified_diff_spec(search.workspace_root(), &kind.to_spec())),
    };
    match text {
        None => Err(match kind {
            DiffKind::Working | DiffKind::Staged => {
                "git diff is unavailable in this workspace (pass a unified diff in query instead)"
                    .to_owned()
            }
            DiffKind::Ref(label) | DiffKind::Range(label) => format!(
                "git diff is unavailable for '{label}' in this workspace (verify the ref/range exists in git, or pass a unified diff in query instead)"
            ),
        }),
        Some(text) if text.trim().is_empty() => Err(format!("No {} changes found.", kind.label())),
        Some(text) => Ok(text),
    }
}

pub(super) fn diff_changed_paths(
    search: &WorkspaceCodeSearch,
    diff_text: &str,
    scope: &Scope<'_>,
) -> Vec<String> {
    changed_files(search, diff_text, scope).0
}

fn changed_files(
    search: &WorkspaceCodeSearch,
    diff_text: &str,
    scope: &Scope<'_>,
) -> (Vec<String>, HashSet<String>) {
    let mut seen = HashSet::new();
    let mut deleted = HashSet::new();
    let mut paths = Vec::new();
    let mut add = |path: String| {
        if scope.allows(search, &path) && seen.insert(path.clone()) {
            paths.push(path);
        }
    };
    // Preserve the order of git records, even when a record contains only file headers.
    for record in diff_text.split("\ndiff --git ") {
        if record.lines().any(|line| line.starts_with("@@ ")) {
            for file in impact::parse_unified_diff_to_file_diffs(search, record, scope) {
                if file.after.is_none() {
                    deleted.insert(file.path.clone());
                }
                add(file.path);
            }
        } else {
            for line in record.lines() {
                let path = if let Some(header) = line.strip_prefix("+++ ") {
                    impact::diff_path(search, header, "b/")
                } else if let Some(header) = line.strip_prefix("--- ") {
                    impact::diff_path(search, header, "a/")
                } else if let Some(header) = line
                    .strip_prefix("rename from ")
                    .or_else(|| line.strip_prefix("rename to "))
                {
                    // A pure git rename has no ---/+++ pair and no a/ or b/ markers.
                    impact::diff_path(search, header, "")
                } else {
                    None
                };
                if let Some(path) = path {
                    add(path);
                }
            }
        }
    }
    (paths, deleted)
}

/// Only current-side headers are refresh targets. The full hunk parser also
/// confirms overlays through the backend, which ranking under the lock must not do.
pub(super) fn refresh_candidate_paths(
    search: &WorkspaceCodeSearch,
    kind: DiffKind<'_>,
    scope: &Scope<'_>,
) -> Vec<String> {
    let Ok(text) = resolve_diff(search, kind, scope) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    for record in text.split("\ndiff --git ") {
        let has_hunks = record.lines().any(|line| line.starts_with("@@ "));
        let mut lines = record.lines().peekable();
        let mut old_header = false;
        while let Some(line) = lines.next() {
            // Inside a hunk even a ---/+++ pair can be file content. Only a
            // real header pair can be followed by an unprefixed hunk marker.
            let path = if old_header
                && (!has_hunks || lines.peek().is_some_and(|next| next.starts_with("@@ ")))
            {
                line.strip_prefix("+++ ")
                    .and_then(|header| impact::diff_path(search, header, "b/"))
            } else if !has_hunks {
                line.strip_prefix("rename to ")
                    .and_then(|header| impact::diff_path(search, header, ""))
            } else {
                None
            };
            old_header = line.starts_with("--- ");
            if let Some(path) = path
                && search.has_file(&path)
                && scope.allows(search, &path)
                && seen.insert(path.clone())
            {
                paths.push(path);
            }
        }
    }
    paths
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn format_structured_diff(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    kind: DiffKind<'_>,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    format_structured_diff_outcome(search, args, kind, under, scope).0
}

pub(crate) fn format_structured_diff_outcome(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    kind: DiffKind<'_>,
    under: &str,
    scope: &Scope<'_>,
) -> (String, bool) {
    let text = match resolve_diff(search, kind, scope) {
        Ok(text) => text,
        Err(msg) => return (format::sanitize_owned(msg), false),
    };
    let (mut confirmed, deleted) = changed_files(search, &text, scope);
    scope.confirm(search, confirmed.iter().map(String::as_str));
    let root = search.workspace_root().trim_end_matches('/');
    let mut not_in_worktree = HashSet::new();
    confirmed.retain(|path| {
        if !scope.allows(search, path) {
            return false;
        }
        if scope.read_back_ok(path) {
            return true;
        }
        let deletion = deleted.contains(path);
        if !deletion && !matches!(kind, DiffKind::Range(_)) {
            return false;
        }
        let missing = scope
            .fs
            .read(&format!("{root}/{path}"))
            .is_err_and(|e| is_not_found(&e));
        if missing && !deletion {
            not_in_worktree.insert(path.clone());
        }
        missing
    });
    let label = kind.label();
    let no_changes = || format!("No in-scope {label} changes found.");
    let total = confirmed.len();
    if total == 0 {
        return (no_changes(), false);
    }

    let removed = if impact::looks_like_unified_diff(&text) {
        impact::format_removed_symbols(search, &text, under, scope)
    } else {
        String::new()
    };
    let limit = args.display_limit();
    let mut out = format!("diff ({label}): {total} changed file(s)\n");
    if total > limit {
        out.push_str(&format!("{} file(s) omitted by limit\n", total - limit));
    }
    let header_len = out.len();
    out.push_str(&removed);
    for path in confirmed.iter().take(limit) {
        if let Some(section) = impact::format_file_impact(search, path, under, scope) {
            if out.len() > header_len {
                out.push('\n');
            }
            out.push_str(&section);
        } else if not_in_worktree.contains(path) {
            out.push_str(&format!(
                "{} (not in current worktree)\n",
                shown_path(under, path)
            ));
        }
    }
    if out.len() == header_len {
        return (no_changes(), false);
    }
    let mut truncated = false;
    if out.len() > TRACE_MAX_BYTES {
        let trailer = format!("... (truncated at {TRACE_MAX_BYTES} bytes)\n");
        let room = TRACE_MAX_BYTES - trailer.len();
        let end = out.as_bytes()[..room]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
        out.truncate(end);
        out.push_str(&trailer);
        truncated = true;
    }
    (format::sanitize_owned(out), truncated)
}
