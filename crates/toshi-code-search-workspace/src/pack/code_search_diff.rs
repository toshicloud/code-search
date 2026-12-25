//! Structured diffs share the trace parser and the requesting session's path restrictions.

use std::collections::HashSet;

use super::format::view_budget;
use super::trace::{TRACE_MAX_BYTES, impact};
use super::{CodeSearchArgs, DiffKind, DiffSource, Scope, WorkspaceCodeSearch, is_not_found, lock};
use crate::pack::provenance::{Answer, PathRole, capped_notice};

pub(super) fn resolve_diff(
    search: &WorkspaceCodeSearch,
    kind: DiffKind<'_>,
    scope: &Scope<'_>,
) -> Result<String, String> {
    let text = match &scope.diff_source {
        DiffSource::Fetched(text) => text.clone(),
        DiffSource::Unresolved => search.git_history.as_ref().and_then(|g| {
            let root = search.workspace_root();
            g.unified_diff_readable(root, &kind.to_spec(), &|rel| {
                lock::history_path_readable(root, rel, scope.policy)
            })
        }),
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

pub(crate) fn structured_diff(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    kind: DiffKind<'_>,
    under: &str,
    scope: &Scope<'_>,
) -> Answer {
    let text = match resolve_diff(search, kind, scope) {
        Ok(text) => text,
        Err(msg) => return Answer::plain(msg),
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
        return Answer::plain(no_changes());
    }

    let removed = if impact::looks_like_unified_diff(&text) {
        impact::removed_symbols(search, &text, under, scope)
    } else {
        Answer::default()
    };
    let limit = args.display_limit();
    let mut header = format!("diff ({label}): {total} changed file(s)\n");
    if total > limit {
        header.push_str(&format!("{} file(s) omitted by limit\n", total - limit));
    }
    let omitted = |files: usize| format!("{files} file(s) omitted by budget\n");
    // An answer cut to its own cap says so here, and how many files that cost; one cut to the caller's ends with the one
    // notice every such answer does, where that cap is enforced.
    let own_cap = args.max_bytes.is_none_or(|max| max >= TRACE_MAX_BYTES);
    let notice = format!("... (truncated at {TRACE_MAX_BYTES} bytes)\n");
    let notice_len = args
        .max_bytes
        .map_or(notice.len(), |max| capped_notice(max).len() + 1);
    // The caller's cap holds from the start: were the body to pass it, the last files would be dropped to meet it. Room
    // to say that something was left out is kept until all of it is known to fit.
    let whole = view_budget(args).saturating_sub(header.len());
    let omitted_len = if own_cap { omitted(total).len() } else { 0 };
    let cut = whole.saturating_sub(omitted_len + notice_len);
    let mut body = removed;
    body.cut_to_lines(cut);
    let mut dropped = 0;
    // Which block shows each file, and what is verified by it.
    let mut shown = Vec::new();
    for (at, path) in confirmed.iter().take(limit).enumerate() {
        let lead = if body.is_empty() { "" } else { "\n" };
        let mut verified = None;
        let section = if let Some(impact) = impact::file_impact_of(search, path, under, scope) {
            let mut section = Answer::plain(lead);
            section.append(impact.answer);
            verified = Some((impact.rel, impact.related_tests));
            section
        } else if not_in_worktree.contains(path) {
            let (line, provenance) = scope.capture(|| {
                let shown = scope.shown(PathRole::Primary, under, path);
                format!("{shown} (not in current worktree)\n")
            });
            Answer::of(line, provenance)
        } else {
            continue;
        };
        // A file's section is shown whole or not at all, but the first is cut at a line's end over showing no file.
        let last = at + 1 == total.min(limit);
        let room = if last && !body.truncated && !section.truncated {
            whole
        } else {
            cut
        };
        let shows_a_file = body
            .blocks
            .iter()
            .any(|block| !block.provenance.primary.is_empty());
        let fits = !shows_a_file || body.len() + section.len() <= room;
        if !fits || !body.try_append(section) {
            dropped = total.min(limit) - at;
            body.truncated = true;
            break;
        }
        shown.extend(verified.map(|file| (body.blocks.len() - 1, file)));
    }
    // What verifies a file takes only the room the changed files themselves leave, so it never costs one its place.
    let room = if body.truncated || body.len() > whole {
        cut
    } else {
        whole
    };
    let changed = impact::changed_symbols(search, &text, scope);
    for (block, (rel, related_tests)) in shown {
        let changed = changed.get(&rel).map(Vec::as_slice);
        for (lines, provenance) in
            impact::verify_file(search, &rel, &related_tests, changed, under, scope)
        {
            if body.len() + lines.len() <= room && body.has_path_room(&provenance) {
                body.blocks[block].text.push_str(&lines);
                body.blocks[block].provenance.absorb(provenance);
            }
        }
    }
    if body.is_empty() {
        return Answer::plain(no_changes());
    }
    body.cut_to_lines(room);
    let mut out = Answer::plain(header);
    if dropped > 0 && own_cap {
        out.push_str(&omitted(dropped));
    }
    out.append(body);
    if out.truncated && args.max_bytes.is_none() {
        out.push_str(&notice);
    }
    out
}
