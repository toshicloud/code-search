//! Shared line-numbering, clipping and bounded snippet helpers for `code_search` formatting.

use std::borrow::Cow;

use crate::is_invisible_format_char;

use super::super::trace;
use super::super::{CUT, LINE_BYTES, SNIPPET_BYTES};
use crate::code_search::{SearchHit, WorkspaceCodeSearch};
use crate::pack::provenance::PathRole;
#[cfg(test)]
use crate::pack::provenance::capped_notice;

/// Fit an answer and its truncation notice, preferring complete lines over a partial last line.
/// Returns `true` when `already_truncated` is set or `text` exceeded `max_bytes`.
#[cfg(test)]
pub(super) fn cap_output_bytes(
    text: &mut String,
    max_bytes: usize,
    already_truncated: bool,
) -> bool {
    if text.len() <= max_bytes && !already_truncated {
        return false;
    }
    let trailer = capped_notice(max_bytes);
    if max_bytes <= trailer.len() {
        text.truncate(text.floor_char_boundary(max_bytes));
        return true;
    }
    let prefix_budget = max_bytes.saturating_sub(trailer.len() + 1);
    if text.trim_end_matches('\n').len() > prefix_budget {
        let end = text.floor_char_boundary(prefix_budget);
        let cut = if text.as_bytes().get(end) == Some(&b'\n') {
            end
        } else {
            text[..end].rfind('\n').unwrap_or(end)
        };
        text.truncate(cut);
    }
    text.truncate(text.trim_end_matches('\n').len());
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(&trailer);
    true
}

/// `text` cut after its last whole line that fits in `max` bytes.
pub(crate) fn cut_to_lines(text: &mut String, max: usize) {
    if text.len() <= max {
        return;
    }
    let mut at = max;
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    let at = text[..at].rfind('\n').map_or(at, |newline| newline + 1);
    text.truncate(at);
}

/// A folder `classify_search` rolls hits up by, shown as [`shown_path`] shows a path: the root `.` as `under`.
pub(crate) fn shown_dir(under: &str, dir: &str) -> String {
    match dir {
        "." if !under.is_empty() => format!("{}/", under.trim_end_matches('/')),
        _ => shown_path(under, dir),
    }
}

/// Strips invisible Unicode tag/bidi/zero-width characters from rendered `code_search` text.
/// Zero-allocation fast path (`Cow::Borrowed`) when no invisible format character is present.
pub(crate) fn strip_invisible_unicode(s: &str) -> Cow<'_, str> {
    if s.is_ascii() || !s.chars().any(is_invisible_format_char) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if !is_invisible_format_char(ch) {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

/// Sanitizes an owned output string in place when clean (zero extra copy), else returns the stripped string.
pub(crate) fn sanitize_owned(text: String) -> String {
    match strip_invisible_unicode(&text) {
        Cow::Borrowed(_) => text,
        Cow::Owned(clean) => clean,
    }
}

/// The workspace-relative `path` as an answer shows it: below the folder `under` where it isn't empty. A file's path
/// goes through [`trace::Scope::shown`], which also records it in the block's provenance.
pub(crate) fn shown_path(under: &str, path: &str) -> String {
    let raw = if under.is_empty() {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(format!("{}/{path}", under.trim_end_matches('/')))
    };
    strip_invisible_unicode(raw.as_ref()).into_owned()
}

/// `lines` joined, each cut to [`LINE_BYTES`] and the whole to [`SNIPPET_BYTES`], at character boundaries: how many
/// lines are shown, and the text. The first line is always shown.
pub(crate) fn bounded(lines: &[&str]) -> (usize, String) {
    bounded_to(lines, SNIPPET_BYTES)
}

/// [`bounded`], the whole cut to `max` bytes.
pub(crate) fn bounded_to(lines: &[&str], max: usize) -> (usize, String) {
    let mut body = String::new();
    let mut shown = 0;
    for line in lines {
        let line = clip(line, LINE_BYTES);
        let needed = line.len() + usize::from(shown > 0);
        if shown > 0 && body.len() + needed > max {
            break;
        }
        if shown > 0 {
            body.push('\n');
        }
        body.push_str(&line);
        shown += 1;
    }
    (shown, body)
}

/// `lines` numbered from `start_line`, each prefixed `"{no}: "` and cut to [`LINE_BYTES`], the whole to
/// [`SNIPPET_BYTES`]: how many lines are shown, and the text. The first line is always shown.
pub(crate) fn bounded_numbered(start_line: usize, lines: &[&str]) -> (usize, String) {
    bounded_numbered_to(start_line, lines, SNIPPET_BYTES)
}

/// [`bounded_numbered`], the whole cut to `max` bytes.
pub(crate) fn bounded_numbered_to(
    start_line: usize,
    lines: &[&str],
    max_bytes: usize,
) -> (usize, String) {
    let mut body = String::new();
    let mut shown = 0;
    for (offset, line) in lines.iter().enumerate() {
        let no = start_line + offset;
        let prefix = format!("{no}: ");
        let room = LINE_BYTES.saturating_sub(prefix.len()).max(24);
        let line = format!("{prefix}{}", clip(line, room));
        let needed = line.len() + usize::from(shown > 0);
        if shown > 0 && body.len() + needed > max_bytes {
            break;
        }
        if shown > 0 {
            body.push('\n');
        }
        body.push_str(&line);
        shown += 1;
    }
    (shown, body)
}

/// The 1-based line number a rendered body line carries, accepting `"{no}: ..."` (with optional leading
/// spaces) and `"L{no}: ..."`; `None` where the prefix before `:` is empty or not ASCII digits.
pub(super) fn parse_body_line_no(line: &str) -> Option<usize> {
    let trimmed = line.trim_start();
    let (head, _) = trimmed.split_once(':')?;
    let digits = head.strip_prefix('L').unwrap_or(head);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// `line` where it fits in `max` bytes, else its longest prefix that ends at a character boundary and leaves room
/// for [`CUT`], then [`CUT`]. Invisible Unicode format controls are stripped before byte clipping.
pub(crate) fn clip(line: &str, max: usize) -> Cow<'_, str> {
    let clean = strip_invisible_unicode(line);
    if clean.len() <= max {
        return clean;
    }
    let mut at = max - CUT.len();
    while !clean.is_char_boundary(at) {
        at -= 1;
    }
    Cow::Owned(format!("{}{CUT}", &clean[..at]))
}

/// The compact `Hits:` index for `hits`, each entry `  1. path:start-end [symbols]` at most [`LINE_BYTES`] bytes,
/// ending in a newline.
pub(super) fn format_hits_index(
    search: &WorkspaceCodeSearch,
    hits: &[SearchHit],
    under: &str,
    scope: &trace::Scope<'_>,
) -> String {
    let mut out = String::from("Hits:\n");
    for (index, hit) in hits.iter().enumerate() {
        let start = hit.snippet_start_line.max(1);
        let end = hit.snippet_end_line.max(start);
        let mut line = format!(
            "  {}. {}:{start}-{end}",
            index + 1,
            scope.shown(PathRole::Evidence, under, &hit.path)
        );
        if !hit.matched_symbols.is_empty() {
            let symbols: Vec<String> = hit
                .matched_symbols
                .iter()
                .map(|symbol| trace::display_symbol_name(search, &hit.path, symbol))
                .collect();
            line.push_str(&format!(" [{}]", symbols.join(", ")));
        }
        line.push_str(search.doc_class(&hit.path).tag());
        out.push_str(&clip(&line, LINE_BYTES));
        out.push('\n');
    }
    out
}
