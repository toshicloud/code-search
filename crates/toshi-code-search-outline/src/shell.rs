//! Zero-dependency structural outline extractor for Shell scripts (`.sh`/`.bash`/`.zsh`).

use super::{ExtractedOutline, collapse_truncate, make_item};

const SHELL_KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "case", "esac",
    "in", "select", "time", "coproc", "function",
];

pub(super) fn extract_shell(content: &str) -> ExtractedOutline {
    let mut out = ExtractedOutline::new();
    let mut heredoc: Option<(&str, bool)> = None;
    let mut arith_stack: Vec<usize> = Vec::new();
    let mut brace_depth: usize = 0;
    let mut open_fn: Option<usize> = None;
    let mut awaiting_fn_brace = false;
    let mut total_lines: usize = 0;

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        total_lines = line_no;
        if let Some((delim, strip_tabs)) = heredoc {
            let candidate = if strip_tabs {
                raw.trim_start_matches('\t')
            } else {
                raw
            };
            if candidate.trim_end_matches('\r') == delim {
                heredoc = None;
            }
            continue;
        }
        let trimmed = raw.trim();
        let is_top_level = brace_depth == 0 && !awaiting_fn_brace;

        if awaiting_fn_brace {
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                awaiting_fn_brace = false;
            }
        } else if is_top_level && !trimmed.is_empty() {
            if let Some(sig) = parse_shell_function(trimmed) {
                if out.record() {
                    out.roots.push(make_item(sig, line_no, line_no));
                    open_fn = Some(out.roots.len() - 1);
                }
                if !trimmed.contains('{') {
                    awaiting_fn_brace = true;
                }
            } else if !raw.starts_with([' ', '\t'])
                && !record_shell_exports(trimmed, line_no, &mut out)
                && let Some(title) = parse_shell_section(trimmed)
                && out.record()
            {
                out.roots.push(make_item(format!("# {title}"), line_no, line_no));
            }
        }

        let (opens, closes) = count_shell_braces(raw);
        let had_open = brace_depth > 0 || opens > 0;
        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
        if had_open && brace_depth == 0 {
            if let Some(fn_idx) = open_fn.take() {
                out.roots[fn_idx].end_line = line_no.max(out.roots[fn_idx].start_line);
            }
            awaiting_fn_brace = false;
        }
        if heredoc.is_none() {
            heredoc = detect_shell_heredoc(raw, &mut arith_stack);
        }
    }

    if let Some(fn_idx) = open_fn {
        let last = total_lines.max(1);
        out.roots[fn_idx].end_line = last.max(out.roots[fn_idx].start_line);
    }
    out
}

fn parse_shell_function(trimmed: &str) -> Option<String> {
    if let Some(after) = trimmed.strip_prefix("function ") {
        let after = after.trim_start();
        let name_end = after
            .find(|c: char| !is_shell_fn_char(c))
            .unwrap_or(after.len());
        let name = &after[..name_end];
        if !is_valid_shell_fn_name(name) {
            return None;
        }
        let rest = after[name_end..].trim_start();
        if rest.is_empty() || rest.starts_with("()") || rest.starts_with('{') || rest.starts_with('(') {
            return Some(format!("function {}()", super::capped(name, 108)));
        }
        return None;
    }
    let open_paren = trimmed.find('(')?;
    let name = trimmed[..open_paren].trim();
    if !is_valid_shell_fn_name(name) {
        return None;
    }
    let after_open = trimmed[open_paren + 1..].trim_start();
    let after_close = after_open.strip_prefix(')')?.trim_start();
    if after_close.is_empty() || after_close.starts_with('{') || after_close.starts_with('#') {
        return Some(format!("{}()", super::capped(name, 118)));
    }
    None
}

fn is_shell_fn_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.')
}

fn is_valid_shell_fn_name(name: &str) -> bool {
    let Some(first) = name.chars().next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && name.chars().all(is_shell_fn_char)
        && !SHELL_KEYWORDS.contains(&name)
}

/// Stream exported variable names directly into `out`, allocating only capped signatures for
/// retained entries. Returns `true` if at least one valid exported variable was seen.
fn record_shell_exports(trimmed: &str, line_no: usize, out: &mut ExtractedOutline) -> bool {
    let Some(rest) = trimmed.strip_prefix("export ").map(str::trim_start) else {
        return false;
    };
    let mut found = false;
    for token in rest.split_whitespace() {
        if token.starts_with('#') {
            break;
        }
        if token.starts_with('-') {
            continue;
        }
        let candidate = token.split_once('=').map_or(token, |(name, _)| name);
        let valid = candidate
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && candidate
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if valid {
            found = true;
            if out.record() {
                let sig = format!("export {}", super::capped(candidate, 113));
                out.roots.push(make_item(sig, line_no, line_no));
            }
        }
        if token.contains('=') {
            break;
        }
    }
    found
}

const BANNER_TRIM: &[char] = &['-', '=', '*', '#', ' ', '\t'];

fn parse_shell_section(trimmed: &str) -> Option<String> {
    if trimmed.starts_with("#!") {
        return None;
    }
    let body = if let Some(rest) = trimmed.strip_prefix("##") {
        rest.trim_start_matches('#').trim()
    } else {
        let rest = trimmed.strip_prefix('#')?.trim();
        let has_banner =
            rest.starts_with("---") || rest.starts_with("===") || rest.starts_with("***");
        if !has_banner {
            return None;
        }
        rest.trim_matches(BANNER_TRIM)
    };
    let clean = body.trim_end_matches(BANNER_TRIM).trim();
    if clean.chars().any(|c| c.is_ascii_alphanumeric()) {
        Some(collapse_truncate(clean, 100))
    } else {
        None
    }
}

fn count_shell_braces(line: &str) -> (usize, usize) {
    let bytes = line.as_bytes();
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && !in_single {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                break;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                // Skip `${...}` (including nested `${a:-${b}}`), not a block brace.
                i += 2;
                let mut depth = 1usize;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[i] == b'{' {
                        depth += 1;
                    } else if bytes[i] == b'}' {
                        depth -= 1;
                    }
                    i += 1;
                }
                continue;
            } else if b == b'{' {
                opens += 1;
            } else if b == b'}' {
                closes += 1;
            }
        }
        i += 1;
    }
    (opens, closes)
}

fn detect_shell_heredoc<'a>(line: &'a str, arith_stack: &mut Vec<usize>) -> Option<(&'a str, bool)> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && !in_single {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                break;
            }
            // Track arithmetic contexts `(( ... ))` / `$(( ... ))` (including nested grouping
            // parens like `$(((a & (b | c)) << 2))`) so bitwise shifts aren't misread as heredocs.
            if b == b'(' && bytes.get(i + 1) == Some(&b'(')
                && (arith_stack.is_empty() || (i > 0 && bytes[i - 1] == b'$'))
            {
                if arith_stack.len() < super::MAX_CONTAINER_DEPTH {
                    arith_stack.push(0);
                }
                i += 2;
                continue;
            }
            if let Some(inner_parens) = arith_stack.last_mut() {
                if b == b'(' {
                    *inner_parens += 1;
                } else if b == b')' {
                    if *inner_parens > 0 {
                        *inner_parens -= 1;
                    } else if bytes.get(i + 1) == Some(&b')') {
                        arith_stack.pop();
                        i += 2;
                        continue;
                    }
                }
                i += 1;
                continue;
            }
            if b == b'<' && bytes.get(i + 1) == Some(&b'<') {
                if bytes.get(i + 2) == Some(&b'<') {
                    // Consume `<<<` here-string as one operator so its second/third `<` isn't
                    // misread as a `<<` heredoc.
                    while i < bytes.len() && bytes[i] == b'<' {
                        i += 1;
                    }
                    continue;
                }
                let mut j = i + 2;
                let strip_tabs = bytes.get(j) == Some(&b'-');
                if strip_tabs {
                    j += 1;
                }
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if let Some(&q) = bytes.get(j).filter(|&&q| q == b'\'' || q == b'"') {
                    j += 1;
                    let start = j;
                    while j < bytes.len() && bytes[j] != q {
                        j += 1;
                    }
                    if j > start && bytes.get(j) == Some(&q) {
                        return line.get(start..j).map(|delim| (delim, strip_tabs));
                    }
                    return None;
                }
                let start = j;
                while j < bytes.len()
                    && !bytes[j].is_ascii_whitespace()
                    && !matches!(bytes[j], b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' | b'#' | b'\'' | b'"')
                {
                    j += 1;
                }
                if j > start {
                    return line.get(start..j).map(|delim| (delim, strip_tabs));
                }
            }
        }
        i += 1;
    }
    None
}
