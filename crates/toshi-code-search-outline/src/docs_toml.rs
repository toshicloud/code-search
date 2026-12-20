//! Zero-dependency structural outline extractors for Markdown (`.md`/`.mdx`) and TOML (`.toml`).

use super::{ExtractedOutline, OutlineItem, collapse_truncate, format_capped, make_item};

// ─── Markdown (.md / .mdx) ───────────────────────────────────────────────────

pub(super) fn extract_markdown(content: &str) -> ExtractedOutline {
    let start_idx = frontmatter_end_index(content);
    let mut out = ExtractedOutline::new();
    let mut stack: Vec<(usize, OutlineItem)> = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    let mut total_lines: usize = 0;

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        total_lines = line_no;
        if idx < start_idx {
            continue;
        }
        if let Some((ch, len)) = fence {
            if is_closing_fence(raw, ch, len) {
                fence = None;
            }
            continue;
        }
        if let Some(opened) = parse_opening_fence(raw) {
            fence = Some(opened);
            continue;
        }
        let Some((level, raw_title)) = parse_atx_heading(raw) else {
            continue;
        };
        let prev_end = line_no.saturating_sub(1);
        while stack.last().is_some_and(|(lvl, _)| *lvl >= level) {
            pop_markdown_item(&mut stack, &mut out.roots, prev_end);
        }
        if out.record() {
            let title = collapse_truncate(raw_title, 108);
            let sig = format!("{} {title}", "#".repeat(level));
            stack.push((level, make_item(sig, line_no, line_no)));
        }
    }

    let last_line = total_lines.max(1);
    while !stack.is_empty() {
        pop_markdown_item(&mut stack, &mut out.roots, last_line);
    }
    out
}

fn frontmatter_end_index(content: &str) -> usize {
    let mut lines = content.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return 0;
    };
    if first.trim() != "---" {
        return 0;
    }
    for (idx, line) in lines {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            return idx + 1;
        }
    }
    0
}

fn pop_markdown_item(stack: &mut Vec<(usize, OutlineItem)>, roots: &mut Vec<OutlineItem>, end_line: usize) {
    if let Some((_, mut item)) = stack.pop() {
        item.end_line = end_line.max(item.start_line);
        if let Some((_, parent)) = stack.last_mut() {
            parent.children.push(item);
        } else {
            roots.push(item);
        }
    }
}

fn strip_up_to_three_spaces(line: &str) -> &str {
    let mut rest = line;
    for _ in 0..3 {
        if let Some(next) = rest.strip_prefix(' ') {
            rest = next;
        } else {
            break;
        }
    }
    rest
}

fn parse_opening_fence(line: &str) -> Option<(char, usize)> {
    let rest = strip_up_to_three_spaces(line);
    let ch = rest.chars().next()?;
    if ch != '`' && ch != '~' {
        return None;
    }
    let count = rest.chars().take_while(|&c| c == ch).count();
    if count < 3 {
        return None;
    }
    let info = &rest[count..];
    if ch == '`' && info.contains('`') {
        return None;
    }
    Some((ch, count))
}

fn is_closing_fence(line: &str, ch: char, min_len: usize) -> bool {
    let rest = strip_up_to_three_spaces(line);
    let count = rest.chars().take_while(|&c| c == ch).count();
    count >= min_len && rest[count..].trim().is_empty()
}

fn parse_atx_heading(line: &str) -> Option<(usize, &str)> {
    let rest = strip_up_to_three_spaces(line);
    let level = rest.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let after = &rest[level..];
    if !after.is_empty() && !after.starts_with([' ', '\t']) {
        return None;
    }
    let trimmed = after.trim();
    let without_closing = strip_closing_hashes(trimmed).trim();
    if without_closing.is_empty() {
        return None;
    }
    Some((level, without_closing))
}

fn strip_closing_hashes(text: &str) -> &str {
    let stripped = text.trim_end_matches('#');
    if stripped.len() == text.len() {
        return text;
    }
    if stripped.is_empty() || stripped.ends_with([' ', '\t']) {
        stripped.trim_end()
    } else {
        text
    }
}

// ─── TOML (.toml) ────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlMultiline {
    None,
    Basic,
    Literal,
}

pub(super) fn extract_toml(content: &str) -> ExtractedOutline {
    let mut out = ExtractedOutline::new();
    let mut open_section: Option<usize> = None;
    let mut seen_section = false;
    let mut multiline = TomlMultiline::None;
    let mut bracket_depth: usize = 0;
    let mut total_lines: usize = 0;

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        total_lines = line_no;
        let at_top = multiline == TomlMultiline::None && bracket_depth == 0;
        if at_top {
            let code = strip_toml_comment(raw).trim();
            if let Some(name) = parse_toml_header(code, "[[", "]]") {
                close_toml_section(&mut out.roots, open_section.take(), line_no.saturating_sub(1));
                seen_section = true;
                if out.record() {
                    let sig = format_capped("[[", name, "]]", 120);
                    out.roots.push(make_item(sig, line_no, line_no));
                    open_section = Some(out.roots.len() - 1);
                }
            } else if let Some(name) = parse_toml_header(code, "[", "]") {
                close_toml_section(&mut out.roots, open_section.take(), line_no.saturating_sub(1));
                seen_section = true;
                if out.record() {
                    let sig = format_capped("[", name, "]", 120);
                    out.roots.push(make_item(sig, line_no, line_no));
                    open_section = Some(out.roots.len() - 1);
                }
            } else if !seen_section
                && let Some(key) = parse_toml_key(code)
                && out.record()
            {
                let sig = format_capped("", key, " = ...", 120);
                out.roots.push(make_item(sig, line_no, line_no));
            }
        }
        advance_toml_state(raw, &mut multiline, &mut bracket_depth);
    }

    close_toml_section(&mut out.roots, open_section, total_lines.max(1));
    out
}

fn close_toml_section(items: &mut [OutlineItem], open: Option<usize>, end_line: usize) {
    if let Some(idx) = open {
        items[idx].end_line = end_line.max(items[idx].start_line);
    }
}

fn parse_toml_header<'a>(code: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    let inner = code.strip_prefix(prefix)?.strip_suffix(suffix)?.trim();
    if inner.is_empty() || inner.contains('[') || inner.contains(']') {
        return None;
    }
    Some(inner)
}

fn parse_toml_key(code: &str) -> Option<&str> {
    if code.is_empty() {
        return None;
    }
    let eq_pos = find_unquoted_byte(code, b'=')?;
    let key = code[..eq_pos].trim();
    (!key.is_empty()).then_some(key)
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => i += 1,
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

fn find_unquoted_byte(line: &str, needle: u8) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && in_double {
            i += 2;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == needle && !in_double && !in_single {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn advance_toml_state(line: &str, multiline: &mut TomlMultiline, bracket_depth: &mut usize) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_double = false;
    let mut in_single = false;
    while i < bytes.len() {
        match *multiline {
            TomlMultiline::Basic => {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(b"\"\"\"") {
                    if bytes[i..].starts_with(b"\"\"\"\"") {
                        i += 1;
                        continue;
                    }
                    *multiline = TomlMultiline::None;
                    i += 3;
                    continue;
                }
                i += 1;
            }
            TomlMultiline::Literal => {
                if bytes[i..].starts_with(b"'''") {
                    if bytes[i..].starts_with(b"''''") {
                        i += 1;
                        continue;
                    }
                    *multiline = TomlMultiline::None;
                    i += 3;
                    continue;
                }
                i += 1;
            }
            TomlMultiline::None => {
                let b = bytes[i];
                if b == b'\\' && in_double {
                    i += 2;
                    continue;
                }
                if !in_double && !in_single {
                    if b == b'#' {
                        break;
                    }
                    if bytes[i..].starts_with(b"\"\"\"") {
                        *multiline = TomlMultiline::Basic;
                        i += 3;
                        continue;
                    }
                    if bytes[i..].starts_with(b"'''") {
                        *multiline = TomlMultiline::Literal;
                        i += 3;
                        continue;
                    }
                    match b {
                        b'"' => in_double = true,
                        b'\'' => in_single = true,
                        b'[' | b'{' => *bracket_depth += 1,
                        b']' | b'}' => *bracket_depth = bracket_depth.saturating_sub(1),
                        _ => {}
                    }
                } else if (in_double && b == b'"') || (in_single && b == b'\'') {
                    in_double = false;
                    in_single = false;
                }
                i += 1;
            }
        }
    }
}
