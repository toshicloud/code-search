//! Zero-dependency structural outline extractors for YAML (`.yaml`/`.yml`) and JSON/JSONC.

use super::{ExtractedOutline, MAX_CONTAINER_DEPTH, OutlineItem, format_capped, make_item};

/// Max bytes collected for a single JSON object key (longer keys are truncated while scanning to `"`).
const MAX_JSON_KEY_BYTES: usize = 160;

// ─── YAML (.yaml / .yml) ─────────────────────────────────────────────────────

pub(super) fn extract_yaml(content: &str) -> ExtractedOutline {
    let mut out = ExtractedOutline::new();
    let mut block_scalar_indent: Option<usize> = None;
    let mut child_indent: Option<usize> = None;
    let mut active_top: Option<usize> = None;
    let mut active_child: Option<usize> = None;
    let mut seen_top = false;
    let mut total_lines: usize = 0;

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        total_lines = line_no;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_indent(raw);
        if let Some(base) = block_scalar_indent {
            if indent > base {
                continue;
            }
            block_scalar_indent = None;
        }
        if indent == 0 && (trimmed == "---" || trimmed == "...") {
            close_yaml_active(&mut out.roots, active_top.take(), active_child.take(), line_no.saturating_sub(1));
            seen_top = false;
            child_indent = None;
            continue;
        }
        if indent == 0 {
            if let Some((key, rest)) = parse_yaml_key(trimmed) {
                close_yaml_active(&mut out.roots, active_top.take(), active_child.take(), line_no.saturating_sub(1));
                seen_top = true;
                child_indent = None;
                if out.record() {
                    let sig = format_capped("", key, ":", 120);
                    out.roots.push(make_item(sig, line_no, line_no));
                    active_top = Some(out.roots.len() - 1);
                }
                if is_yaml_block_scalar(rest) {
                    block_scalar_indent = Some(0);
                }
            }
            continue;
        }
        if !seen_top {
            continue;
        }
        let (is_seq, key_src) = match trimmed.strip_prefix("- ") {
            Some(after) => (true, after.trim_start()),
            None => (false, trimmed),
        };
        if let Some((subkey, rest)) = parse_yaml_key(key_src) {
            if child_indent.is_none() || child_indent.is_some_and(|ci| indent < ci) {
                child_indent = Some(indent);
            }
            if child_indent == Some(indent) {
                if let (Some(tidx), Some(cidx)) = (active_top, active_child.take()) {
                    let prev_child = &mut out.roots[tidx].children[cidx];
                    prev_child.end_line = line_no.saturating_sub(1).max(prev_child.start_line);
                }
                if out.record()
                    && let Some(tidx) = active_top
                {
                    let sig = if is_seq {
                        format_capped("- ", subkey, ":", 116)
                    } else {
                        format_capped("", subkey, ":", 116)
                    };
                    let top = &mut out.roots[tidx];
                    top.children.push(make_item(sig, line_no, line_no));
                    active_child = Some(top.children.len() - 1);
                }
            }
            if is_yaml_block_scalar(rest) {
                block_scalar_indent = Some(indent);
            }
        } else if is_seq && is_yaml_block_scalar(key_src) {
            block_scalar_indent = Some(indent);
        }
    }

    close_yaml_active(&mut out.roots, active_top, active_child, total_lines.max(1));
    out
}

fn close_yaml_active(
    items: &mut [OutlineItem],
    active_top: Option<usize>,
    active_child: Option<usize>,
    end_line: usize,
) {
    if let Some(tidx) = active_top {
        items[tidx].end_line = end_line.max(items[tidx].start_line);
        if let Some(cidx) = active_child {
            let child = &mut items[tidx].children[cidx];
            child.end_line = end_line.max(child.start_line);
        }
    }
}

fn leading_indent(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .map(|b| if b == b'\t' { 2 } else { 1 })
        .sum()
}

fn parse_yaml_key(text: &str) -> Option<(&str, &str)> {
    let first = text.as_bytes().first().copied()?;
    if matches!(first, b'-' | b'[' | b'{' | b'?' | b'!' | b'&' | b'*' | b'#') {
        return None;
    }
    if first == b'"' || first == b'\'' {
        let quote = first;
        let bytes = text.as_bytes();
        let mut i = 1;
        while i < bytes.len() {
            if quote == b'"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == quote {
                let after = text[i + 1..].trim_start();
                let rest = after.strip_prefix(':')?;
                if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
                    return None;
                }
                let key = &text[1..i];
                return (!key.is_empty()).then_some((key, rest));
            }
            i += 1;
        }
        return None;
    }
    for (idx, _) in text.match_indices(':') {
        let after = &text[idx + 1..];
        if after.is_empty() || after.starts_with([' ', '\t']) {
            let key = text[..idx].trim();
            if !key.is_empty() && !key.contains('#') {
                return Some((key, after));
            }
            return None;
        }
    }
    None
}

fn is_yaml_block_scalar(rest: &str) -> bool {
    let trimmed = rest.trim_start();
    let without_comment = match trimmed.find(" #") {
        Some(pos) => trimmed[..pos].trim_end(),
        None => trimmed.trim_end(),
    };
    let mut chars = without_comment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first != '|' && first != '>' {
        return false;
    }
    chars.all(|c| matches!(c, '-' | '+' | '1'..='9'))
}

// ─── JSON / JSONC (.json / .jsonc) ───────────────────────────────────────────

enum JsonContainer {
    Object {
        expect_key: bool,
        active_item: Option<usize>,
    },
    Array,
}

pub(super) fn extract_json(content: &str) -> ExtractedOutline {
    let bytes = content.as_bytes();
    let mut pos = 0usize;
    let mut line = 1usize;
    let mut last_token_line = 1usize;
    let mut out = ExtractedOutline::new();
    let mut stack: Vec<JsonContainer> = Vec::new();
    let mut overflow_depth: usize = 0;

    while pos < bytes.len() {
        skip_json_ws_and_comments(bytes, &mut pos, &mut line);
        if pos >= bytes.len() {
            break;
        }
        match bytes[pos] {
            b'{' => {
                pos += 1;
                last_token_line = line;
                if overflow_depth > 0 || stack.len() >= MAX_CONTAINER_DEPTH {
                    overflow_depth += 1;
                } else {
                    stack.push(JsonContainer::Object {
                        expect_key: true,
                        active_item: None,
                    });
                }
            }
            b'}' => {
                pos += 1;
                if overflow_depth > 0 {
                    overflow_depth -= 1;
                    last_token_line = line;
                } else {
                    close_json_active(&mut out.roots, &stack, last_token_line);
                    last_token_line = line;
                    stack.pop();
                }
            }
            b'[' => {
                pos += 1;
                last_token_line = line;
                if overflow_depth > 0 || stack.len() >= MAX_CONTAINER_DEPTH {
                    overflow_depth += 1;
                } else {
                    stack.push(JsonContainer::Array);
                }
            }
            b']' => {
                pos += 1;
                last_token_line = line;
                if overflow_depth > 0 {
                    overflow_depth -= 1;
                } else {
                    stack.pop();
                }
            }
            b',' => {
                pos += 1;
                if overflow_depth == 0 {
                    close_json_active(&mut out.roots, &stack, last_token_line);
                    if let Some(JsonContainer::Object {
                        expect_key,
                        active_item,
                    }) = stack.last_mut()
                    {
                        *expect_key = true;
                        *active_item = None;
                    }
                }
            }
            b'"' => {
                let start_line = line;
                let depth = stack.len();
                let wants_key = overflow_depth == 0
                    && matches!(
                        stack.last(),
                        Some(JsonContainer::Object { expect_key: true, .. })
                    );
                let collect = wants_key && depth <= 2 && out.retained < super::MAX_RETAINED_ITEMS;
                let text = read_json_string(bytes, &mut pos, &mut line, collect);
                last_token_line = line;
                if wants_key {
                    skip_json_ws_and_comments(bytes, &mut pos, &mut line);
                    if bytes.get(pos) == Some(&b':') {
                        pos += 1;
                        record_json_key(&mut out, &mut stack, depth, text, start_line);
                    }
                }
            }
            _ => {
                pos += 1;
                last_token_line = line;
            }
        }
    }
    while !stack.is_empty() {
        close_json_active(&mut out.roots, &stack, last_token_line);
        stack.pop();
    }
    out
}

fn record_json_key(
    out: &mut ExtractedOutline,
    stack: &mut [JsonContainer],
    depth: usize,
    key: String,
    start_line: usize,
) {
    let mut new_active = None;
    if depth == 1 {
        if out.record() {
            let sig = format_capped("\"", &key, "\"", 120);
            out.roots.push(make_item(sig, start_line, start_line));
            new_active = Some(out.roots.len() - 1);
        }
    } else if depth == 2 {
        match stack.first() {
            Some(JsonContainer::Object {
                active_item: Some(parent_idx),
                ..
            }) => {
                if out.record() {
                    let parent = &mut out.roots[*parent_idx];
                    let sig = format_capped("\"", &key, "\"", 116);
                    parent.children.push(make_item(sig, start_line, start_line));
                    new_active = Some(parent.children.len() - 1);
                }
            }
            Some(JsonContainer::Object {
                active_item: None,
                ..
            }) if out.retained >= super::MAX_RETAINED_ITEMS => {
                out.total_items += 1;
            }
            _ => {}
        }
    }
    if let Some(JsonContainer::Object {
        expect_key,
        active_item,
    }) = stack.last_mut()
    {
        *expect_key = false;
        *active_item = new_active;
    }
}

fn close_json_active(items: &mut [OutlineItem], stack: &[JsonContainer], end_line: usize) {
    match stack.len() {
        1 => {
            if let Some(JsonContainer::Object {
                active_item: Some(idx),
                ..
            }) = stack.first()
            {
                items[*idx].end_line = end_line.max(items[*idx].start_line);
            }
        }
        2 => {
            if let (
                Some(JsonContainer::Object {
                    active_item: Some(pidx),
                    ..
                }),
                Some(JsonContainer::Object {
                    active_item: Some(cidx),
                    ..
                }),
            ) = (stack.first(), stack.get(1))
            {
                let child = &mut items[*pidx].children[*cidx];
                child.end_line = end_line.max(child.start_line);
            }
        }
        _ => {}
    }
}

fn skip_json_ws_and_comments(bytes: &[u8], pos: &mut usize, line: &mut usize) {
    while *pos < bytes.len() {
        match bytes[*pos] {
            b'\n' => {
                *line += 1;
                *pos += 1;
            }
            b' ' | b'\t' | b'\r' => *pos += 1,
            b'/' if bytes.get(*pos + 1) == Some(&b'/') => {
                *pos += 2;
                while *pos < bytes.len() && bytes[*pos] != b'\n' {
                    *pos += 1;
                }
            }
            b'/' if bytes.get(*pos + 1) == Some(&b'*') => {
                *pos += 2;
                let mut closed = false;
                while *pos + 1 < bytes.len() {
                    if bytes[*pos] == b'\n' {
                        *line += 1;
                    }
                    if bytes[*pos] == b'*' && bytes[*pos + 1] == b'/' {
                        *pos += 2;
                        closed = true;
                        break;
                    }
                    *pos += 1;
                }
                if !closed {
                    *pos = bytes.len();
                }
            }
            _ => break,
        }
    }
}

fn read_json_string(bytes: &[u8], pos: &mut usize, line: &mut usize, collect: bool) -> String {
    *pos += 1; // opening '"'
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        match b {
            b'"' => break,
            b'\n' => {
                *line += 1;
                if collect && out.len() < MAX_JSON_KEY_BYTES {
                    out.push(' ');
                }
            }
            b'\\' if *pos < bytes.len() => {
                let esc = bytes[*pos];
                *pos += 1;
                if collect && out.len() < MAX_JSON_KEY_BYTES {
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' | b'r' | b't' => out.push(' '),
                        other if other.is_ascii() => out.push(other as char),
                        _ => {}
                    }
                }
            }
            other if other.is_ascii() => {
                if collect && out.len() < MAX_JSON_KEY_BYTES {
                    out.push(other as char);
                }
            }
            _ => {
                let start = *pos - 1;
                while *pos < bytes.len() && (bytes[*pos] & 0xC0) == 0x80 {
                    *pos += 1;
                }
                if collect
                    && out.len() < MAX_JSON_KEY_BYTES
                    && let Ok(s) = std::str::from_utf8(&bytes[start..*pos])
                {
                    out.push_str(s);
                }
            }
        }
    }
    out
}
