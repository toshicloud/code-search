//! Zero-dependency structural outline extractors for Protobuf (`.proto`) and WGSL (`.wgsl`).

use super::{ExtractedOutline, MAX_CONTAINER_DEPTH, OutlineItem, collapse_truncate, make_item};

/// Max header lines to keep waiting for `{` or `;` on a multi-line `.proto` declaration.
const MAX_PENDING_DECL_LINES: usize = 10;

/// Max non-comment prefix bytes kept per line in `.proto`/`.wgsl` scanners (well past the 120 B cap).
const MAX_LINE_PREFIX_BYTES: usize = 256;

struct ScannedCLine {
    prefix: String,
    opens: usize,
    closes: usize,
    has_semicolon: bool,
    ends_with_semicolon: bool,
}

// ─── Protobuf (.proto) ───────────────────────────────────────────────────────

pub(super) fn extract_proto(content: &str) -> ExtractedOutline {
    let mut out = ExtractedOutline::new();
    let mut stack: Vec<(usize, OutlineItem)> = Vec::new();
    let mut brace_depth: usize = 0;
    let mut block_comment_depth: usize = 0;
    let mut pending: Option<(OutlineItem, usize)> = None;
    let mut total_lines: usize = 0;

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        total_lines = line_no;
        let scanned = scan_c_line(raw, &mut block_comment_depth, false);
        let trimmed = scanned.prefix.trim();
        let (opens, closes) = (scanned.opens, scanned.closes);
        let depth_before = brace_depth;

        if let Some((mut item, waited)) = pending.take() {
            if opens > 0 {
                let target_depth = depth_before;
                brace_depth = depth_before.saturating_add(opens).saturating_sub(closes);
                if brace_depth <= target_depth || stack.len() >= MAX_CONTAINER_DEPTH {
                    item.end_line = line_no.max(item.start_line);
                    push_proto_item(&mut stack, &mut out.roots, item);
                } else {
                    stack.push((target_depth, item));
                }
                close_proto_frames(&mut stack, &mut out.roots, brace_depth, line_no);
                continue;
            }
            if scanned.has_semicolon {
                item.end_line = line_no.max(item.start_line);
                push_proto_item(&mut stack, &mut out.roots, item);
                brace_depth = depth_before.saturating_add(opens).saturating_sub(closes);
                close_proto_frames(&mut stack, &mut out.roots, brace_depth, line_no);
                continue;
            }
            let starts_new_decl = !trimmed.is_empty() && parse_proto_decl(trimmed).is_some();
            if starts_new_decl || waited >= MAX_PENDING_DECL_LINES {
                push_proto_item(&mut stack, &mut out.roots, item);
            } else {
                pending = Some((item, waited + 1));
                brace_depth = depth_before.saturating_add(opens).saturating_sub(closes);
                close_proto_frames(&mut stack, &mut out.roots, brace_depth, line_no);
                continue;
            }
        }

        if !trimmed.is_empty()
            && let Some((sig, may_have_body)) = parse_proto_decl(trimmed)
            && out.record()
        {
            let mut item = make_item(sig, line_no, line_no);
            if may_have_body {
                if opens > 0 {
                    let target_depth = depth_before;
                    brace_depth = depth_before.saturating_add(opens).saturating_sub(closes);
                    if brace_depth <= target_depth || stack.len() >= MAX_CONTAINER_DEPTH {
                        item.end_line = line_no.max(item.start_line);
                        push_proto_item(&mut stack, &mut out.roots, item);
                    } else {
                        stack.push((target_depth, item));
                    }
                    close_proto_frames(&mut stack, &mut out.roots, brace_depth, line_no);
                    continue;
                } else if !scanned.ends_with_semicolon {
                    pending = Some((item, 0));
                } else {
                    push_proto_item(&mut stack, &mut out.roots, item);
                }
            } else {
                push_proto_item(&mut stack, &mut out.roots, item);
            }
        }

        brace_depth = depth_before.saturating_add(opens).saturating_sub(closes);
        close_proto_frames(&mut stack, &mut out.roots, brace_depth, line_no);
    }

    let last_line = total_lines.max(1);
    if let Some((item, _)) = pending.take() {
        push_proto_item(&mut stack, &mut out.roots, item);
    }
    while let Some((_, mut item)) = stack.pop() {
        item.end_line = last_line.max(item.start_line);
        push_proto_item(&mut stack, &mut out.roots, item);
    }
    out
}

fn push_proto_item(stack: &mut [(usize, OutlineItem)], roots: &mut Vec<OutlineItem>, item: OutlineItem) {
    if let Some((_, parent)) = stack.last_mut() {
        parent.children.push(item);
    } else {
        roots.push(item);
    }
}

fn close_proto_frames(
    stack: &mut Vec<(usize, OutlineItem)>,
    roots: &mut Vec<OutlineItem>,
    brace_depth: usize,
    line_no: usize,
) {
    while stack
        .last()
        .is_some_and(|(open_depth, _)| brace_depth <= *open_depth)
    {
        if let Some((_, mut item)) = stack.pop() {
            item.end_line = line_no.max(item.start_line);
            push_proto_item(stack, roots, item);
        }
    }
}

fn parse_proto_decl(trimmed: &str) -> Option<(String, bool)> {
    for kw in ["syntax", "edition"] {
        if let Some(rest) = trimmed.strip_prefix(kw)
            && (rest.starts_with([' ', '\t', '=']))
        {
            let sig_raw = trimmed.split('{').next().unwrap_or(trimmed).trim().trim_end_matches(';');
            return Some((collapse_truncate(sig_raw, 120), false));
        }
    }

    for (kw, may_have_body) in [
        ("service ", true),
        ("message ", true),
        ("enum ", true),
        ("oneof ", true),
        ("extend ", true),
        ("rpc ", true),
        ("package ", false),
    ] {
        let Some(rest) = trimmed.strip_prefix(kw) else {
            continue;
        };
        let rest = rest.trim_start();
        let name = if kw == "package " || kw == "extend " {
            rest.split([';', '{', ' ', '\t']).next().unwrap_or("").trim()
        } else {
            take_ident(rest)
        };
        if name.is_empty() {
            return None;
        }
        let sig_raw = trimmed
            .split('{')
            .next()
            .unwrap_or(trimmed)
            .trim()
            .trim_end_matches(';');
        return Some((collapse_truncate(sig_raw, 120), may_have_body));
    }
    None
}

// ─── WGSL (.wgsl) ────────────────────────────────────────────────────────────

pub(super) fn extract_wgsl(content: &str) -> ExtractedOutline {
    let mut out = ExtractedOutline::new();
    let mut brace_depth: usize = 0;
    let mut block_comment_depth: usize = 0;
    let mut open_item: Option<usize> = None;
    let mut awaiting_brace = false;
    let mut pending_attr_line: Option<usize> = None;
    let mut pending_attrs: Vec<String> = Vec::new();
    let mut total_lines: usize = 0;

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        total_lines = line_no;
        let scanned = scan_c_line(raw, &mut block_comment_depth, true);
        let trimmed = scanned.prefix.trim();
        let (opens, closes) = (scanned.opens, scanned.closes);
        let depth_before = brace_depth;

        if depth_before == 0 && !awaiting_brace && !trimmed.is_empty() {
            if let Some((inline_attrs, decl_rest)) = split_leading_wgsl_attrs(trimmed) {
                if decl_rest.is_empty() {
                    if pending_attr_line.is_none() {
                        pending_attr_line = Some(line_no);
                    }
                    if pending_attrs.len() < 8 {
                        pending_attrs.push(inline_attrs);
                    }
                } else {
                    let start = pending_attr_line.take().unwrap_or(line_no);
                    let mut prefix = std::mem::take(&mut pending_attrs);
                    if !inline_attrs.is_empty() {
                        prefix.push(inline_attrs);
                    }
                    if let Some((sig, has_body)) = parse_wgsl_decl(decl_rest, &prefix) {
                        if out.record() {
                            out.roots.push(make_item(sig, start, line_no));
                            if has_body {
                                if opens > 0 {
                                    open_item = Some(out.roots.len() - 1);
                                } else if !scanned.ends_with_semicolon {
                                    open_item = Some(out.roots.len() - 1);
                                    awaiting_brace = true;
                                }
                            }
                        } else if has_body && opens == 0 && !scanned.ends_with_semicolon {
                            awaiting_brace = true;
                        }
                    }
                }
            } else {
                pending_attr_line = None;
                pending_attrs.clear();
            }
        } else if awaiting_brace && opens > 0 {
            awaiting_brace = false;
        }

        let had_open = depth_before > 0 || opens > 0;
        brace_depth = depth_before.saturating_add(opens).saturating_sub(closes);
        if had_open && brace_depth == 0 {
            if let Some(item_idx) = open_item.take() {
                out.roots[item_idx].end_line = line_no.max(out.roots[item_idx].start_line);
            }
            awaiting_brace = false;
        }
    }

    let last_line = total_lines.max(1);
    if let Some(item_idx) = open_item {
        out.roots[item_idx].end_line = last_line.max(out.roots[item_idx].start_line);
    }
    out
}

fn split_leading_wgsl_attrs(trimmed: &str) -> Option<(String, &str)> {
    let mut rest = trimmed;
    let mut attrs = Vec::new();
    while rest.starts_with('@') {
        let bytes = rest.as_bytes();
        let mut i = 1;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i == 1 {
            return None;
        }
        if i < bytes.len() && bytes[i] == b'(' {
            let mut depth = 0usize;
            while i < bytes.len() {
                match bytes[i] {
                    b'(' => depth += 1,
                    b')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        }
        attrs.push(&rest[..i]);
        rest = rest[i..].trim_start();
    }
    Some((attrs.join(" "), rest))
}

fn parse_wgsl_decl(decl: &str, attrs: &[String]) -> Option<(String, bool)> {
    let (name, has_body) = if let Some(rest) = decl.strip_prefix("fn ") {
        (take_ident(rest.trim_start()), true)
    } else if let Some(rest) = decl.strip_prefix("struct ") {
        (take_ident(rest.trim_start()), true)
    } else if let Some(rest) = decl.strip_prefix("alias ") {
        (take_ident(rest.trim_start()), false)
    } else if let Some(rest) = decl.strip_prefix("const ") {
        (take_ident(rest.trim_start()), false)
    } else if let Some(rest) = decl.strip_prefix("override ") {
        (take_ident(rest.trim_start()), false)
    } else {
        let rest = decl.strip_prefix("var")?;
        let after = if let Some(generic) = rest.strip_prefix('<') {
            let close = generic.find('>')?;
            generic[close + 1..].trim_start()
        } else if rest.starts_with([' ', '\t']) {
            rest.trim_start()
        } else {
            return None;
        };
        (take_ident(after), false)
    };
    if name.is_empty() {
        return None;
    }
    let head = decl
        .split('{')
        .next()
        .unwrap_or(decl)
        .trim()
        .trim_end_matches(';');
    let full = if attrs.is_empty() {
        head.to_owned()
    } else {
        format!("{} {head}", attrs.join(" "))
    };
    Some((collapse_truncate(&full, 120), has_body))
}

// ─── Shared C-style comment & brace helpers ──────────────────────────────────

fn take_ident(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    let candidate = &text[..end];
    if candidate
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        candidate
    } else {
        ""
    }
}

/// Scan one C-style line in a single pass, stripping comments, counting braces outside strings,
/// and retaining only a bounded prefix for declaration matching.
fn scan_c_line(line: &str, block_depth: &mut usize, nested_blocks: bool) -> ScannedCLine {
    let bytes = line.as_bytes();
    let mut prefix = String::with_capacity(line.len().min(MAX_LINE_PREFIX_BYTES));
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut has_semicolon = false;
    let mut last_non_ws = 0u8;
    let mut i = 0;
    let mut in_str: Option<u8> = None;

    let push_prefix = |prefix: &mut String, ch: char| {
        if (!prefix.is_empty() || !ch.is_whitespace()) && prefix.len() + ch.len_utf8() <= MAX_LINE_PREFIX_BYTES {
            prefix.push(ch);
        }
    };

    while i < bytes.len() {
        if *block_depth > 0 {
            if nested_blocks && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                *block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *block_depth -= 1;
                if *block_depth == 0 {
                    push_prefix(&mut prefix, ' ');
                }
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = in_str {
            let Some(ch) = line[i..].chars().next() else {
                break;
            };
            push_prefix(&mut prefix, ch);
            last_non_ws = bytes[i];
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += ch.len_utf8();
                if let Some(next) = line[i..].chars().next() {
                    push_prefix(&mut prefix, next);
                    last_non_ws = bytes[i];
                    i += next.len_utf8();
                }
                continue;
            }
            if bytes[i] == q {
                in_str = None;
            }
            i += ch.len_utf8();
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *block_depth = 1;
            i += 2;
            continue;
        }
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            in_str = Some(b);
        } else if b == b'{' {
            opens += 1;
        } else if b == b'}' {
            closes += 1;
        } else if b == b';' {
            has_semicolon = true;
        }
        if !b.is_ascii_whitespace() {
            last_non_ws = b;
        }
        let Some(ch) = line[i..].chars().next() else {
            break;
        };
        push_prefix(&mut prefix, ch);
        i += ch.len_utf8();
    }
    ScannedCLine {
        prefix,
        opens,
        closes,
        has_semicolon,
        ends_with_semicolon: last_non_ws == b';',
    }
}
