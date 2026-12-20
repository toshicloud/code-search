//! Zero-dependency structural outline extractors for HTML (`.html`/`.htm`) and CSS/SCSS.

use std::collections::HashMap;

use super::{ExtractedOutline, MAX_CONTAINER_DEPTH, OutlineItem, collapse_truncate, make_item};

/// Cap on accumulated CSS prelude bytes so pathological selectors never blow up memory.
const MAX_CSS_PRELUDE_BYTES: usize = 512;

// ─── HTML (.html / .htm) ─────────────────────────────────────────────────────

const HTML_LANDMARK_TAGS: &[&str] = &[
    "html", "head", "title", "body", "header", "nav", "main", "section", "article", "aside",
    "footer", "form", "dialog", "template", "script", "style", "h1", "h2", "h3",
];

const HTML_VOID_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

pub(super) fn extract_html(content: &str) -> ExtractedOutline {
    let bytes = content.as_bytes();
    let mut out = ExtractedOutline::new();
    let mut stack: Vec<(String, OutlineItem)> = Vec::new();
    let mut open_counts: HashMap<String, usize> = HashMap::new();
    let mut pos = 0usize;
    let mut line = 1usize;

    while pos < bytes.len() {
        if bytes[pos] == b'\n' {
            line += 1;
            pos += 1;
            continue;
        }
        if bytes[pos] != b'<' {
            pos += 1;
            continue;
        }
        if bytes[pos..].starts_with(b"<!--") {
            skip_until_bytes(bytes, &mut pos, &mut line, b"-->");
            continue;
        }
        if bytes.get(pos + 1).is_some_and(|&b| b == b'!' || b == b'?') {
            skip_html_tag_end(bytes, &mut pos, &mut line);
            continue;
        }
        let tag_start_line = line;
        if bytes.get(pos + 1) == Some(&b'/') {
            pos += 2;
            let close_name = read_html_tag_name(bytes, &mut pos);
            skip_html_tag_end(bytes, &mut pos, &mut line);
            close_html_tag(&mut stack, &mut open_counts, &mut out.roots, &close_name, line);
            continue;
        }
        pos += 1;
        let tag_name = read_html_tag_name(bytes, &mut pos);
        if tag_name.is_empty() {
            continue;
        }
        let attr_start = pos;
        let (closed, self_closing) = skip_html_tag_end(bytes, &mut pos, &mut line);
        let attr_end = if !closed {
            pos
        } else {
            pos.saturating_sub(if self_closing { 2 } else { 1 })
        };
        let attrs = content.get(attr_start..attr_end).unwrap_or("");

        let id = extract_html_attr(attrs, "id");
        let is_raw_block = tag_name == "script" || tag_name == "style";
        let interested = HTML_LANDMARK_TAGS.contains(&tag_name.as_str()) || id.is_some();

        if is_raw_block && !self_closing {
            let end_marker = if tag_name == "script" {
                "</script"
            } else {
                "</style"
            };
            skip_until_ascii_ci(bytes, &mut pos, &mut line, end_marker.as_bytes());
            skip_html_tag_end(bytes, &mut pos, &mut line);
            if out.record() {
                let item = build_html_item(&tag_name, attrs, id, tag_start_line, line);
                push_html_item(&mut stack, &mut out.roots, item);
            }
            continue;
        }
        if !interested {
            continue;
        }
        if !out.record() {
            continue;
        }
        let item = build_html_item(&tag_name, attrs, id, tag_start_line, line);
        if self_closing
            || HTML_VOID_TAGS.contains(&tag_name.as_str())
            || stack.len() >= MAX_CONTAINER_DEPTH
        {
            push_html_item(&mut stack, &mut out.roots, item);
        } else {
            *open_counts.entry(tag_name.clone()).or_insert(0) += 1;
            stack.push((tag_name, item));
        }
    }

    let last_line = eof_line(content, line);
    while let Some((_, mut item)) = stack.pop() {
        item.end_line = last_line.max(item.start_line);
        push_html_item(&mut stack, &mut out.roots, item);
    }
    out
}

fn eof_line(content: &str, line: usize) -> usize {
    if content.ends_with('\n') {
        line.saturating_sub(1).max(1)
    } else {
        line.max(1)
    }
}

fn build_html_item(
    tag: &str,
    attrs: &str,
    id: Option<&str>,
    start_line: usize,
    end_line: usize,
) -> OutlineItem {
    let mut sig = format!("<{tag}");
    if let Some(id) = id {
        sig.push_str(&format!(" id=\"{}\"", super::capped(id, 80)));
    }
    for attr in ["src", "name", "aria-label"] {
        if let Some(val) = extract_html_attr(attrs, attr) {
            sig.push_str(&format!(" {attr}=\"{}\"", super::capped(val, 80)));
        }
    }
    sig.push('>');
    make_item(collapse_truncate(&sig, 100), start_line, end_line)
}

fn push_html_item(stack: &mut [(String, OutlineItem)], roots: &mut Vec<OutlineItem>, item: OutlineItem) {
    if let Some((_, parent)) = stack.last_mut() {
        parent.children.push(item);
    } else {
        roots.push(item);
    }
}

fn close_html_tag(
    stack: &mut Vec<(String, OutlineItem)>,
    open_counts: &mut HashMap<String, usize>,
    roots: &mut Vec<OutlineItem>,
    close_name: &str,
    end_line: usize,
) {
    if open_counts.get(close_name).copied().unwrap_or(0) == 0 {
        return;
    }
    let Some(match_idx) = stack.iter().rposition(|(tag, _)| tag == close_name) else {
        return;
    };
    while stack.len() > match_idx {
        if let Some((tag, mut item)) = stack.pop() {
            if let Some(count) = open_counts.get_mut(&tag) {
                *count = count.saturating_sub(1);
            }
            item.end_line = end_line.max(item.start_line);
            push_html_item(stack, roots, item);
        }
    }
}

fn read_html_tag_name(bytes: &[u8], pos: &mut usize) -> String {
    let start = *pos;
    while *pos < bytes.len()
        && (bytes[*pos].is_ascii_alphanumeric() || bytes[*pos] == b'-' || bytes[*pos] == b':')
    {
        *pos += 1;
    }
    let end = (*pos).min(start + 64);
    std::str::from_utf8(&bytes[start..end])
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn skip_html_tag_end(bytes: &[u8], pos: &mut usize, line: &mut usize) -> (bool, bool) {
    let mut quote: Option<u8> = None;
    let mut prev = 0u8;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        if b == b'\n' {
            *line += 1;
        }
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return (true, prev == b'/');
        }
        if !b.is_ascii_whitespace() {
            prev = b;
        }
    }
    (false, false)
}

fn skip_until_bytes(bytes: &[u8], pos: &mut usize, line: &mut usize, needle: &[u8]) {
    while *pos < bytes.len() {
        if bytes[*pos..].starts_with(needle) {
            *pos += needle.len();
            return;
        }
        if bytes[*pos] == b'\n' {
            *line += 1;
        }
        *pos += 1;
    }
}

fn skip_until_ascii_ci(bytes: &[u8], pos: &mut usize, line: &mut usize, needle_lower: &[u8]) {
    while *pos + needle_lower.len() <= bytes.len() {
        if bytes[*pos..*pos + needle_lower.len()].eq_ignore_ascii_case(needle_lower) {
            *pos += needle_lower.len();
            return;
        }
        if bytes[*pos] == b'\n' {
            *line += 1;
        }
        *pos += 1;
    }
    *pos = bytes.len();
}

fn extract_html_attr<'a>(attrs: &'a str, attr_name: &str) -> Option<&'a str> {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let iter_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let found_name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if bytes.get(i) == Some(&b'=') {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if let Some(&q) = bytes.get(i).filter(|&&b| b == b'"' || b == b'\'') {
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let val = &attrs[vstart..i];
                if i < bytes.len() {
                    i += 1;
                }
                Some(val)
            } else {
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                Some(&attrs[vstart..i])
            }
        } else {
            None
        };
        if !found_name.is_empty()
            && found_name.eq_ignore_ascii_case(attr_name)
            && let Some(val) = value
            && !val.trim().is_empty()
        {
            return Some(val.trim());
        }
        if i == iter_start {
            i += 1;
        }
    }
    None
}

// ─── CSS / SCSS (.css / .scss) ───────────────────────────────────────────────

struct CssScanner {
    out: ExtractedOutline,
    brace_depth: usize,
    open_top: Option<(Option<usize>, bool)>,
    open_child: Option<usize>,
    prelude: String,
    prelude_start: Option<usize>,
}

impl CssScanner {
    fn new() -> Self {
        Self {
            out: ExtractedOutline::new(),
            brace_depth: 0,
            open_top: None,
            open_child: None,
            prelude: String::new(),
            prelude_start: None,
        }
    }

    fn reset_prelude(&mut self) {
        self.prelude.clear();
        self.prelude_start = None;
    }

    fn push_open_brace(&mut self, line: usize) {
        let start = self.prelude_start.unwrap_or(line);
        let cleaned = collapse_truncate(&self.prelude, 100);
        if self.brace_depth == 0 && !cleaned.is_empty() {
            let grouping = is_grouping_at_rule(&cleaned);
            let idx = if self.out.record() {
                self.out.roots.push(make_item(cleaned, start, line));
                Some(self.out.roots.len() - 1)
            } else {
                None
            };
            self.open_top = Some((idx, grouping));
        } else if self.brace_depth == 1
            && !cleaned.is_empty()
            && let Some((parent_idx, true)) = self.open_top
        {
            if let Some(pidx) = parent_idx {
                if self.out.record() {
                    let parent = &mut self.out.roots[pidx];
                    parent.children.push(make_item(cleaned, start, line));
                    self.open_child = Some(parent.children.len() - 1);
                }
            } else {
                self.out.total_items += 1;
            }
        }
        self.reset_prelude();
        self.brace_depth += 1;
    }

    fn push_close_brace(&mut self, line: usize) {
        self.brace_depth = self.brace_depth.saturating_sub(1);
        if self.brace_depth == 1
            && let (Some((Some(pidx), _)), Some(cidx)) = (self.open_top, self.open_child.take())
        {
            let child = &mut self.out.roots[pidx].children[cidx];
            child.end_line = line.max(child.start_line);
        } else if self.brace_depth == 0
            && let Some((Some(pidx), _)) = self.open_top.take()
        {
            self.out.roots[pidx].end_line = line.max(self.out.roots[pidx].start_line);
        }
        self.reset_prelude();
    }

    fn push_semicolon(&mut self, line: usize) {
        if self.brace_depth == 0 {
            let cleaned = collapse_truncate(&self.prelude, 100);
            if cleaned.starts_with("@layer ") && self.out.record() {
                let start = self.prelude_start.unwrap_or(line);
                self.out.roots.push(make_item(cleaned, start, line));
            }
        }
        self.reset_prelude();
    }

    fn append_prelude_slice(&mut self, slice: &str, start_line: usize) {
        if self.brace_depth <= 1 {
            if self.prelude_start.is_none() {
                self.prelude_start = Some(start_line);
            }
            if self.prelude.len() < MAX_CSS_PRELUDE_BYTES {
                let rem = MAX_CSS_PRELUDE_BYTES - self.prelude.len();
                self.prelude.push_str(&slice[..slice.floor_char_boundary(rem)]);
            }
        }
    }

    fn finish(&mut self, end_line: usize) {
        if let (Some((Some(pidx), _)), Some(cidx)) = (self.open_top, self.open_child.take()) {
            let child = &mut self.out.roots[pidx].children[cidx];
            child.end_line = end_line.max(child.start_line);
        }
        if let Some((Some(pidx), _)) = self.open_top.take() {
            self.out.roots[pidx].end_line = end_line.max(self.out.roots[pidx].start_line);
        }
    }
}

pub(super) fn extract_css(content: &str, allow_line_comments: bool) -> ExtractedOutline {
    let bytes = content.as_bytes();
    let mut scan = CssScanner::new();
    let mut pos = 0usize;
    let mut line = 1usize;

    while pos < bytes.len() {
        let b = bytes[pos];
        if b == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            pos += 2;
            skip_until_bytes(bytes, &mut pos, &mut line, b"*/");
            continue;
        }
        if allow_line_comments
            && b == b'/'
            && bytes.get(pos + 1) == Some(&b'/')
            && (pos == 0 || bytes[pos - 1] != b':')
        {
            pos += 2;
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        if is_css_url_token(bytes, pos) {
            let (slice, url_line) = read_css_url(content, bytes, &mut pos, &mut line);
            scan.append_prelude_slice(slice, url_line);
            continue;
        }
        if b == b'"' || b == b'\'' {
            let (slice, str_line) = read_css_string(content, bytes, &mut pos, &mut line);
            scan.append_prelude_slice(slice, str_line);
            continue;
        }
        match b {
            b'\n' => {
                line += 1;
                if scan.brace_depth <= 1
                    && !scan.prelude.is_empty()
                    && scan.prelude.len() < MAX_CSS_PRELUDE_BYTES
                {
                    scan.prelude.push(' ');
                }
                pos += 1;
            }
            b'{' => {
                scan.push_open_brace(line);
                pos += 1;
            }
            b'}' => {
                scan.push_close_brace(line);
                pos += 1;
            }
            b';' => {
                scan.push_semicolon(line);
                pos += 1;
            }
            _ => push_css_prelude_char(&mut scan, bytes, &mut pos, line),
        }
    }
    scan.finish(eof_line(content, line));
    scan.out
}

fn is_css_url_token(bytes: &[u8], pos: usize) -> bool {
    let boundary_before = pos == 0
        || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_' || bytes[pos - 1] == b'-');
    boundary_before
        && pos + 4 <= bytes.len()
        && bytes[pos..pos + 4].eq_ignore_ascii_case(b"url(")
}

fn read_css_url<'a>(
    content: &'a str,
    bytes: &[u8],
    pos: &mut usize,
    line: &mut usize,
) -> (&'a str, usize) {
    let start = *pos;
    let url_start_line = *line;
    *pos += 4; // skip `url(`
    let mut quote: Option<u8> = None;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'\\' {
            if bytes.get(*pos + 1) == Some(&b'\n') {
                *line += 1;
            }
            *pos = (*pos + 2).min(bytes.len());
            continue;
        }
        if b == b'\n' {
            *line += 1;
        }
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b')' {
            *pos += 1;
            break;
        }
        *pos += 1;
    }
    (content.get(start..*pos).unwrap_or(""), url_start_line)
}

fn read_css_string<'a>(
    content: &'a str,
    bytes: &[u8],
    pos: &mut usize,
    line: &mut usize,
) -> (&'a str, usize) {
    let quote = bytes[*pos];
    let start = *pos;
    let str_start_line = *line;
    *pos += 1;
    while *pos < bytes.len() {
        if bytes[*pos] == b'\\' {
            if bytes.get(*pos + 1) == Some(&b'\n') {
                *line += 1;
            }
            *pos = (*pos + 2).min(bytes.len());
            continue;
        }
        if bytes[*pos] == b'\n' {
            *line += 1;
        }
        if bytes[*pos] == quote {
            *pos += 1;
            break;
        }
        *pos += 1;
    }
    (content.get(start..*pos).unwrap_or(""), str_start_line)
}

fn push_css_prelude_char(scan: &mut CssScanner, bytes: &[u8], pos: &mut usize, line: usize) {
    let b = bytes[*pos];
    if scan.brace_depth > 1 {
        *pos += 1;
        return;
    }
    if !b.is_ascii_whitespace() && scan.prelude_start.is_none() {
        scan.prelude_start = Some(line);
    }
    if scan.prelude_start.is_none() {
        *pos += 1;
        return;
    }
    if b.is_ascii() {
        if scan.prelude.len() < MAX_CSS_PRELUDE_BYTES {
            scan.prelude.push(b as char);
        }
        *pos += 1;
    } else {
        let start = *pos;
        *pos += 1;
        while *pos < bytes.len() && (bytes[*pos] & 0xC0) == 0x80 {
            *pos += 1;
        }
        if scan.prelude.len() < MAX_CSS_PRELUDE_BYTES
            && let Ok(s) = std::str::from_utf8(&bytes[start..*pos])
        {
            scan.prelude.push_str(s);
        }
    }
}

fn is_grouping_at_rule(prelude: &str) -> bool {
    let lower = prelude.to_ascii_lowercase();
    lower.starts_with("@media")
        || lower.starts_with("@layer")
        || lower.starts_with("@supports")
        || lower.starts_with("@container")
        || lower.starts_with("@scope")
}
