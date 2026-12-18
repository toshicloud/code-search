//! Linear-time JSX-aware brace matching, JS string/regex skipping, and pure-binding detection for
//! [`super`].

use super::attrs::is_html_void_tag;

/// Maximum recursive descent depth for nested template interpolations (`${...}`) and JSX tag
/// attribute expressions (`<Tag prop={...}>`).
const MAX_NESTING_DEPTH: usize = 64;

enum Frame<'a> {
    Js {
        brace_depth: usize,
        prev_non_ws: u8,
        prev_was_arrow: bool,
        prev_allows_jsx_kw: bool,
    },
    JsxChildren {
        tag: Option<&'a [u8]>,
    },
}

/// Find the matching `}` for an opening `{` at `open`, respecting JS strings, template literals
/// (with nested `${...}`), line/block comments, regex literals, and — when `allow_jsx` is true —
/// JSX elements/fragments (`<li>{format(item)}</li>`, `<>...</>`) inside Astro expressions.
pub(super) fn braced_end(bytes: &[u8], open: usize, allow_jsx: bool) -> Option<usize> {
    if bytes.get(open) != Some(&b'{') {
        return None;
    }
    let mut budget = bytes.len().saturating_sub(open).saturating_mul(2).max(256);
    scan_braced(bytes, open + 1, true, allow_jsx, &mut budget, 0, None)
}

/// Collect the byte offsets of every un-self-closed HTML void tag's `>` inside an Astro template
/// expression `raw` (respecting JS strings/comments/regexes AND JSX text content such as
/// apostrophes in `<p>Don't forget<br>{target()}</p>`).
pub(super) fn astro_void_tag_gt_positions(raw: &str) -> Vec<usize> {
    let bytes = raw.as_bytes();
    let mut budget = bytes.len().saturating_mul(2).max(256);
    let mut gts = Vec::new();
    let _ = scan_braced(bytes, 0, false, true, &mut budget, 0, Some(&mut gts));
    gts.sort_unstable();
    gts.dedup();
    gts
}

fn scan_braced(
    bytes: &[u8],
    start: usize,
    stop_at_zero: bool,
    allow_jsx: bool,
    budget: &mut usize,
    rec_depth: usize,
    mut void_gts: Option<&mut Vec<usize>>,
) -> Option<usize> {
    if rec_depth > MAX_NESTING_DEPTH {
        return None;
    }
    let mut stack = vec![Frame::Js {
        brace_depth: 1,
        prev_non_ws: b'{',
        prev_was_arrow: false,
        prev_allows_jsx_kw: false,
    }];
    let mut i = start;
    while i < bytes.len() {
        let is_root = stack.len() == 1;
        match stack.last_mut()? {
            Frame::Js {
                brace_depth,
                prev_non_ws,
                prev_was_arrow,
                prev_allows_jsx_kw,
            } => {
                let b = bytes[i];
                match b {
                    b'\'' | b'"' | b'`' => {
                        i = skip_js_string_inner(bytes, i, allow_jsx, budget, rec_depth, void_gts.as_deref_mut());
                        *prev_non_ws = b'"';
                        *prev_was_arrow = false;
                        *prev_allows_jsx_kw = false;
                        continue;
                    }
                    b'/' if bytes.get(i + 1) == Some(&b'/') => {
                        i += 2;
                        while i < bytes.len() && bytes[i] != b'\n' {
                            i += 1;
                        }
                        continue;
                    }
                    b'/' if bytes.get(i + 1) == Some(&b'*') => {
                        i += 2;
                        while i + 1 < bytes.len() && &bytes[i..i + 2] != b"*/" {
                            i += 1;
                        }
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    b'/' if bytes.get(i.wrapping_sub(1)) != Some(&b'<')
                        && (can_start_regex(*prev_non_ws) || *prev_allows_jsx_kw) =>
                    {
                        i = skip_js_regex(bytes, i);
                        *prev_non_ws = b'"';
                        *prev_was_arrow = false;
                        *prev_allows_jsx_kw = false;
                        continue;
                    }
                    b'<' if allow_jsx
                        && (*prev_allows_jsx_kw
                            || (*prev_non_ws == b'>' && *prev_was_arrow)
                            || can_start_jsx_punct(*prev_non_ws)) =>
                    {
                        if bytes.get(i + 1) == Some(&b'>') {
                            *prev_non_ws = b')';
                            *prev_was_arrow = false;
                            *prev_allows_jsx_kw = false;
                            stack.push(Frame::JsxChildren { tag: None });
                            i += 2;
                            continue;
                        }
                        if let Some((gt, tag_bytes, self_closing)) =
                            try_scan_jsx_open_tag(bytes, i, budget, rec_depth, void_gts.as_deref_mut())
                        {
                            *prev_non_ws = b')';
                            *prev_was_arrow = false;
                            *prev_allows_jsx_kw = false;
                            if tag_bytes.eq_ignore_ascii_case(b"script")
                                || tag_bytes.eq_ignore_ascii_case(b"style")
                            {
                                if self_closing {
                                    i = gt + 1;
                                    continue;
                                }
                                i = skip_jsx_raw_tag_body(bytes, gt + 1, tag_bytes)?;
                                continue;
                            }
                            if !self_closing && is_html_void_bytes(tag_bytes) {
                                if let Some(gts) = void_gts.as_deref_mut() {
                                    gts.push(gt);
                                }
                                i = gt + 1;
                                continue;
                            }
                            if self_closing {
                                i = gt + 1;
                                continue;
                            }
                            stack.push(Frame::JsxChildren { tag: Some(tag_bytes) });
                            i = gt + 1;
                            continue;
                        }
                        *prev_non_ws = b'<';
                        *prev_was_arrow = false;
                        *prev_allows_jsx_kw = false;
                    }
                    b'{' => {
                        *brace_depth += 1;
                        *prev_non_ws = b'{';
                        *prev_was_arrow = false;
                        *prev_allows_jsx_kw = false;
                    }
                    b'}' => {
                        if *brace_depth == 1 && is_root {
                            if stop_at_zero {
                                return Some(i);
                            }
                            *prev_non_ws = b'}';
                            *prev_was_arrow = false;
                            *prev_allows_jsx_kw = false;
                        } else {
                            *brace_depth -= 1;
                            if *brace_depth == 0 {
                                stack.pop();
                                i += 1;
                                continue;
                            }
                            *prev_non_ws = b'}';
                            *prev_was_arrow = false;
                            *prev_allows_jsx_kw = false;
                        }
                    }
                    b if b.is_ascii_alphabetic() || b == b'_' || b == b'$' => {
                        let start = i;
                        i += 1;
                        while bytes
                            .get(i)
                            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$')
                        {
                            i += 1;
                        }
                        *prev_allows_jsx_kw = is_jsx_prefix_keyword(&bytes[start..i]);
                        *prev_non_ws = bytes[i - 1];
                        *prev_was_arrow = false;
                        continue;
                    }
                    b'>' => {
                        *prev_was_arrow = i > 0 && bytes[i - 1] == b'=';
                        *prev_non_ws = b'>';
                        *prev_allows_jsx_kw = false;
                    }
                    b if b.is_ascii_whitespace() => {}
                    b => {
                        *prev_non_ws = b;
                        *prev_was_arrow = false;
                        *prev_allows_jsx_kw = false;
                    }
                }
                i += 1;
            }
            Frame::JsxChildren { tag } => {
                let expected_tag = *tag;
                match bytes[i] {
                    b'{' => {
                        stack.push(Frame::Js {
                            brace_depth: 1,
                            prev_non_ws: b'{',
                            prev_was_arrow: false,
                            prev_allows_jsx_kw: false,
                        });
                        i += 1;
                    }
                    b'<' => {
                        if bytes[i..].starts_with(b"<!--") {
                            let end_rel = bytes[i + 4..]
                                .windows(3)
                                .position(|w| w == b"-->")?;
                            i = i + 4 + end_rel + 3;
                            continue;
                        }
                        if bytes.get(i + 1) == Some(&b'/') {
                            let name_start = i + 2;
                            let mut name_end = name_start;
                            while bytes.get(name_end).is_some_and(|&c| is_jsx_tag_name_byte(c)) {
                                name_end += 1;
                            }
                            let mut p = name_end;
                            while bytes.get(p).is_some_and(u8::is_ascii_whitespace) {
                                p += 1;
                            }
                            if bytes.get(p) == Some(&b'>') {
                                let close_name = &bytes[name_start..name_end];
                                let matches = match expected_tag {
                                    None => close_name.is_empty(),
                                    Some(open_name) => close_name.eq_ignore_ascii_case(open_name),
                                };
                                if matches {
                                    stack.pop();
                                    i = p + 1;
                                    continue;
                                }
                                return None;
                            }
                            i += 1;
                            continue;
                        }
                        if bytes.get(i + 1) == Some(&b'>') {
                            stack.push(Frame::JsxChildren { tag: None });
                            i += 2;
                            continue;
                        }
                        if let Some((gt, child_tag, self_closing)) =
                            try_scan_jsx_open_tag(bytes, i, budget, rec_depth, void_gts.as_deref_mut())
                        {
                            if child_tag.eq_ignore_ascii_case(b"script")
                                || child_tag.eq_ignore_ascii_case(b"style")
                            {
                                if self_closing {
                                    i = gt + 1;
                                    continue;
                                }
                                i = skip_jsx_raw_tag_body(bytes, gt + 1, child_tag)?;
                                continue;
                            }
                            if !self_closing && is_html_void_bytes(child_tag) {
                                if let Some(gts) = void_gts.as_deref_mut() {
                                    gts.push(gt);
                                }
                                i = gt + 1;
                                continue;
                            }
                            if !self_closing {
                                stack.push(Frame::JsxChildren { tag: Some(child_tag) });
                            }
                            i = gt + 1;
                            continue;
                        }
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
        }
    }
    None
}

fn try_scan_jsx_open_tag<'a>(
    bytes: &'a [u8],
    lt: usize,
    budget: &mut usize,
    rec_depth: usize,
    mut void_gts: Option<&mut Vec<usize>>,
) -> Option<(usize, &'a [u8], bool)> {
    if *budget == 0 || rec_depth >= MAX_NESTING_DEPTH {
        return None;
    }
    let saved_void_len = void_gts.as_ref().map(|v| v.len());
    let fail = |gts: Option<&mut Vec<usize>>| {
        if let (Some(v), Some(len)) = (gts, saved_void_len) {
            v.truncate(len);
        }
        None
    };
    let name_start = lt + 1;
    let first = *bytes.get(name_start)?;
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
        return None;
    }
    let mut name_end = name_start + 1;
    while bytes.get(name_end).is_some_and(|&c| is_jsx_tag_name_byte(c)) {
        name_end += 1;
    }
    let tag_bytes = &bytes[name_start..name_end];
    let mut p = name_end;
    while p < bytes.len() {
        if *budget == 0 {
            return fail(void_gts);
        }
        *budget -= 1;
        match bytes[p] {
            b if b.is_ascii_whitespace() => p += 1,
            b'>' => return Some((p, tag_bytes, false)),
            b'/' if bytes.get(p + 1) == Some(&b'>') => return Some((p + 1, tag_bytes, true)),
            b'{' => {
                let Some(end) = scan_braced(bytes, p + 1, true, true, budget, rec_depth + 1, void_gts.as_deref_mut())
                else {
                    return fail(void_gts);
                };
                p = end + 1;
            }
            b if is_jsx_attr_name_start(b) => {
                p += 1;
                while bytes.get(p).is_some_and(|&c| is_jsx_attr_name_byte(c)) {
                    p += 1;
                }
                while bytes.get(p).is_some_and(u8::is_ascii_whitespace) {
                    p += 1;
                }
                if bytes.get(p) == Some(&b'=') {
                    p += 1;
                    while bytes.get(p).is_some_and(u8::is_ascii_whitespace) {
                        p += 1;
                    }
                    match bytes.get(p).copied() {
                        Some(q @ (b'"' | b'\'')) => {
                            p += 1;
                            while p < bytes.len() && bytes[p] != q {
                                p += 1;
                            }
                            if p >= bytes.len() {
                                return fail(void_gts);
                            }
                            p += 1;
                        }
                        Some(b'{') => {
                            let Some(end) =
                                scan_braced(bytes, p + 1, true, true, budget, rec_depth + 1, void_gts.as_deref_mut())
                            else {
                                return fail(void_gts);
                            };
                            p = end + 1;
                        }
                        _ => return fail(void_gts),
                    }
                }
            }
            _ => return fail(void_gts),
        }
    }
    fail(void_gts)
}

fn skip_jsx_raw_tag_body(bytes: &[u8], body_start: usize, tag_bytes: &[u8]) -> Option<usize> {
    let mut pos = body_start;
    let close_len = 2 + tag_bytes.len();
    while pos + close_len <= bytes.len() {
        let rel = bytes[pos..].windows(2).position(|w| w == b"</")?;
        let idx = pos + rel;
        let name_start = idx + 2;
        let name_end = name_start + tag_bytes.len();
        if name_end <= bytes.len()
            && bytes[name_start..name_end].eq_ignore_ascii_case(tag_bytes)
            && bytes
                .get(name_end)
                .is_none_or(|&b| b.is_ascii_whitespace() || b == b'>')
        {
            let mut p = name_end;
            while bytes.get(p).is_some_and(u8::is_ascii_whitespace) {
                p += 1;
            }
            if bytes.get(p) == Some(&b'>') {
                return Some(p + 1);
            }
        }
        pos = idx + 2;
    }
    None
}

fn is_jsx_tag_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'$')
}

fn is_jsx_attr_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || matches!(b, b'_' | b'$' | b':')
}

fn is_jsx_attr_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.' | b'$')
}

fn is_html_void_bytes(tag: &[u8]) -> bool {
    std::str::from_utf8(tag).is_ok_and(is_html_void_tag)
}

fn can_start_jsx_punct(prev: u8) -> bool {
    matches!(
        prev,
        0 | b'(' | b'[' | b'{' | b',' | b';' | b':' | b'=' | b'!' | b'?' | b'&' | b'|'
    )
}

fn is_jsx_prefix_keyword(ident: &[u8]) -> bool {
    matches!(
        ident,
        b"return"
            | b"yield"
            | b"await"
            | b"case"
            | b"throw"
            | b"default"
            | b"else"
            | b"in"
            | b"of"
            | b"typeof"
            | b"void"
            | b"delete"
            | b"new"
    )
}

pub(super) fn can_start_regex(prev: u8) -> bool {
    matches!(
        prev,
        0 | b'('
            | b'['
            | b'{'
            | b','
            | b';'
            | b':'
            | b'='
            | b'!'
            | b'?'
            | b'&'
            | b'|'
            | b'^'
            | b'~'
            | b'+'
            | b'-'
            | b'*'
            | b'%'
            | b'<'
            | b'>'
    )
}

pub(super) fn skip_js_regex(bytes: &[u8], open: usize) -> usize {
    let mut i = open + 1;
    let mut in_class = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = (i + 2).min(bytes.len()),
            b'[' => {
                in_class = true;
                i += 1;
            }
            b']' if in_class => {
                in_class = false;
                i += 1;
            }
            b'/' if !in_class => return i + 1,
            b'\n' => return i,
            _ => i += 1,
        }
    }
    bytes.len()
}

pub(super) fn skip_js_string(bytes: &[u8], open: usize) -> usize {
    let mut budget = bytes.len().saturating_sub(open).saturating_mul(2).max(256);
    skip_js_string_inner(bytes, open, false, &mut budget, 0, None)
}

fn skip_js_string_inner(
    bytes: &[u8],
    open: usize,
    allow_jsx: bool,
    budget: &mut usize,
    rec_depth: usize,
    mut void_gts: Option<&mut Vec<usize>>,
) -> usize {
    let quote = bytes[open];
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = (i + 2).min(bytes.len()),
            b if b == quote => return i + 1,
            b'$' if quote == b'`' && bytes.get(i + 1) == Some(&b'{') => {
                if let Some(end) =
                    scan_braced(bytes, i + 2, true, allow_jsx, budget, rec_depth + 1, void_gts.as_deref_mut())
                {
                    i = end + 1;
                } else {
                    return bytes.len();
                }
            }
            _ => i += 1,
        }
    }
    bytes.len()
}

/// Whether a JS/TS destructuring/parameter binding pattern is provably free of executable
/// initializers or computed keys (such as `{ value = target() }` or `{ [target()]: v }`).
pub(super) fn is_pure_binding_pattern(pattern: &str) -> bool {
    let mut brace_depth = 0usize;
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'=' | b'(' | b')' | b'`' | b'\'' | b'"' => return false,
            b'/' if bytes.get(i + 1).is_some_and(|&c| c == b'/' || c == b'*') => return false,
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'[' if brace_depth > 0 => return false,
            _ => {}
        }
        i += 1;
    }
    true
}
