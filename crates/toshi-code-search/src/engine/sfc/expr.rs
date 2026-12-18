//! Template brace-expression scanning, Svelte/Astro/Vue expression normalization, and
//! source-mapped TSX parsing for [`super`].

use std::ops::Range;

use tree_sitter::{Parser, Tree};

use super::attrs::{
    attribute_value, find_closing_tag, find_sfc_tag_close, has_boolean_attr, is_data_script_type, script_lang,
};
use super::braces::{astro_void_tag_gt_positions, braced_end, is_pure_binding_pattern, skip_js_string};
use super::{SfcDialect, SfcDocument, SfcScriptBlock, SfcTemplateExpr, line_at};
use crate::engine::ast::AstLang;

/// A parsed template expression with exact reverse mapping from virtual UTF-8 byte offsets back
/// to the original SFC file's 0-based byte offset and 1-based line number.
pub(crate) struct ParsedSfcExpr {
    pub virtual_src: String,
    pub tree: Tree,
    prefix_len: usize,
    body_len: usize,
    orig_start: usize,
    inserted_slashes: Vec<usize>,
}

impl ParsedSfcExpr {
    /// Map a virtual byte offset back to its exact 0-based byte offset in the original SFC file.
    pub fn map_byte(&self, virtual_byte: usize) -> Option<usize> {
        let rel = virtual_byte.checked_sub(self.prefix_len)?;
        if rel >= self.body_len {
            return None;
        }
        if self.inserted_slashes.binary_search(&rel).is_ok() {
            return None;
        }
        let inserted_before = self.inserted_slashes.partition_point(|&pos| pos < rel);
        Some(self.orig_start + (rel - inserted_before))
    }

    /// Map a virtual byte offset directly to its exact 1-based line in the original SFC file.
    pub fn map_line(&self, virtual_byte: usize, orig_starts: &[usize]) -> Option<usize> {
        let orig = self.map_byte(virtual_byte)?;
        Some(line_at(orig_starts, orig))
    }
}

/// Find `needle` at bracket/paren/brace depth 0 outside JS strings.
fn top_level_find(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > bytes.len() {
        return None;
    }
    let mut i = 0usize;
    let mut depth = 0usize;
    while i + needle.len() <= bytes.len() {
        if depth == 0 && &bytes[i..i + needle.len()] == needle {
            return Some(i);
        }
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = skip_js_string(bytes, i);
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn scan_brace_expression(
    content: &str,
    open: usize,
    dialect: SfcDialect,
    in_tag_attr: bool,
    starts: &[usize],
    doc: &mut SfcDocument,
) -> usize {
    let is_vue = dialect == SfcDialect::Vue;
    let brace_open = open + usize::from(is_vue);
    let expr_line = line_at(starts, open);

    // Svelte closing block (`{/if}`, `{/each}`, `{/await}`, `{/key}`, `{/snippet}`).
    if dialect == SfcDialect::Svelte
        && let Some(tail) = content[brace_open + 1..].strip_prefix('/')
        && let Some(end) = tail.find('}')
        && matches!(tail[..end].trim(), "if" | "each" | "await" | "key" | "snippet")
    {
        let after = brace_open + 2 + end + 1;
        doc.record_non_exec(open..after);
        return after;
    }

    let allow_jsx = dialect == SfcDialect::Astro;
    let Some(end) = braced_end(content.as_bytes(), brace_open, allow_jsx) else {
        doc.record_malformed("unclosed_expr", expr_line);
        return content.len();
    };
    if is_vue && content.as_bytes().get(end + 1) != Some(&b'}') {
        doc.record_malformed("unclosed_mustache", expr_line);
        return end + 1;
    }

    let start = brace_open + 1;
    let close_end = end + 1 + usize::from(is_vue);
    let body = &content[start..end];
    doc.record_non_exec(open..start);
    doc.record_non_exec(end..close_end);

    if dialect == SfcDialect::Astro && body.contains("set:html") {
        doc.record_hazard("set:html", expr_line);
    }

    if dialect == SfcDialect::Svelte && body.starts_with(['#', ':', '@', '/']) {
        scan_svelte_special_block(content, start, end, body, expr_line, starts, doc);
        return close_end;
    }

    let is_spread = in_tag_attr && body.trim_start().starts_with("...");
    let masked_spans = if dialect == SfcDialect::Astro {
        extract_embedded_astro_scripts_and_styles(content, start..end, starts, doc)
    } else {
        Vec::new()
    };
    doc.expressions.push(SfcTemplateExpr {
        byte_start: start,
        byte_end: end,
        start_line: line_at(starts, start),
        allow_statements: false,
        is_spread,
        is_binding_pattern: false,
        masked_spans,
    });
    close_end
}

fn scan_svelte_special_block(
    content: &str,
    start: usize,
    end: usize,
    body: &str,
    expr_line: usize,
    starts: &[usize],
    doc: &mut SfcDocument,
) {
    let push_expr = |doc: &mut SfcDocument, s: usize, e: usize| {
        if s < e && !content[s..e].trim().is_empty() {
            doc.expressions.push(SfcTemplateExpr {
                byte_start: s,
                byte_end: e,
                start_line: line_at(starts, s),
                allow_statements: false,
                is_spread: false,
                is_binding_pattern: false,
                masked_spans: Vec::new(),
            });
        }
    };
    let record_or_push_binding = |doc: &mut SfcDocument, s: usize, e: usize| {
        if s >= e {
            return;
        }
        let binding = &content[s..e];
        if binding.trim().is_empty() || is_pure_binding_pattern(binding) {
            doc.record_non_exec(s..e);
        } else {
            doc.expressions.push(SfcTemplateExpr {
                byte_start: s,
                byte_end: e,
                start_line: line_at(starts, s),
                allow_statements: false,
                is_spread: false,
                is_binding_pattern: true,
                masked_spans: Vec::new(),
            });
        }
    };

    if let Some(rest) = body.strip_prefix("#each ") {
        let expr_start = start + "#each ".len();
        doc.record_non_exec(start..expr_start);
        if let Some(sep) = top_level_find(rest.as_bytes(), b" as ") {
            let expr_end = expr_start + sep;
            push_expr(doc, expr_start, expr_end);
            let after_as = &rest[sep + 4..];
            let after_as_offset = expr_end + 4;
            doc.record_non_exec(expr_end..after_as_offset);
            if let Some(key_open) = top_level_find(after_as.as_bytes(), b"(")
                && let Some(key_close) = after_as.rfind(')')
                && key_close > key_open
            {
                record_or_push_binding(doc, after_as_offset, after_as_offset + key_open);
                doc.record_non_exec(after_as_offset + key_open..after_as_offset + key_open + 1);
                push_expr(doc, after_as_offset + key_open + 1, after_as_offset + key_close);
                doc.record_non_exec(after_as_offset + key_close..end);
            } else {
                record_or_push_binding(doc, after_as_offset, end);
            }
        } else {
            push_expr(doc, expr_start, end);
        }
        return;
    }
    if let Some(rest) = body.strip_prefix("#await ") {
        let expr_start = start + "#await ".len();
        doc.record_non_exec(start..expr_start);
        if let Some((sep, kw_len)) = top_level_find(rest.as_bytes(), b" then ")
            .map(|p| (p, 6))
            .or_else(|| top_level_find(rest.as_bytes(), b" catch ").map(|p| (p, 7)))
        {
            let expr_end = expr_start + sep;
            push_expr(doc, expr_start, expr_end);
            doc.record_non_exec(expr_end..expr_end + kw_len);
            record_or_push_binding(doc, expr_end + kw_len, end);
        } else {
            push_expr(doc, expr_start, end);
        }
        return;
    }
    if let Some(rest) = body.strip_prefix(":then") {
        let kw_end = start + ":then".len();
        doc.record_non_exec(start..kw_end);
        if !rest.trim().is_empty() {
            record_or_push_binding(doc, kw_end, end);
        } else {
            doc.record_non_exec(kw_end..end);
        }
        return;
    }
    if let Some(rest) = body.strip_prefix(":catch") {
        let kw_end = start + ":catch".len();
        doc.record_non_exec(start..kw_end);
        if !rest.trim().is_empty() {
            record_or_push_binding(doc, kw_end, end);
        } else {
            doc.record_non_exec(kw_end..end);
        }
        return;
    }
    if let Some(rest) = body.strip_prefix("#snippet") {
        if let Some(open_p) = rest.find('(')
            && let Some(close_p) = rest.rfind(')')
            && close_p > open_p
        {
            let params_start = start + "#snippet".len() + open_p + 1;
            let params_end = start + "#snippet".len() + close_p;
            doc.record_non_exec(start..params_start);
            record_or_push_binding(doc, params_start, params_end);
            doc.record_non_exec(params_end..end);
        } else {
            doc.record_non_exec(start..end);
        }
        return;
    }
    if let Some(rest) = body.strip_prefix("@const") {
        let kw_end = start + "@const".len();
        if let Some(eq) = top_level_find(rest.as_bytes(), b"=") {
            let eq_pos = kw_end + eq;
            let rhs_start = eq_pos + 1;
            doc.record_non_exec(start..kw_end);
            record_or_push_binding(doc, kw_end, eq_pos);
            doc.record_non_exec(eq_pos..rhs_start);
            push_expr(doc, rhs_start, end);
        } else {
            doc.record_non_exec(start..end);
        }
        return;
    }
    if let Some(rest) = body.strip_prefix("@html") {
        doc.record_hazard("@html", expr_line);
        let rhs_start = start + "@html".len();
        doc.record_non_exec(start..rhs_start);
        if !rest.trim().is_empty() {
            push_expr(doc, rhs_start, end);
        }
        return;
    }
    if let Some(rest) = body.strip_prefix(":else") {
        let trimmed = rest.trim_start();
        if let Some(cond) = trimmed.strip_prefix("if")
            && cond.as_bytes().first().is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
        {
            let cond_start = end - cond.len();
            doc.record_non_exec(start..cond_start);
            push_expr(doc, cond_start, end);
        } else {
            doc.record_non_exec(start..end);
        }
        return;
    }
    for prefix in ["#if", "#key", "@render", "@debug"] {
        if let Some(rest) = body.strip_prefix(prefix)
            && rest.as_bytes().first().is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
        {
            let expr_start = start + prefix.len();
            doc.record_non_exec(start..expr_start);
            push_expr(doc, expr_start, end);
            return;
        }
    }
    doc.record_non_exec(start..end);
}

fn extract_embedded_astro_scripts_and_styles(
    content: &str,
    expr_range: Range<usize>,
    starts: &[usize],
    doc: &mut SfcDocument,
) -> Vec<Range<usize>> {
    let mut masked = Vec::new();
    let bytes = content.as_bytes();
    let mut i = expr_range.start;
    let end = expr_range.end.min(bytes.len());
    while i < end {
        match bytes[i] {
            b'\'' | b'"' | b'`' => i = skip_js_string(bytes, i).min(end),
            b'/' if i + 1 < end && bytes[i + 1] == b'/' => {
                i += 2;
                while i < end && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < end && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < end && &bytes[i..i + 2] != b"*/" {
                    i += 1;
                }
                i = (i + 2).min(end);
            }
            b'<' => {
                let mut name_end = i + 1;
                while name_end < end && bytes[name_end].is_ascii_alphabetic() {
                    name_end += 1;
                }
                let tag = &content[i + 1..name_end];
                if (tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("style"))
                    && bytes
                        .get(name_end)
                        .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
                    && let Some(open_end) = find_sfc_tag_close(content, i, true, true)
                    && open_end < end
                {
                    let open_tag = &content[i..=open_end];
                    let self_closing = open_tag[..open_tag.len().saturating_sub(1)].trim_end().ends_with('/');
                    if !self_closing
                        && let Some(close_start) = find_closing_tag(content, open_end + 1, tag)
                        && close_start < end
                        && let Some(close_end) = find_sfc_tag_close(content, close_start, false, false)
                        && close_end < end
                    {
                        let inner_start = open_end + 1;
                        let inner_end = close_start;
                        if inner_end > inner_start {
                            masked.push(inner_start..inner_end);
                        }
                        if tag.eq_ignore_ascii_case("script") {
                            let script_type = attribute_value(open_tag, "type");
                            let is_raw = has_boolean_attr(open_tag, "is:raw");
                            if !is_raw && !is_data_script_type(script_type) {
                                if let Some(src) = attribute_value(open_tag, "src")
                                    && !src.trim().is_empty()
                                {
                                    doc.record_hazard("external_script", line_at(starts, i));
                                }
                                let inner = &content[inner_start..inner_end];
                                if !inner.trim().is_empty() {
                                    match script_lang(open_tag, SfcDialect::Astro) {
                                        Ok(lang) => doc.scripts.push(SfcScriptBlock {
                                            lang,
                                            byte_start: inner_start,
                                            byte_end: inner_end,
                                            start_line: line_at(starts, inner_start),
                                            is_frontmatter: false,
                                        }),
                                        Err(_) => doc.record_malformed("unsupported_script_lang", line_at(starts, i)),
                                    }
                                }
                            }
                        }
                        i = close_end + 1;
                        continue;
                    }
                }
                i += 1;
            }
            _ => i += content[i..end].chars().next().map_or(1, char::len_utf8),
        }
    }
    masked
}

/// Parse one [`SfcTemplateExpr`] with `parser` (configured for TSX) and return an exact
/// virtual-to-original byte mapper. Returns `None` if parsing fails or produces syntax errors.
pub(crate) fn parse_sfc_expression(
    parser: &mut Parser,
    original: &str,
    expr: &SfcTemplateExpr,
    dialect: SfcDialect,
) -> Option<ParsedSfcExpr> {
    let raw_slice = original.get(expr.byte_start..expr.byte_end)?;
    let masked_owned;
    let raw = if expr.masked_spans.is_empty() {
        raw_slice
    } else {
        let mut buf = raw_slice.as_bytes().to_vec();
        for span in &expr.masked_spans {
            let rel_start = span.start.saturating_sub(expr.byte_start).min(buf.len());
            let rel_end = span.end.saturating_sub(expr.byte_start).min(buf.len());
            for byte in &mut buf[rel_start..rel_end] {
                if *byte != b'\n' && *byte != b'\r' {
                    *byte = b' ';
                }
            }
        }
        masked_owned = String::from_utf8(buf).ok()?;
        masked_owned.as_str()
    };

    if raw.trim().is_empty() {
        return parse_wrapped_tsx(parser, "", "{\n", "\n}", expr.byte_start, Vec::new());
    }
    if expr.is_binding_pattern {
        return parse_wrapped_tsx(parser, raw, "(\n", "\n) => {};", expr.byte_start, Vec::new());
    }
    let trimmed = raw.trim_start();
    if expr.is_spread || trimmed.starts_with("...") {
        if let Some(parsed) = parse_wrapped_tsx(parser, raw, "({\n", "\n});", expr.byte_start, Vec::new()) {
            return Some(parsed);
        }
        if dialect == SfcDialect::Astro {
            let (norm, slashes) = normalize_astro_void_tags(raw);
            if !slashes.is_empty() {
                return parse_wrapped_tsx(parser, &norm, "({\n", "\n});", expr.byte_start, slashes);
            }
        }
        return None;
    }

    if let Some(parsed) = parse_wrapped_tsx(parser, raw, "(\n", "\n);", expr.byte_start, Vec::new()) {
        return Some(parsed);
    }
    let is_comment_only = trimmed.starts_with("/*") || trimmed.starts_with("//");
    if (expr.allow_statements || is_comment_only)
        && let Some(parsed) = parse_wrapped_tsx(parser, raw, "{\n", "\n}", expr.byte_start, Vec::new())
    {
        return Some(parsed);
    }
    if dialect == SfcDialect::Astro {
        let (norm, slashes) = normalize_astro_void_tags(raw);
        if !slashes.is_empty() {
            return parse_wrapped_tsx(parser, &norm, "(\n", "\n);", expr.byte_start, slashes);
        }
    }
    None
}

fn parse_wrapped_tsx(
    parser: &mut Parser,
    body: &str,
    prefix: &str,
    suffix: &str,
    orig_start: usize,
    inserted_slashes: Vec<usize>,
) -> Option<ParsedSfcExpr> {
    let mut virtual_src = String::with_capacity(prefix.len() + body.len() + suffix.len());
    virtual_src.push_str(prefix);
    virtual_src.push_str(body);
    virtual_src.push_str(suffix);

    parser.reset();
    parser.set_language(&AstLang::Tsx.grammar()).ok()?;
    let tree = parser.parse(&virtual_src, None)?;
    parser.reset();
    if tree.root_node().has_error() {
        return None;
    }
    Some(ParsedSfcExpr {
        virtual_src,
        tree,
        prefix_len: prefix.len(),
        body_len: body.len(),
        orig_start,
        inserted_slashes,
    })
}

fn normalize_astro_void_tags(raw: &str) -> (String, Vec<usize>) {
    let gts = astro_void_tag_gt_positions(raw);
    if gts.is_empty() {
        return (raw.to_owned(), Vec::new());
    }
    let mut out = String::with_capacity(raw.len() + gts.len());
    let mut inserted = Vec::with_capacity(gts.len());
    let mut last = 0usize;
    for gt in gts {
        if gt >= last && gt < raw.len() && raw.is_char_boundary(gt) {
            out.push_str(&raw[last..gt]);
            inserted.push(out.len());
            out.push('/');
            last = gt;
        }
    }
    out.push_str(&raw[last..]);
    (out, inserted)
}
