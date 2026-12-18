//! Zero-grammar source-mapped Single File Component (SFC) extraction for `.astro`, `.vue`, and
//! `.svelte` files.
//!
//! Extracts script/frontmatter slices, template expressions, component/directive call references,
//! non-executable spans (comments, raw `<style>`, plain HTML text, static attributes), and
//! fail-open diagnostics with exact 1-based original line numbers and byte ranges.

mod attrs;
mod braces;
mod expr;

use std::ops::Range;

use super::ast::AstLang;

pub(crate) use expr::parse_sfc_expression;

/// Maximum SFC file size extracted; matches [`super::ast::MAX_AST_BYTES`].
pub(crate) const MAX_SFC_BYTES: usize = 1_048_576;

/// Supported SFC component dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfcDialect {
    Astro,
    Vue,
    Svelte,
}

/// An inline `<script>` or Astro frontmatter block mapped to its original byte range and 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfcScriptBlock {
    pub lang: AstLang,
    pub byte_start: usize,
    pub byte_end: usize,
    pub start_line: usize,
    pub is_frontmatter: bool,
}

/// A template expression (`{...}`, `{{...}}`, Vue directive value, Svelte block condition/expr)
/// mapped to its original byte range and 1-based starting line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfcTemplateExpr {
    pub byte_start: usize,
    pub byte_end: usize,
    pub start_line: usize,
    /// True for Vue event handler expressions (`@click="..."`, `v-on:click="..."`) that may hold statements.
    pub allow_statements: bool,
    /// True for spread attributes (`{...props}`).
    pub is_spread: bool,
    /// True for destructuring/parameter binding patterns with defaults or computed keys
    /// (e.g. `{ value = target() }`), parsed as arrow parameters `(<raw>) => {};`.
    pub is_binding_pattern: bool,
    /// Original byte sub-ranges inside an Astro `{...}` expression whose nested `<script>`/`<style>`
    /// bodies were extracted separately and must be space-masked during TSX parsing.
    pub masked_spans: Vec<Range<usize>>,
}

/// A template component tag (`<Badge />`, `<UI.Card />`, `<my-card />`) or Svelte callable
/// directive (`use:tooltip`, `transition:fade`) referencing a symbol at an exact 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfcComponentRef {
    pub receiver: Option<String>,
    pub name: String,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// A fail-open soundness diagnostic recorded at an exact 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfcFailOpen {
    pub kind: &'static str,
    pub line: usize,
}

/// Everything extracted from one `.astro`, `.vue`, or `.svelte` file.
#[derive(Debug, Clone)]
pub struct SfcDocument {
    pub dialect: SfcDialect,
    pub scripts: Vec<SfcScriptBlock>,
    pub expressions: Vec<SfcTemplateExpr>,
    pub component_refs: Vec<SfcComponentRef>,
    pub fail_open: Vec<SfcFailOpen>,
    /// Original byte ranges known to be non-executable (HTML comments, raw `<style>`/`<textarea>`/
    /// `<pre>`, data scripts, plain HTML text, static HTML tag/attribute text).
    pub non_exec_spans: Vec<Range<usize>>,
    /// True when the SFC had a structural parse error (unclosed fence/tag/comment/expression).
    pub malformed: bool,
}

impl SfcDocument {
    fn new(dialect: SfcDialect) -> Self {
        Self {
            dialect,
            scripts: Vec::new(),
            expressions: Vec::new(),
            component_refs: Vec::new(),
            fail_open: Vec::new(),
            non_exec_spans: Vec::new(),
            malformed: false,
        }
    }

    fn record_non_exec(&mut self, range: Range<usize>) {
        if range.start < range.end {
            self.non_exec_spans.push(range);
        }
    }

    fn record_malformed(&mut self, kind: &'static str, line: usize) {
        self.malformed = true;
        self.fail_open.push(SfcFailOpen { kind, line });
    }

    fn record_hazard(&mut self, kind: &'static str, line: usize) {
        self.fail_open.push(SfcFailOpen { kind, line });
    }
}

/// Returns the SFC dialect named by `path`'s extension, if any.
pub fn dialect_of(path: &str) -> Option<SfcDialect> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let (_, ext) = name.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "astro" => Some(SfcDialect::Astro),
        "vue" => Some(SfcDialect::Vue),
        "svelte" => Some(SfcDialect::Svelte),
        _ => None,
    }
}

/// Whether `path` is a supported SFC file (`.astro`, `.vue`, or `.svelte`).
pub fn is_sfc_path(path: &str) -> bool {
    dialect_of(path).is_some()
}

/// Precompute 0-based byte offsets where each 1-based line starts.
pub(crate) fn line_starts(content: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in content.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

/// Map a 0-based byte offset in `content` to its 1-based line number using precomputed `starts`.
pub(crate) fn line_at(starts: &[usize], offset: usize) -> usize {
    match starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}

/// Extract script blocks, template expressions, component references, non-executable spans, and
/// fail-open diagnostics from an `.astro`, `.vue`, or `.svelte` source file.
pub fn extract_sfc(path: &str, content: &str) -> Option<SfcDocument> {
    let dialect = dialect_of(path)?;
    let mut doc = SfcDocument::new(dialect);
    if content.len() > MAX_SFC_BYTES || content.as_bytes().contains(&0) {
        doc.record_malformed("oversized_or_binary", 1);
        return Some(doc);
    }

    let starts = line_starts(content);
    let bytes = content.as_bytes();
    let mut i = if content.starts_with('\u{FEFF}') { 3 } else { 0 };
    if i > 0 {
        doc.record_non_exec(0..i);
    }

    // Leading Astro frontmatter (`--- ... ---` after optional BOM and leading whitespace).
    if dialect == SfcDialect::Astro {
        let ws_start = i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if content[i..].starts_with("---") {
            doc.record_non_exec(ws_start..i);
            match parse_astro_frontmatter(content, i, &starts) {
                Ok((block, after, open_end, close_start)) => {
                    doc.record_non_exec(i..open_end);
                    doc.scripts.push(block);
                    doc.record_non_exec(close_start..after);
                    i = after;
                }
                Err((kind, line)) => {
                    doc.record_malformed(kind, line);
                    return Some(doc);
                }
            }
        } else {
            i = ws_start;
        }
    }

    let mut vue_template_depth = 0usize;
    let mut text_start: Option<usize> = None;

    while i < bytes.len() {
        // HTML comments `<!-- ... -->`.
        if content[i..].starts_with("<!--") {
            flush_plain_text(&mut doc, &mut text_start, i);
            if let Some(rel) = content[i + 4..].find("-->") {
                let end = i + 4 + rel + 3;
                doc.record_non_exec(i..end);
                i = end;
                continue;
            }
            doc.record_malformed("unclosed_comment", line_at(&starts, i));
            break;
        }

        // Markup tags `<...>`.
        if bytes[i] == b'<' {
            if content[i..].starts_with("<![CDATA[") {
                flush_plain_text(&mut doc, &mut text_start, i);
                if let Some(rel) = content[i + 9..].find("]]>") {
                    let end = i + 9 + rel + 3;
                    doc.record_non_exec(i..end);
                    i = end;
                    continue;
                }
                doc.record_malformed("unclosed_cdata", line_at(&starts, i));
                break;
            }
            if bytes.get(i + 1).is_some_and(|&b| b == b'!' || b == b'?') {
                flush_plain_text(&mut doc, &mut text_start, i);
                if let Some(end) = attrs::find_sfc_tag_close(content, i, false, false) {
                    doc.record_non_exec(i..end + 1);
                    i = end + 1;
                    continue;
                }
                doc.record_malformed("unclosed_markup_decl", line_at(&starts, i));
                break;
            }

            let tag_start = i;
            let closing = bytes.get(i + 1) == Some(&b'/');
            let name_start = i + 1 + usize::from(closing);
            let mut name_end = name_start;
            while bytes
                .get(name_end)
                .is_some_and(|&b| attrs::is_tag_name_byte(b))
            {
                name_end += 1;
            }

            if name_end > name_start {
                flush_plain_text(&mut doc, &mut text_start, tag_start);
                let tag = &content[name_start..name_end];

                // `<script ...>...</script>` block.
                if !closing && tag.eq_ignore_ascii_case("script") {
                    match handle_script_tag(content, tag_start, name_end, &starts, vue_template_depth, &mut doc) {
                        Some(next) => {
                            i = next;
                            continue;
                        }
                        None => break,
                    }
                }

                // Raw CSS `<style ...>...</style>` block. `<pre>` and `<textarea>` are scanned as
                // ordinary template markup because Vue/Astro/Svelte evaluate interpolations inside them.
                if !closing && tag.eq_ignore_ascii_case("style") {
                    match handle_style_tag(content, tag_start, name_end, tag, &starts, vue_template_depth, &mut doc) {
                        Some(next) => {
                            i = next;
                            continue;
                        }
                        None => break,
                    }
                }

                let allow_braces = dialect != SfcDialect::Vue;
                let allow_jsx = dialect == SfcDialect::Astro;
                let Some(open_end) = attrs::find_sfc_tag_close(content, tag_start, allow_braces, allow_jsx) else {
                    doc.record_malformed("unclosed_tag", line_at(&starts, tag_start));
                    break;
                };

                if dialect == SfcDialect::Vue && tag.eq_ignore_ascii_case("template") {
                    if closing {
                        vue_template_depth = vue_template_depth.saturating_sub(1);
                    } else {
                        if let Some(lang) = attrs::attribute_value(&content[tag_start..=open_end], "lang")
                            && !lang.trim().is_empty()
                            && !lang.trim().eq_ignore_ascii_case("html")
                        {
                            doc.record_hazard("unsupported_template_lang", line_at(&starts, tag_start));
                        }
                        vue_template_depth += 1;
                    }
                }

                if closing {
                    doc.record_non_exec(tag_start..open_end + 1);
                } else {
                    let in_template = dialect != SfcDialect::Vue || vue_template_depth > 0;
                    let recorded_comp = in_template
                        && attrs::record_component_or_special_tag(
                            tag,
                            tag_start,
                            name_start,
                            dialect,
                            &starts,
                            &mut doc,
                        );
                    if !recorded_comp {
                        doc.record_non_exec(tag_start..name_end);
                    } else {
                        doc.record_non_exec(tag_start..name_start);
                    }
                    attrs::scan_tag_attributes(
                        content,
                        name_end,
                        open_end,
                        tag,
                        dialect,
                        vue_template_depth,
                        &starts,
                        &mut doc,
                    );
                    doc.record_non_exec(open_end..open_end + 1);
                }

                i = open_end + 1;
                continue;
            }
        }

        // Template text interpolation `{expr}` (Astro/Svelte) or `{{ expr }}` (Vue).
        if bytes[i] == b'{'
            && (dialect != SfcDialect::Vue
                || (vue_template_depth > 0 && bytes.get(i + 1) == Some(&b'{')))
        {
            flush_plain_text(&mut doc, &mut text_start, i);
            i = expr::scan_brace_expression(content, i, dialect, false, &starts, &mut doc);
            continue;
        }

        if text_start.is_none() {
            text_start = Some(i);
        }
        i += content[i..].chars().next().map_or(1, char::len_utf8);
    }

    if !doc.malformed {
        flush_plain_text(&mut doc, &mut text_start, bytes.len());
    }
    Some(doc)
}

fn flush_plain_text(doc: &mut SfcDocument, text_start: &mut Option<usize>, end: usize) {
    if let Some(start) = text_start.take() {
        doc.record_non_exec(start..end);
    }
}

fn handle_script_tag(
    content: &str,
    tag_start: usize,
    name_end: usize,
    starts: &[usize],
    vue_template_depth: usize,
    doc: &mut SfcDocument,
) -> Option<usize> {
    let dialect = doc.dialect;
    let allow_braces = dialect != SfcDialect::Vue;
    let allow_jsx = dialect == SfcDialect::Astro;
    let Some(open_end) = attrs::find_sfc_tag_close(content, tag_start, allow_braces, allow_jsx) else {
        doc.record_malformed("unclosed_script", line_at(starts, tag_start));
        return None;
    };
    let open_tag = &content[tag_start..=open_end];
    doc.record_non_exec(tag_start..name_end);
    if dialect != SfcDialect::Vue {
        attrs::scan_tag_attributes(content, name_end, open_end, "script", dialect, vue_template_depth, starts, doc);
    } else {
        doc.record_non_exec(name_end..open_end);
    }
    doc.record_non_exec(open_end..open_end + 1);

    let self_closing = open_tag[..open_tag.len().saturating_sub(1)].trim_end().ends_with('/');
    let (inner_start, inner_end, next_i) = if self_closing {
        (open_end + 1, open_end + 1, open_end + 1)
    } else {
        let Some(close_start) = attrs::find_closing_tag(content, open_end + 1, "script") else {
            doc.record_malformed("unclosed_script", line_at(starts, tag_start));
            return None;
        };
        let Some(close_end) = attrs::find_sfc_tag_close(content, close_start, false, false) else {
            doc.record_malformed("unclosed_script", line_at(starts, close_start));
            return None;
        };
        doc.record_non_exec(close_start..close_end + 1);
        (open_end + 1, close_start, close_end + 1)
    };

    let script_type = attrs::attribute_value(open_tag, "type");
    let is_raw = dialect == SfcDialect::Astro && attrs::has_boolean_attr(open_tag, "is:raw");
    if is_raw || attrs::is_data_script_type(script_type) {
        doc.record_non_exec(inner_start..inner_end);
        return Some(next_i);
    }
    if let Some(src) = attrs::attribute_value(open_tag, "src")
        && !src.trim().is_empty()
    {
        doc.record_hazard("external_script", line_at(starts, tag_start));
    }
    let inner = &content[inner_start..inner_end];
    if inner.trim().is_empty() {
        doc.record_non_exec(inner_start..inner_end);
    } else {
        match attrs::script_lang(open_tag, dialect) {
            Ok(lang) => doc.scripts.push(SfcScriptBlock {
                lang,
                byte_start: inner_start,
                byte_end: inner_end,
                start_line: line_at(starts, inner_start),
                is_frontmatter: false,
            }),
            Err(_) => doc.record_malformed("unsupported_script_lang", line_at(starts, tag_start)),
        }
    }
    Some(next_i)
}

fn handle_style_tag(
    content: &str,
    tag_start: usize,
    name_end: usize,
    tag: &str,
    starts: &[usize],
    vue_template_depth: usize,
    doc: &mut SfcDocument,
) -> Option<usize> {
    let dialect = doc.dialect;
    let allow_braces = dialect != SfcDialect::Vue;
    let allow_jsx = dialect == SfcDialect::Astro;
    let Some(open_end) = attrs::find_sfc_tag_close(content, tag_start, allow_braces, allow_jsx) else {
        doc.record_malformed("unclosed_tag", line_at(starts, tag_start));
        return None;
    };
    doc.record_non_exec(tag_start..name_end);
    attrs::scan_tag_attributes(content, name_end, open_end, tag, dialect, vue_template_depth, starts, doc);
    doc.record_non_exec(open_end..open_end + 1);
    let open_tag = &content[tag_start..=open_end];
    if open_tag[..open_tag.len().saturating_sub(1)].trim_end().ends_with('/') {
        return Some(open_end + 1);
    }
    let Some(close_start) = attrs::find_closing_tag(content, open_end + 1, tag) else {
        doc.record_malformed("unclosed_tag", line_at(starts, tag_start));
        return None;
    };
    let Some(close_end) = attrs::find_sfc_tag_close(content, close_start, false, false) else {
        doc.record_malformed("unclosed_tag", line_at(starts, close_start));
        return None;
    };
    doc.record_non_exec(open_end + 1..close_end + 1);
    Some(close_end + 1)
}

fn parse_astro_frontmatter(
    content: &str,
    start: usize,
    starts: &[usize],
) -> Result<(SfcScriptBlock, usize, usize, usize), (&'static str, usize)> {
    let bytes = content.as_bytes();
    let mut p = start + 3;
    while bytes.get(p).is_some_and(|&b| b == b' ' || b == b'\t') {
        p += 1;
    }
    let body_start = if content[p..].starts_with("\r\n") {
        p + 2
    } else if bytes.get(p) == Some(&b'\n') {
        p + 1
    } else {
        return Err(("malformed_frontmatter", line_at(starts, start)));
    };
    let Some(close) = find_closing_frontmatter_fence(content, body_start) else {
        return Err(("unclosed_frontmatter", line_at(starts, start)));
    };
    let mut after = close + 3;
    while bytes.get(after).is_some_and(|&b| b == b' ' || b == b'\t') {
        after += 1;
    }
    if content[after..].starts_with("\r\n") {
        after += 2;
    } else if bytes.get(after) == Some(&b'\n') {
        after += 1;
    }
    let block = SfcScriptBlock {
        lang: AstLang::Tsx,
        byte_start: body_start,
        byte_end: close,
        start_line: line_at(starts, body_start),
        is_frontmatter: true,
    };
    Ok((block, after, body_start, close))
}

fn find_closing_frontmatter_fence(content: &str, from: usize) -> Option<usize> {
    let bytes = content.as_bytes();
    let is_fence_at = |pos: usize| -> bool {
        if !content[pos..].starts_with("---") {
            return false;
        }
        let mut p = pos + 3;
        while bytes.get(p).is_some_and(|&b| b == b' ' || b == b'\t') {
            p += 1;
        }
        matches!(bytes.get(p), None | Some(b'\n') | Some(b'\r'))
    };
    if is_fence_at(from) {
        return Some(from);
    }
    let mut i = from;
    let mut last_non_ws = 0u8;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                i = braces::skip_js_string(bytes, i);
                last_non_ws = b'"';
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && &bytes[i..i + 2] != b"*/" {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            b'/' if bytes.get(i.wrapping_sub(1)) != Some(&b'<') && braces::can_start_regex(last_non_ws) => {
                i = braces::skip_js_regex(bytes, i);
                last_non_ws = b'"';
            }
            b'\n' => {
                if is_fence_at(i + 1) {
                    return Some(i + 1);
                }
                i += 1;
            }
            b => {
                if !b.is_ascii_whitespace() {
                    last_non_ws = b;
                }
                i += 1;
            }
        }
    }
    None
}

#[cfg(test)]
#[path = "sfc_tests.rs"]
mod tests;
