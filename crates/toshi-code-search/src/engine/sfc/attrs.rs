//! Tag, attribute, component-tag, and directive scanning helpers for [`super`].

use super::braces::{braced_end, is_pure_binding_pattern};
use super::expr::scan_brace_expression;
use super::{SfcComponentRef, SfcDialect, SfcDocument, SfcTemplateExpr, line_at};
use crate::engine::ast::AstLang;

pub(super) fn is_tag_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_' | b'$' | b'.')
}

pub(super) fn is_html_void_tag(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

pub(super) fn is_data_script_type(script_type: Option<&str>) -> bool {
    let Some(ty) = script_type else {
        return false;
    };
    let lower = ty.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    !matches!(
        lower.as_str(),
        "module"
            | "text/javascript"
            | "application/javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/typescript"
            | "application/typescript"
            | "text/jsx"
            | "text/tsx"
    )
}

pub(super) fn script_lang(open_tag: &str, dialect: SfcDialect) -> Result<AstLang, String> {
    let Some(raw) = attribute_value(open_tag, "lang") else {
        return Ok(if dialect == SfcDialect::Astro {
            AstLang::TypeScript
        } else {
            AstLang::JavaScript
        });
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "ts" | "typescript" => Ok(AstLang::TypeScript),
        "tsx" => Ok(AstLang::Tsx),
        "js" | "javascript" | "jsx" | "" => Ok(AstLang::JavaScript),
        other => Err(other.to_owned()),
    }
}

pub(super) fn attribute_value<'a>(open_tag: &'a str, name: &str) -> Option<&'a str> {
    let bytes = open_tag.as_bytes();
    let mut i = 1usize; // skip '<'
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/' {
        i += 1;
    }
    while i < bytes.len() {
        let iter_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        if bytes[i] == b'{' {
            if let Some(end) = braced_end(bytes, i, true) {
                i = end + 1;
                continue;
            }
            break;
        }
        let attr_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !b"=>/".contains(&bytes[i]) {
            i += 1;
        }
        let attr = &open_tag[attr_start..i];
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
                let val = &open_tag[vstart..i];
                if i < bytes.len() {
                    i += 1;
                }
                Some(val)
            } else if bytes.get(i) == Some(&b'{') {
                if let Some(end) = braced_end(bytes, i, true) {
                    i = end + 1;
                } else {
                    break;
                }
                None
            } else {
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                Some(&open_tag[vstart..i])
            }
        } else {
            None
        };
        if !attr.is_empty() && attr.eq_ignore_ascii_case(name) {
            return value;
        }
        if i == iter_start {
            i += 1;
        }
    }
    None
}

pub(super) fn has_boolean_attr(open_tag: &str, attr_name: &str) -> bool {
    let lower = open_tag.to_ascii_lowercase();
    let needle = attr_name.to_ascii_lowercase();
    lower.match_indices(&needle).any(|(pos, _)| {
        let before_ok = pos > 0 && open_tag.as_bytes()[pos - 1].is_ascii_whitespace();
        let after = open_tag.as_bytes().get(pos + needle.len());
        let after_ok = matches!(after, None | Some(b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/' | b'='));
        before_ok && after_ok
    })
}

pub(super) fn find_sfc_tag_close(
    content: &str,
    from: usize,
    allow_braces: bool,
    allow_jsx: bool,
) -> Option<usize> {
    let bytes = content.as_bytes();
    let mut i = from;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => {
                quote = Some(b);
                i += 1;
            }
            b'{' if allow_braces => {
                let end = braced_end(bytes, i, allow_jsx)?;
                i = end + 1;
            }
            b'>' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

pub(super) fn find_closing_tag(content: &str, from: usize, tag_name: &str) -> Option<usize> {
    let bytes = content.as_bytes();
    let needle = format!("</{tag_name}");
    let needle_bytes = needle.as_bytes();
    let mut pos = from;
    while pos + needle_bytes.len() <= bytes.len() {
        let rel = bytes[pos..]
            .windows(needle_bytes.len())
            .position(|w| w.eq_ignore_ascii_case(needle_bytes))?;
        let idx = pos + rel;
        let after = bytes.get(idx + needle_bytes.len());
        if matches!(after, Some(b'>' | b' ' | b'\t' | b'\n' | b'\r')) {
            return Some(idx);
        }
        pos = idx + needle_bytes.len();
    }
    None
}

/// Record a component tag (`<Badge />`, `<UI.Card />`, `<my-card />`) or dynamic Svelte element
/// (`<svelte:component>`, `<svelte:element>`). Returns `true` if `tag` was recorded as a component ref.
pub(super) fn record_component_or_special_tag(
    tag: &str,
    tag_start: usize,
    name_start: usize,
    dialect: SfcDialect,
    starts: &[usize],
    doc: &mut SfcDocument,
) -> bool {
    let line = line_at(starts, tag_start);
    if dialect == SfcDialect::Svelte {
        if tag == "svelte:component" {
            doc.record_hazard("svelte:component", line);
            return false;
        }
        if tag == "svelte:element" {
            doc.record_hazard("svelte:element", line);
            return false;
        }
        if tag.starts_with("svelte:") {
            return false;
        }
    }
    if tag == "Fragment" || tag == "slot" || tag == "template" {
        return false;
    }

    // Dotted component tag (`<UI.Card />`).
    if let Some((prefix, prop)) = tag.rsplit_once('.')
        && !prefix.is_empty()
        && !prop.is_empty()
        && prefix
            .split('.')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$'))
    {
        let prop_start = name_start + prefix.len() + 1;
        doc.component_refs.push(SfcComponentRef {
            receiver: Some(prefix.rsplit('.').next().unwrap_or(prefix).to_owned()),
            name: prop.to_owned(),
            line: line_at(starts, prop_start),
            byte_start: name_start,
            byte_end: name_start + tag.len(),
        });
        return true;
    }

    // PascalCase / `_` / `$` component tag (`<MyComp />`).
    if tag.chars().next().is_some_and(|c| c.is_ascii_uppercase() || c == '_' || c == '$') {
        doc.component_refs.push(SfcComponentRef {
            receiver: None,
            name: tag.to_owned(),
            line: line_at(starts, name_start),
            byte_start: name_start,
            byte_end: name_start + tag.len(),
        });
        return true;
    }

    // Vue kebab-case custom component tag (`<my-card />` -> `MyCard`).
    if dialect == SfcDialect::Vue
        && tag.contains('-')
        && !tag.starts_with("v-")
        && !matches!(tag, "router-view" | "keep-alive" | "transition-group")
    {
        let pascal = kebab_to_pascal(tag);
        if !pascal.is_empty() {
            doc.component_refs.push(SfcComponentRef {
                receiver: None,
                name: pascal,
                line: line_at(starts, name_start),
                byte_start: name_start,
                byte_end: name_start + tag.len(),
            });
            return true;
        }
    }
    false
}

fn kebab_to_pascal(tag: &str) -> String {
    let mut out = String::with_capacity(tag.len());
    for part in tag.split('-') {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_tag_attributes(
    content: &str,
    from: usize,
    open_end: usize,
    tag_name: &str,
    dialect: SfcDialect,
    vue_template_depth: usize,
    starts: &[usize],
    doc: &mut SfcDocument,
) {
    let bytes = content.as_bytes();
    let mut i = from;
    while i < open_end {
        if bytes[i].is_ascii_whitespace() || bytes[i] == b'/' {
            doc.record_non_exec(i..i + 1);
            i += 1;
            continue;
        }
        // Standalone `{expr}` / `{...spread}` attribute in Astro or Svelte.
        if dialect != SfcDialect::Vue && bytes[i] == b'{' {
            i = scan_brace_expression(content, i, dialect, true, starts, doc);
            continue;
        }

        let attr_start = i;
        while i < open_end && !bytes[i].is_ascii_whitespace() && !b"=>/".contains(&bytes[i]) {
            i += 1;
        }
        if i == attr_start {
            i += 1;
            continue;
        }
        let attr_name = &content[attr_start..i];
        let attr_end = i;
        let attr_line = line_at(starts, attr_start);
        let mut name_covered = false;

        // Svelte callable directives (`use:action`, `transition:fade`, `in:fly`, `out:fade`, `animate:flip`).
        if dialect == SfcDialect::Svelte {
            for prefix in ["use:", "transition:", "in:", "out:", "animate:"] {
                if let Some(rest) = attr_name.strip_prefix(prefix) {
                    let target = rest.split('|').next().unwrap_or("");
                    if !target.is_empty() {
                        let target_offset = attr_start + prefix.len();
                        let (receiver, name, name_offset) = match target.rsplit_once('.') {
                            Some((recv, prop)) => (
                                Some(recv.rsplit('.').next().unwrap_or(recv).to_owned()),
                                prop.to_owned(),
                                target_offset + recv.len() + 1,
                            ),
                            None => (None, target.to_owned(), target_offset),
                        };
                        doc.component_refs.push(SfcComponentRef {
                            receiver,
                            name,
                            line: line_at(starts, name_offset),
                            byte_start: attr_start,
                            byte_end: attr_end,
                        });
                        name_covered = true;
                    }
                    break;
                }
            }
        }

        // Astro dynamic HTML injection (`set:html`).
        if dialect == SfcDialect::Astro && attr_name == "set:html" {
            doc.record_hazard("set:html", attr_line);
        }

        // Vue dynamic hazards and dynamic argument expressions.
        if dialect == SfcDialect::Vue && vue_template_depth > 0 {
            if attr_name == "v-html" {
                doc.record_hazard("v-html", attr_line);
            } else if attr_name == "v-on" {
                doc.record_hazard("v-on", attr_line);
            } else if attr_name == "v-bind" {
                doc.record_hazard("v-bind", attr_line);
            } else if attr_name.starts_with("@[") || attr_name.starts_with("v-on:[") {
                doc.record_hazard("v-on-dynamic", attr_line);
                push_vue_dynamic_arg(attr_name, attr_start, starts, doc);
                name_covered = true;
            } else if attr_name.starts_with(":[") || attr_name.starts_with("v-bind:[") {
                doc.record_hazard("v-bind-dynamic", attr_line);
                push_vue_dynamic_arg(attr_name, attr_start, starts, doc);
                name_covered = true;
            } else if tag_name.eq_ignore_ascii_case("component") && (attr_name == ":is" || attr_name == "v-bind:is") {
                doc.record_hazard("dynamic_component", attr_line);
            }
        }

        while i < open_end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= open_end || bytes[i] != b'=' {
            // Bare Svelte `bind:value` / `class:active` references `value`/`active`; leave uncovered.
            let is_svelte_shorthand_ref = dialect == SfcDialect::Svelte
                && (attr_name.starts_with("bind:") || attr_name.starts_with("class:"));
            if !name_covered && !is_svelte_shorthand_ref {
                doc.record_non_exec(attr_start..i);
            }
            continue;
        }
        i += 1; // '='
        while i < open_end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if !name_covered {
            doc.record_non_exec(attr_start..i);
        }
        if i >= open_end {
            break;
        }

        let quote_pos = i;
        let quote = bytes.get(i).copied().filter(|b| b"\"'".contains(b));
        if quote.is_some() {
            doc.record_non_exec(quote_pos..quote_pos + 1);
            i += 1;
        }
        let value_start = i;
        let mut had_brace = false;
        let mut seg_start = i;
        while i < open_end
            && !quote.map_or_else(|| bytes[i].is_ascii_whitespace() || bytes[i] == b'>', |q| bytes[i] == q)
        {
            if dialect != SfcDialect::Vue && (dialect == SfcDialect::Svelte || quote.is_none()) && bytes[i] == b'{' {
                if seg_start < i && is_safe_static_attr(attr_name, dialect) {
                    doc.record_non_exec(seg_start..i);
                }
                i = scan_brace_expression(content, i, dialect, false, starts, doc);
                had_brace = true;
                seg_start = i;
            } else {
                i += 1;
            }
        }
        let value_end = i;
        let value_text = &content[value_start..value_end];

        if dialect == SfcDialect::Vue && vue_template_depth > 0 {
            handle_vue_attr_value(attr_name, value_start, value_end, value_text, attr_line, starts, doc);
        } else if !had_brace && is_safe_static_attr(attr_name, dialect) {
            doc.record_non_exec(value_start..value_end);
        } else if had_brace && seg_start < value_end && is_safe_static_attr(attr_name, dialect) {
            doc.record_non_exec(seg_start..value_end);
        }

        if quote.is_some() && i < open_end {
            doc.record_non_exec(i..i + 1);
            i += 1;
        }
    }
}

fn handle_vue_attr_value(
    attr_name: &str,
    value_start: usize,
    value_end: usize,
    value_text: &str,
    attr_line: usize,
    starts: &[usize],
    doc: &mut SfcDocument,
) {
    if attr_name == "v-for" {
        if let Some((lhs, rhs)) = value_text.split_once(" in ").or_else(|| value_text.split_once(" of ")) {
            let lhs_end = value_start + lhs.len();
            let rhs_start = value_end - rhs.len();
            if lhs.trim().is_empty() || rhs.trim().is_empty() {
                doc.record_malformed("malformed_v_for", attr_line);
            }
            record_or_push_vue_binding(value_start, lhs_end, lhs, true, starts, doc);
            doc.record_non_exec(lhs_end..rhs_start);
            if !rhs.trim().is_empty() {
                doc.expressions.push(SfcTemplateExpr {
                    byte_start: rhs_start,
                    byte_end: value_end,
                    start_line: line_at(starts, rhs_start),
                    allow_statements: false,
                    is_spread: false,
                    is_binding_pattern: false,
                    masked_spans: Vec::new(),
                });
            }
        } else if !value_text.trim().is_empty() {
            doc.record_malformed("malformed_v_for", attr_line);
        }
    } else if is_vue_event_attr(attr_name) {
        doc.expressions.push(SfcTemplateExpr {
            byte_start: value_start,
            byte_end: value_end,
            start_line: line_at(starts, value_start),
            allow_statements: true,
            is_spread: false,
            is_binding_pattern: false,
            masked_spans: Vec::new(),
        });
    } else if is_vue_expr_attr(attr_name) {
        doc.expressions.push(SfcTemplateExpr {
            byte_start: value_start,
            byte_end: value_end,
            start_line: line_at(starts, value_start),
            allow_statements: false,
            is_spread: false,
            is_binding_pattern: false,
            masked_spans: Vec::new(),
        });
    } else if attr_name.starts_with("v-slot") || attr_name.starts_with('#') || attr_name == "slot-scope" {
        record_or_push_vue_binding(value_start, value_end, value_text, false, starts, doc);
    } else if is_safe_static_attr(attr_name, SfcDialect::Vue) {
        doc.record_non_exec(value_start..value_end);
    }
}

fn record_or_push_vue_binding(
    start: usize,
    end: usize,
    text: &str,
    strip_outer_parens: bool,
    starts: &[usize],
    doc: &mut SfcDocument,
) {
    if text.trim().is_empty() {
        doc.record_non_exec(start..end);
        return;
    }
    let mut inner_start = start;
    let mut inner_end = end;
    let mut inner = text;
    if strip_outer_parens {
        let trimmed_start = text.len() - text.trim_start().len();
        let trimmed_end = text.trim_end().len();
        if trimmed_start < trimmed_end {
            let trimmed = &text[trimmed_start..trimmed_end];
            if trimmed.starts_with('(') && trimmed.ends_with(')') && trimmed.len() >= 2 {
                inner_start = start + trimmed_start + 1;
                inner_end = start + trimmed_end - 1;
                inner = &trimmed[1..trimmed.len() - 1];
                doc.record_non_exec(start..inner_start);
                doc.record_non_exec(inner_end..end);
            }
        }
    }
    if inner.trim().is_empty() || is_pure_binding_pattern(inner) {
        doc.record_non_exec(inner_start..inner_end);
    } else {
        doc.expressions.push(SfcTemplateExpr {
            byte_start: inner_start,
            byte_end: inner_end,
            start_line: line_at(starts, inner_start),
            allow_statements: false,
            is_spread: false,
            is_binding_pattern: true,
            masked_spans: Vec::new(),
        });
    }
}

fn push_vue_dynamic_arg(attr_name: &str, attr_start: usize, starts: &[usize], doc: &mut SfcDocument) {
    if let Some(open) = attr_name.find('[')
        && let Some(rel_close) = attr_name[open + 1..].find(']')
    {
        let start = attr_start + open + 1;
        let end = start + rel_close;
        doc.record_non_exec(attr_start..start);
        if end > start {
            doc.expressions.push(SfcTemplateExpr {
                byte_start: start,
                byte_end: end,
                start_line: line_at(starts, start),
                allow_statements: false,
                is_spread: false,
                is_binding_pattern: false,
                masked_spans: Vec::new(),
            });
        }
        doc.record_non_exec(end..attr_start + attr_name.len());
    }
}

fn is_vue_event_attr(attr: &str) -> bool {
    attr.starts_with('@') || attr == "v-on" || attr.starts_with("v-on:")
}

fn is_vue_expr_attr(attr: &str) -> bool {
    attr.starts_with(':')
        || attr == "v-bind"
        || attr.starts_with("v-bind:")
        || matches!(attr, "v-if" | "v-else-if" | "v-show" | "v-html" | "v-text" | "v-memo" | "v-model")
        || attr.starts_with("v-model:")
        || attr.starts_with("v-model.")
}

/// Whether a plain string attribute value (with no `{...}` interpolation) is non-executable HTML.
/// Inline DOM event handlers (`onclick`, `onload`, ...) and unknown framework directives (`v-*`,
/// `set:*`, `define:*`, `client:*`) are NOT marked safe so mentions inside them fail open.
fn is_safe_static_attr(attr_name: &str, dialect: SfcDialect) -> bool {
    let lower = attr_name.to_ascii_lowercase();
    if lower.starts_with("on") && lower.len() > 2 && lower.as_bytes()[2].is_ascii_alphabetic() {
        return false;
    }
    if dialect == SfcDialect::Vue && (lower.starts_with("v-") || lower.starts_with(':') || lower.starts_with('@')) {
        return matches!(lower.as_str(), "v-else" | "v-once" | "v-pre" | "v-cloak");
    }
    if dialect == SfcDialect::Astro && (lower.starts_with("set:") || lower.starts_with("define:")) {
        return false;
    }
    true
}
