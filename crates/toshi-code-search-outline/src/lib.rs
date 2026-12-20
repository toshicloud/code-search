//! Zero-dependency structural outline extractors and bounded preview formatting, using only the
//! text already read.
#![forbid(unsafe_code)]

mod docs_toml;
mod proto_wgsl;
mod shell;
mod web;
mod yaml_json;

/// Default maximum size in bytes for a rendered structural outline.
pub const OUTLINE_MAX_BYTES: usize = 8 * 1024;
/// Number of leading source lines included in the outline preview header.
pub const PREVIEW_LINES: usize = 25;
const MAX_INDENT_DEPTH: usize = 6;
/// Maximum outline nodes retained in memory by fallback parsers. Each rendered row is at least
/// ~10 bytes, so 1024 entries always exceeds the 8 KiB output budget while strictly bounding memory.
pub const MAX_RETAINED_ITEMS: usize = 1024;
/// Maximum container nesting depth tracked on fallback parser stacks.
const MAX_CONTAINER_DEPTH: usize = 256;
/// Average bytes-per-line above which a multi-kilobyte non-AST file is treated as minified.
const MINIFIED_AVG_LINE_BYTES: usize = 4 * 1024;
const MINIFIED_MIN_BYTES: usize = 8 * 1024;

/// One node in a zero-dependency structural outline tree (1-based inclusive line range).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlineItem {
    /// Compact display signature for the item.
    pub signature: String,
    /// First 1-based line covered by the item.
    pub start_line: usize,
    /// Last 1-based inclusive line covered by the item.
    pub end_line: usize,
    /// Nested child items in document order.
    pub children: Vec<OutlineItem>,
}

/// Bounded result of a zero-dependency structural outline pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedOutline {
    /// Top-level items in document order.
    pub roots: Vec<OutlineItem>,
    /// Number of retained nodes currently stored across `roots` and their descendants.
    pub retained: usize,
    /// Total structural items seen, including any past `MAX_RETAINED_ITEMS` that were counted only.
    pub total_items: usize,
}

impl ExtractedOutline {
    fn new() -> Self {
        Self {
            roots: Vec::new(),
            retained: 0,
            total_items: 0,
        }
    }

    /// Record one item occurrence; returns `true` when it should be retained in memory.
    fn record(&mut self) -> bool {
        self.total_items += 1;
        if self.retained < MAX_RETAINED_ITEMS {
            self.retained += 1;
            true
        } else {
            false
        }
    }
}

fn make_item(signature: String, start_line: usize, end_line: usize) -> OutlineItem {
    OutlineItem {
        signature,
        start_line,
        end_line: end_line.max(start_line),
        children: Vec::new(),
    }
}

/// Keep even a minified or multibyte line within the byte budget without splitting a character.
pub fn capped(text: &str, bytes: usize) -> &str {
    &text[..text.floor_char_boundary(bytes)]
}

/// Collapse internal whitespace to single spaces and cap to `max_bytes` on a UTF-8 boundary.
fn collapse_truncate(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let ellipsis_len = '…'.len_utf8();
    for word in raw.split_whitespace() {
        let sep = usize::from(!out.is_empty());
        if out.len() + sep + word.len() > max_bytes {
            let keep = max_bytes.saturating_sub(ellipsis_len);
            if out.len() > keep {
                out.truncate(out.floor_char_boundary(keep));
            } else {
                if sep == 1 && out.len() < keep {
                    out.push(' ');
                }
                let rem = keep.saturating_sub(out.len());
                out.push_str(capped(word, rem));
            }
            if max_bytes >= ellipsis_len {
                out.push('…');
            }
            return out;
        }
        if sep == 1 {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Build `prefix + collapse_truncate(raw) + suffix` within `max_bytes` without copying uncapped `raw`.
fn format_capped(prefix: &str, raw: &str, suffix: &str, max_bytes: usize) -> String {
    let inner_budget = max_bytes.saturating_sub(prefix.len() + suffix.len());
    let inner = collapse_truncate(raw, inner_budget);
    let mut out = String::with_capacity(prefix.len() + inner.len() + suffix.len());
    out.push_str(prefix);
    out.push_str(&inner);
    out.push_str(suffix);
    out
}

/// Iterate over the lines of `text`, stripping CR from CRLF endings and omitting a single trailing LF.
pub fn lines_iter(text: &str) -> impl Iterator<Item = &str> {
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let empty = text.is_empty();
    trimmed
        .split('\n')
        .filter(move |_| !empty)
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
}

/// Return `true` if `path` has an extension handled by an AST source outliner.
pub fn is_ast_source_ext(path: &str) -> bool {
    let Some(ext) = file_ext(path) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    matches!(
        lower.as_bytes(),
        b"rs"
            | b"ts"
            | b"tsx"
            | b"mts"
            | b"cts"
            | b"js"
            | b"jsx"
            | b"mjs"
            | b"cjs"
            | b"py"
            | b"pyi"
            | b"go"
            | b"c"
            | b"h"
            | [b'c', b'c']
            | b"cpp"
            | b"cxx"
            | b"hpp"
            | b"hh"
            | b"hxx"
            | b"java"
            | b"cs"
            | b"php"
            | b"rb"
            | b"kt"
            | b"kts"
            | b"swift"
    )
}

/// Render an outline using `ast_outline` for AST source extensions when available, or fall back to
/// zero-dependency structural extractors for schemas, configs, docs, shells, and web assets.
pub fn render_with(
    path: &str,
    text: &str,
    total_lines: usize,
    total_bytes: usize,
    ast_outline: impl FnOnce(usize) -> Option<String>,
) -> Option<String> {
    if is_ast_source_ext(path)
        && let Some(outline) = ast_outline(OUTLINE_MAX_BYTES)
    {
        return Some(outline);
    }
    render_fallback(path, text, total_lines, total_bytes, OUTLINE_MAX_BYTES)
}

/// Render a structural outline using only the zero-dependency fallback extractors, bounded to
/// `max_bytes`.
pub fn render_fallback(
    path: &str,
    text: &str,
    total_lines: usize,
    total_bytes: usize,
    max_bytes: usize,
) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    let extracted = extract_fallback(path, text, total_lines, total_bytes)?;
    render_extracted(path, text, total_lines, total_bytes, max_bytes, extracted)
}

/// Build the bounded outline header, preview lines, remaining row budget, and truncation footer.
pub fn begin_outline(
    path: &str,
    text: &str,
    total_lines: usize,
    total_bytes: usize,
    max_bytes: usize,
    total_items: usize,
) -> (String, usize, String) {
    let footer = format!(
        "[truncated; use offset=<N>&limit=<M> for a specific range, or force=true for raw lines 1-800 (showing outline of {total_lines} lines)]"
    );
    let omitted_len = format!("... ({total_items} more symbols)\n").len();
    let budget = max_bytes
        .saturating_sub(footer.len())
        .saturating_sub(omitted_len);
    let suffix = format!(
        " ({total_lines} lines, {total_bytes} B) — pass offset & limit to read ranges, or force=true for raw lines]\n"
    );
    // Leave room for a symbol even with an unusually long virtual path.
    let path_cap = budget.saturating_sub("[outline of ".len() + suffix.len() + 256);
    let path = capped(path, path_cap);
    let mut out = format!("[outline of {path}{suffix}");
    for (index, line) in lines_iter(text).take(PREVIEW_LINES).enumerate() {
        let preview = format!("{}: {}\n", index + 1, capped(line, 160));
        if out.len() + preview.len() + 256 > budget {
            break;
        }
        out.push_str(&preview);
    }
    out.push('\n');
    (out, budget, footer)
}

/// Extract structural outline items for supported non-AST file extensions.
pub fn extract_fallback(
    path: &str,
    text: &str,
    total_lines: usize,
    total_bytes: usize,
) -> Option<ExtractedOutline> {
    if is_minified_for_outline(total_lines, total_bytes) {
        return None;
    }
    let ext = file_ext(path)?.to_ascii_lowercase();
    let extracted = match ext.as_str() {
        "proto" => proto_wgsl::extract_proto(text),
        "wgsl" => proto_wgsl::extract_wgsl(text),
        "md" | "mdx" => docs_toml::extract_markdown(text),
        "toml" => docs_toml::extract_toml(text),
        "yaml" | "yml" => yaml_json::extract_yaml(text),
        "json" | "jsonc" => yaml_json::extract_json(text),
        "sh" | "bash" | "zsh" => shell::extract_shell(text),
        "html" | "htm" => web::extract_html(text),
        "css" => web::extract_css(text, false),
        "scss" => web::extract_css(text, true),
        _ => return None,
    };
    Some(extracted)
}

/// Stream an extracted outline tree iteratively into a bounded output buffer without materializing
/// a second flat `Vec` of rows.
pub fn render_extracted(
    path: &str,
    text: &str,
    total_lines: usize,
    total_bytes: usize,
    max_bytes: usize,
    extracted: ExtractedOutline,
) -> Option<String> {
    if max_bytes == 0 || extracted.total_items == 0 || extracted.roots.is_empty() {
        return None;
    }
    let total_items = extracted.total_items;
    let (mut out, budget, footer) =
        begin_outline(path, text, total_lines, total_bytes, max_bytes, total_items);

    let mut stack: Vec<(usize, OutlineItem)> = extracted
        .roots
        .into_iter()
        .rev()
        .map(|item| (0, item))
        .collect();
    let mut emitted = 0usize;
    let mut truncated_rows = false;
    while let Some((depth, item)) = stack.pop() {
        let indent = "  ".repeat(depth.min(MAX_INDENT_DEPTH));
        let sig = capped(&item.signature, 120);
        let end = item.end_line.max(item.start_line);
        let row = format!("{indent}{sig} [L{}-{end}]\n", item.start_line);
        if out.len() + row.len() > budget {
            out.push_str(&format!(
                "... ({} more symbols)\n",
                total_items.saturating_sub(emitted)
            ));
            truncated_rows = true;
            break;
        }
        out.push_str(&row);
        emitted += 1;
        let child_depth = depth.saturating_add(1);
        for child in item.children.into_iter().rev() {
            stack.push((child_depth, child));
        }
    }
    if !truncated_rows && total_items > emitted {
        out.push_str(&format!("... ({} more symbols)\n", total_items - emitted));
    }
    out.push_str(&footer);
    // A very small budget may not even fit the header and footer.
    out.truncate(out.floor_char_boundary(max_bytes));
    Some(out)
}

fn is_minified_for_outline(total_lines: usize, total_bytes: usize) -> bool {
    total_lines <= 1
        || (total_bytes >= MINIFIED_MIN_BYTES && total_bytes / total_lines > MINIFIED_AVG_LINE_BYTES)
}

fn file_ext(path: &str) -> Option<&str> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let (stem, ext) = name.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty()).then_some(ext)
}

#[cfg(test)]
mod tests;