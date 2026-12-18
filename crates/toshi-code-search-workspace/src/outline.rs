//! Structural outlines use the supplied text only; the path selects the parser.

use crate::code_search::{AstLang, SymbolKind, analyze_file};

const PREVIEW_LINES: usize = 25;

fn capped(text: &str, bytes: usize) -> &str {
    &text[..text.floor_char_boundary(bytes)]
}

fn begin_outline(
    path: &str,
    text: &str,
    max_bytes: usize,
    total_items: usize,
) -> (String, usize, String) {
    let total_lines = text.lines().count();
    let total_bytes = text.len();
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
    for (index, line) in text.split_terminator('\n').take(PREVIEW_LINES).enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let preview = format!("{}: {}\n", index + 1, capped(line, 160));
        if out.len() + preview.len() + 256 > budget {
            break;
        }
        out.push_str(&preview);
    }
    out.push('\n');
    (out, budget, footer)
}

/// Render a bounded preview and symbol map, or nothing if the source cannot be outlined.
pub fn render_ast_outline(path: &str, content: &str, max_bytes: usize) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    AstLang::from_path(path)?;
    let symbols = analyze_file(path, content).symbols;
    if symbols.is_empty() {
        return None;
    }
    let (mut out, budget, footer) = begin_outline(path, content, max_bytes, symbols.len());

    // Symbols are in document order. Advance to each start once, cloning only the cursor for
    // lookahead so overlapping definitions work without indexing every line of a large file.
    let mut lines = content.lines().enumerate().peekable();
    for (index, sym) in symbols.iter().enumerate() {
        let def = &sym.def;
        let (start, end) = (def.start_line, def.end_line);
        while lines.next_if(|(i, _)| i + 1 < start).is_some() {}
        let signature = lines
            .clone()
            .take(6)
            .take_while(|(i, _)| *i < end)
            .map(|(_, line)| line.trim())
            .find(|line| line.contains(&def.name))
            .map(|line| capped(line.trim_end_matches('{').trim_end(), 120).to_owned())
            .unwrap_or_else(|| format!("{} {}", kind_label(def.kind), capped(&def.name, 110)));
        let indent = if sym.container.is_some() { "  " } else { "" };
        let row = format!("{indent}{signature} [L{start}-{end}]\n");
        if out.len() + row.len() > budget {
            out.push_str(&format!("... ({} more symbols)\n", symbols.len() - index));
            break;
        }
        out.push_str(&row);
    }
    out.push_str(&footer);
    // A very small budget may not even fit the header and footer.
    out.truncate(out.floor_char_boundary(max_bytes));
    Some(out)
}

fn kind_label(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Function => "fn",
        SymbolKind::Struct => "struct",
        SymbolKind::Enum => "enum",
        SymbolKind::Trait => "trait",
        SymbolKind::Impl => "impl",
        SymbolKind::Type => "type",
        SymbolKind::Const => "const",
        SymbolKind::Module => "mod",
        SymbolKind::Class => "class",
        SymbolKind::Interface => "interface",
        SymbolKind::Message => "message",
        SymbolKind::Service => "service",
        SymbolKind::Rpc => "rpc",
        SymbolKind::Variant => "variant",
    }
}
