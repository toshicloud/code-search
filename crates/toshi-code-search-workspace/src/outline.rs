//! Structural outlines use the supplied text only; the path selects the parser.

use crate::code_search::{AstLang, SymbolKind, analyze_file};
use toshi_code_search_outline::{begin_outline, capped};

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
    let total_lines = content.lines().count();
    let total_bytes = content.len();
    let (mut out, budget, footer) =
        begin_outline(path, content, total_lines, total_bytes, max_bytes, symbols.len());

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

#[cfg(test)]
mod tests {
    use super::render_ast_outline;
    use toshi_code_search_outline::{OUTLINE_MAX_BYTES, PREVIEW_LINES};

    #[test]
    fn long_utf8_lines_and_excess_symbols_leave_the_footer_intact() {
        let mut text = format!("//{}\n", "界".repeat(300)).repeat(PREVIEW_LINES);
        for i in 0..300 {
            text.push_str(&format!("fn function_{i}() {{}}\n"));
        }
        let outline = render_ast_outline("/w/a.rs", &text, OUTLINE_MAX_BYTES).expect("Rust symbols");
        assert!(outline.len() <= OUTLINE_MAX_BYTES);
        assert!(outline.contains("fn function_0() {} [L26-26]"));
        assert!(outline.contains(" more symbols)\n[truncated;"));
        assert!(outline.ends_with("(showing outline of 325 lines)]"));
    }
}
