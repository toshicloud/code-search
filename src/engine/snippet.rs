//! Bounded snippet extraction around a hit's matched symbol or best-matching line, kept out of inline test blocks
//! where the answer is about production code.

use std::collections::HashSet;

use super::symbols::{SymbolDef, SymbolKind};
use super::{CodeSearchConfig, SearchHit, scoring, tokenize_code};

/// Most lines of a production symbol a snippet shows from its first.
const SYMBOL_SNIPPET_LINES: usize = 12;

/// The indexed file a snippet is cut from.
pub(super) struct SnippetSource<'a> {
    pub(super) content: &'a str,
    pub(super) symbols: &'a [SymbolDef],
    /// Neither the query nor the file is about tests, so a snippet of production code stops at a test block.
    pub(super) prod_only: bool,
}

/// `matched` pairs each matched symbol, best first, with whether it is test code.
pub(super) fn extract_snippet(
    source: &SnippetSource<'_>,
    matched: &[(SymbolDef, bool)],
    wants_tests: bool,
    query_set: &HashSet<String>,
    config: &CodeSearchConfig,
) -> (String, usize, usize) {
    let lines: Vec<&str> = source.content.lines().collect();
    if lines.is_empty() || config.max_snippet_bytes == 0 {
        return (String::new(), 0, 0);
    }

    let regions = if source.prod_only { test_regions(&lines, source.symbols) } else { Vec::new() };
    let in_test = |line: usize| regions.iter().any(|&(from, to)| from <= line && line <= to);
    let substantive = |s: &SymbolDef| !scoring::is_declaration_stub(s.kind, s.start_line, s.end_line);
    let boilerplate = boilerplate_mask(&lines);
    let substantive_anchor = matched.iter().find(|(s, is_test)| (wants_tests || !is_test) && substantive(s));
    let (anchor, center_line) = if let Some(a) = substantive_anchor {
        (Some(a), a.0.start_line.clamp(1, lines.len()))
    } else {
        let picked: Option<(Option<&(SymbolDef, bool)>, usize)> = densest_line(&lines, query_set, |ln| !in_test(ln) && !boilerplate[ln - 1])
            .map(|ln| (None, ln))
            .or_else(|| {
                if wants_tests {
                    None
                } else {
                    matched.iter().find(|(_, is_test)| !is_test).map(|a| (Some(a), a.0.start_line.clamp(1, lines.len())))
                }
            })
            .or_else(|| matched.iter().find(|(s, _)| substantive(s)).map(|a| (Some(a), a.0.start_line.clamp(1, lines.len()))))
            .or_else(|| densest_line(&lines, query_set, |ln| !boilerplate[ln - 1]).map(|ln| (None, ln)))
            .or_else(|| matched.first().map(|a| (Some(a), a.0.start_line.clamp(1, lines.len()))));
        picked.unwrap_or_else(|| {
            let line = densest_line(&lines, query_set, |ln| !in_test(ln))
                .or_else(|| densest_line(&lines, query_set, |_| true))
                .unwrap_or(1);
            (None, line)
        })
    };

    let mut start_line = center_line.saturating_sub(config.snippet_context_lines).max(1);
    let mut desired_end = match anchor {
        Some((symbol, false)) if source.prod_only => {
            symbol.end_line.min(symbol.start_line + SYMBOL_SNIPPET_LINES - 1).max(center_line)
        }
        _ => center_line.saturating_add(config.snippet_context_lines),
    }
    .min(lines.len());
    (start_line, desired_end) = outside_tests(&regions, center_line, start_line, desired_end);

    let mut snippet = String::new();
    let mut actual_end_line = start_line;

    for line_no in start_line..=desired_end {
        let raw = lines[line_no - 1];
        let capped_line = truncate_utf8(raw, config.max_line_bytes);
        let formatted = format!("L{line_no}: {capped_line}");

        let sep_len = usize::from(!snippet.is_empty());
        if snippet.len() + sep_len + formatted.len() <= config.max_snippet_bytes {
            if !snippet.is_empty() {
                snippet.push('\n');
            }
            snippet.push_str(&formatted);
            actual_end_line = line_no;
        } else {
            if snippet.is_empty() {
                let truncated = truncate_utf8(&formatted, config.max_snippet_bytes);
                snippet.push_str(truncated);
                actual_end_line = line_no;
            }
            break;
        }
    }

    (snippet, start_line, actual_end_line)
}

/// Whether `line` is a Rust visibility-stripped `use`/`mod` declaration or an import/export line of another language.
fn is_import_boilerplate(line: &str) -> bool {
    let t = line.trim();
    let after_vis = strip_rust_vis(t);
    if after_vis.starts_with("use ") {
        return true;
    }
    if after_vis.starts_with("mod ") && after_vis.split("//").next().unwrap_or(after_vis).trim_end().ends_with(';') {
        return true;
    }
    t.starts_with("import ")
        || t.starts_with("import{")
        || (t.starts_with("from ") && (t.contains(" import") || t.ends_with('\\') || t.ends_with('(')))
        || t.starts_with("export {")
        || t.starts_with("export type {")
        || t.starts_with("export *")
        || t.starts_with("#include ")
        || t.starts_with("#include<")
}

/// `line` without a leading Rust visibility modifier (`pub `, `pub(crate) `, `pub(in ...) `), trimmed.
fn strip_rust_vis(line: &str) -> &str {
    let Some(rest) = line.strip_prefix("pub") else { return line };
    if let Some(after) = rest.strip_prefix('(') {
        return after.find(')').map_or(line, |close| after[close + 1..].trim_start());
    }
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        return rest.trim_start();
    }
    line
}

/// Whether `line` begins a top-level item that must never be swallowed into an import continuation.
fn starts_top_level_item(line: &str) -> bool {
    let t = strip_rust_vis(line.trim());
    const PREFIXES: &[&str] = &[
        "fn ", "async fn ", "struct ", "enum ", "trait ", "impl ", "mod ", "class ", "def ", "interface ",
        "const ", "let ", "var ", "type ",
    ];
    PREFIXES.iter().any(|prefix| t.starts_with(prefix))
}

enum Cont {
    Braces(usize, usize),
    Parens(usize, usize),
    RustUse(usize),
}

/// Whether each line is import/export boilerplate, single-line or part of a multi-line continuation block.
fn boilerplate_mask(lines: &[&str]) -> Vec<bool> {
    let mut mask = vec![false; lines.len()];
    let mut continuation: Option<Cont> = None;
    for (idx, &line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or(line).trim_end();
        if let Some(cont) = continuation.take() {
            let count = match cont {
                Cont::Braces(_, count) | Cont::Parens(_, count) | Cont::RustUse(count) => count,
            };
            if count >= 64 || starts_top_level_item(line) {
                continue;
            }
            mask[idx] = true;
            continuation = match cont {
                Cont::Braces(depth, count) => {
                    let depth =
                        depth.saturating_add(code.matches('{').count()).saturating_sub(code.matches('}').count());
                    if depth == 0 || code.ends_with(';') { None } else { Some(Cont::Braces(depth, count + 1)) }
                }
                Cont::Parens(depth, count) => {
                    let depth =
                        depth.saturating_add(code.matches('(').count()).saturating_sub(code.matches(')').count());
                    if depth == 0 { None } else { Some(Cont::Parens(depth, count + 1)) }
                }
                Cont::RustUse(count) => {
                    if code.ends_with(';') { None } else { Some(Cont::RustUse(count + 1)) }
                }
            };
            continue;
        }
        if !is_import_boilerplate(line) {
            continue;
        }
        mask[idx] = true;
        let after_vis = strip_rust_vis(line.trim());
        let (open_b, close_b) = (code.matches('{').count(), code.matches('}').count());
        let (open_p, close_p) = (code.matches('(').count(), code.matches(')').count());
        continuation = if open_b > close_b {
            Some(Cont::Braces(open_b - close_b, 1))
        } else if open_p > close_p {
            Some(Cont::Parens(open_p - close_p, 1))
        } else if after_vis.starts_with("use ") && !code.ends_with(';') {
            Some(Cont::RustUse(1))
        } else {
            None
        };
    }
    mask
}

/// The first line `allowed` admits that holds the most query tokens; `None` where none holds one.
fn densest_line(lines: &[&str], query_set: &HashSet<String>, allowed: impl Fn(usize) -> bool) -> Option<usize> {
    let mut best = None;
    let mut best_matches = 0usize;
    for (idx, &line) in lines.iter().enumerate() {
        if !allowed(idx + 1) {
            continue;
        }
        let line_hits = tokenize_code(line).iter().filter(|tok| query_set.contains(*tok)).count();
        if line_hits > best_matches {
            best_matches = line_hits;
            best = Some(idx + 1);
        }
    }
    best
}

/// The 1-based inclusive line ranges of the inline test blocks: each `#[cfg(test)]` module from its first
/// attribute, or, with no such module, everything from the first `#[cfg(..test..)]` line.
fn test_regions(lines: &[&str], symbols: &[SymbolDef]) -> Vec<(usize, usize)> {
    let mut regions: Vec<(usize, usize)> = symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Module && (1..=lines.len()).contains(&symbol.start_line))
        .filter_map(|module| {
            let mut start = is_cfg_test(lines[module.start_line - 1]).then_some(module.start_line);
            for (idx, line) in lines[..module.start_line - 1].iter().enumerate().rev() {
                let line = line.trim_start();
                if !line.starts_with("#[") && !line.starts_with("//") {
                    break;
                }
                if is_cfg_test(line) {
                    // The attributes above this one belong to the block too.
                    let above = lines[..idx].iter().rev().take_while(|l| l.trim_start().starts_with("#[")).count();
                    start = Some(idx + 1 - above);
                }
            }
            start.map(|start| (start, module.end_line))
        })
        .collect();
    if regions.is_empty()
        && let Some(idx) = lines.iter().position(|line| is_cfg_test(line))
    {
        regions.push((idx + 1, lines.len()));
    }
    regions
}

fn is_cfg_test(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("#[cfg(")
        && !line.contains("not(test")
        && line.split(|c: char| !c.is_alphanumeric() && c != '_').any(|word| word == "test")
}

/// `start..=end` cut back to the side of every test region that `anchor`, a line outside them, is on.
fn outside_tests(regions: &[(usize, usize)], anchor: usize, mut start: usize, mut end: usize) -> (usize, usize) {
    for &(from, to) in regions {
        if to < anchor {
            start = start.max(to + 1);
        } else if from > anchor {
            end = end.min(from - 1);
        }
    }
    (start, end)
}

/// What the formatter asks of the engine, as methods since the `engine` module is private to `code_search`.
impl SearchHit {
    /// Whether `query` explicitly asks for test code, so test hits are not attenuated.
    pub fn query_wants_tests(query: &str) -> bool {
        scoring::query_wants_tests(query)
    }

    /// The window `start..=end` of this hit's file `lines`, holding `symbols`, cut so it runs into no inline test
    /// block from the hit's snippet, which a window of production code stays clear of.
    pub fn clear_of_tests(
        &self,
        lines: &[&str],
        symbols: &[SymbolDef],
        start: usize,
        end: usize,
    ) -> (usize, usize) {
        outside_tests(&test_regions(lines, symbols), self.snippet_start_line, start, end)
    }
}

pub(super) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
