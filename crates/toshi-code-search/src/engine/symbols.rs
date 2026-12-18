//! Structural symbol extraction: tree-sitter for Rust, TypeScript/JavaScript, Python, Go, C and Java
//! ([`super::ast`]), and a lightweight, panic-free line parser for Protobuf.
use serde::{Deserialize, Serialize};

/// Structural symbol kind recognized by [`extract_symbols`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SymbolKind {
    Function,
    Struct,
    Enum,
    Trait,
    Impl,
    Type,
    Const,
    Module,
    Class,
    Interface,
    Message,
    Service,
    Rpc,
    Variant,
}

/// A structural symbol definition extracted from a source file.
///
/// Line numbers (`start_line`, `end_line`) are 1-based inclusive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolDef {
    pub name: String,
    pub kind: SymbolKind,
    pub start_line: usize,
    pub end_line: usize,
}

fn is_proto(path: &str) -> bool {
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    file_name
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("proto"))
}

/// Extracts top-level and nested structural symbol definitions from `content` based on `path`'s
/// file extension.
///
/// Panic-free on empty, malformed, partial, or non-ASCII inputs.
pub fn extract_symbols(path: &str, content: &str) -> Vec<SymbolDef> {
    if !is_proto(path) {
        return super::ast::analyze_file(path, content)
            .symbols
            .into_iter()
            .map(|s| s.def)
            .collect();
    }
    if content.is_empty() {
        return Vec::new();
    }

    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }

    extract_proto_symbols(&lines)
}

fn extract_proto_symbols(lines: &[&str]) -> Vec<SymbolDef> {
    let mut symbols: Vec<SymbolDef> = Vec::new();
    // Pending symbols waiting for their opening `{` or terminating `;`.
    let mut pending: Vec<usize> = Vec::new();
    // Active brace-delimited symbols: (sym_idx, depth_before_open).
    let mut active: Vec<(usize, usize)> = Vec::new();

    let mut brace_depth: usize = 0;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut in_block_comment = false;

    for (idx, &raw_line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let code_only = strip_comments_and_strings(raw_line, &mut in_block_comment);
        let trimmed = code_only.trim();

        if !trimmed.is_empty() {
            let parsed = parse_proto_decl(trimmed);

            if let Some((kind, name)) = parsed {
                // If an earlier symbol is still pending without having opened a `{`
                // (e.g., a semicolon-less JS/TS arrow function), close it on its start line.
                for sym_idx in pending.drain(..) {
                    symbols[sym_idx].end_line = symbols[sym_idx].start_line;
                }
                let sym_idx = symbols.len();
                symbols.push(SymbolDef {
                    name,
                    kind,
                    start_line: line_no,
                    end_line: line_no,
                });
                pending.push(sym_idx);
            }
        }

        // Track structural delimiters on the stripped line.
        for ch in code_only.chars() {
            match ch {
                '(' => paren_depth += 1,
                ')' => paren_depth = paren_depth.saturating_sub(1),
                '[' => bracket_depth += 1,
                ']' => bracket_depth = bracket_depth.saturating_sub(1),
                ';' if paren_depth == 0 && bracket_depth == 0 => {
                    for sym_idx in pending.drain(..) {
                        symbols[sym_idx].end_line = line_no;
                    }
                }
                '{' => {
                    let target_depth = brace_depth;
                    brace_depth += 1;
                    for sym_idx in pending.drain(..) {
                        active.push((sym_idx, target_depth));
                    }
                }
                '}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                    while let Some(&(_, target_depth)) = active.last() {
                        if target_depth >= brace_depth {
                            let (sym_idx, _) = active.pop().unwrap();
                            symbols[sym_idx].end_line = line_no;
                        } else {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let max_line = lines.len();
    for sym_idx in pending.drain(..) {
        symbols[sym_idx].end_line = symbols[sym_idx].start_line.min(max_line);
    }
    while let Some((sym_idx, _)) = active.pop() {
        symbols[sym_idx].end_line = max_line.max(symbols[sym_idx].start_line);
    }

    symbols
}

/// Strips `//` line comments, `/* ... */` block comments, and string/char literal interiors
/// while preserving structural tokens and keywords outside them.
pub(super) fn strip_comments_and_strings<'a>(
    line: &'a str,
    in_block_comment: &mut bool,
) -> std::borrow::Cow<'a, str> {
    // Nothing to strip: no comment, quote, or block comment in progress.
    if !*in_block_comment
        && !line
            .bytes()
            .any(|b| matches!(b, b'/' | b'"' | b'`' | b'\''))
    {
        return std::borrow::Cow::Borrowed(line);
    }
    std::borrow::Cow::Owned(strip_comments_and_strings_owned(line, in_block_comment))
}

pub(super) fn strip_comments_and_strings_owned(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
                out.push(' ');
            } else {
                i += 1;
            }
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *in_block_comment = true;
            i += 2;
            out.push(' ');
            continue;
        }

        let b = bytes[i];
        if b == b'"' || b == b'`' {
            let quote = b;
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if b == b'\'' {
            // Distinguish Rust lifetimes (`'a`, `'static`) from char/JS string literals.
            // A char literal has a closing `'` within a few bytes or is a JS single-quoted string.
            if let Some(close_idx) = find_single_quote_end(bytes, i) {
                out.push(' ');
                i = close_idx + 1;
                continue;
            }
        }

        // Advance one full UTF-8 character safely.
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn find_single_quote_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    // Handle char literals (`'a'`, `'\n'`) and single-quoted strings without consuming across
    // Rust lifetimes (`&'a T, y: &'b U`): only treat as a string when not preceded by `&` or `<`.
    if j < bytes.len() && bytes[j] == b'\\' {
        j += 2;
        if j < bytes.len() && bytes[j] == b'\'' {
            return Some(j);
        }
    } else if j + 1 < bytes.len() && bytes[j + 1] == b'\'' {
        return Some(j + 1);
    }

    let prev = if start > 0 {
        Some(bytes[start - 1])
    } else {
        None
    };
    if matches!(prev, Some(b'&' | b'<' | b',' | b'+')) {
        return None;
    }

    let mut k = start + 1;
    while k < bytes.len() {
        if bytes[k] == b'\\' && k + 1 < bytes.len() {
            k += 2;
        } else if bytes[k] == b'\'' {
            return Some(k);
        } else {
            k += 1;
        }
    }
    None
}

fn parse_proto_decl(trimmed: &str) -> Option<(SymbolKind, String)> {
    if let Some(after) = strip_keyword(trimmed, "message") {
        let name = take_ident(after)?;
        return Some((SymbolKind::Message, name.to_string()));
    }
    if let Some(after) = strip_keyword(trimmed, "service") {
        let name = take_ident(after)?;
        return Some((SymbolKind::Service, name.to_string()));
    }
    if let Some(after) = strip_keyword(trimmed, "rpc") {
        let name = take_ident(after)?;
        return Some((SymbolKind::Rpc, name.to_string()));
    }
    if let Some(after) = strip_keyword(trimmed, "enum") {
        let name = take_ident(after)?;
        return Some((SymbolKind::Enum, name.to_string()));
    }
    None
}

fn strip_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let s = s.trim_start();
    let rest = s.strip_prefix(kw)?;
    match rest.chars().next() {
        None => Some(rest),
        Some(ch) if !ch.is_alphanumeric() && ch != '_' => Some(rest),
        _ => None,
    }
}

fn take_ident(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let mut chars = s.char_indices();
    let (_, first) = chars.next()?;
    if !(first.is_alphabetic() || first == '_' || first == '$') {
        return None;
    }
    let mut end = first.len_utf8();
    for (idx, ch) in chars {
        if ch.is_alphanumeric() || ch == '_' || ch == '$' {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    Some(&s[..end])
}
