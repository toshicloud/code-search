//! Prepare one file without holding the index lock.

use std::collections::HashMap;
use std::sync::Arc;

use crate::sha256::sha256_bytes;

use super::compress::{self, CompressedContent, count_terms, field_terms};
use super::shard::trigram::{extract_doc_trigrams, extract_worker_trigrams};
use super::ast_arena::CompactAstAnalysis;
use super::{DocClass, IndexedDoc, PrecomputedTrigrams, SymbolDef, SymbolKind, ast, graph, ingest_guard, scoring};

/// A file's index entry made without touching any [`super::CodeSearchIndex`], so the parse, tokens and hash can be made
/// off any lock and committed by [`super::CodeSearchIndex::upsert_prepared`].
#[derive(Debug)]
pub struct PreparedDoc {
    pub(super) doc: IndexedDoc,
    /// Each field's term frequencies, interned into `doc`'s term ids on commit and then dropped.
    pub(super) prod_symbol_terms: HashMap<String, u32>,
    pub(super) test_symbol_terms: HashMap<String, u32>,
    pub(super) path_terms: HashMap<String, u32>,
    pub(super) doc_header_terms: HashMap<String, u32>,
    pub(super) body_terms: HashMap<String, u32>,
    /// The tree-sitter parse lowered into a per-file flat byte arena; on commit its symbols go to the call graph.
    pub(super) analysis: Option<CompactAstAnalysis>,
}

impl PreparedDoc {
    /// The index path the document is for.
    pub fn path(&self) -> &str {
        &self.doc.path
    }
}

/// Makes `path`'s index entry for `content` with no index held: the parse (taken from `analysis` where it is
/// given, for a language [`ast::AstLang`] names; any other path keeps its line parser), the field tokens and the
/// content's `sha256`. `None` where `content` exceeds `max_file_bytes` or holds a NUL byte (binary content).
pub(crate) fn prepare_doc(
    path: impl Into<String>,
    content: Arc<str>,
    analysis: Option<ast::AstFileAnalysis>,
    max_file_bytes: usize,
) -> Option<PreparedDoc> {
    prepare_doc_with_sha256(path, content, analysis, None, max_file_bytes)
}

fn parse_sha256_hex(s: &str) -> Option<[u8; 32]> {
    let hex = s.strip_prefix("sha256:").unwrap_or(s);
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, p) in hex.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()?;
    }
    Some(out)
}

/// Prepares a document for insertion into [`super::CodeSearchIndex`], taking the lowercase hex SHA-256 of
/// `content`'s bytes from `sha256_hex` where it is given, so a caller that hashed them already doesn't hash them twice.
pub fn prepare_doc_with_sha256(
    path: impl Into<String>,
    content: Arc<str>,
    analysis: Option<ast::AstFileAnalysis>,
    sha256_hex: Option<&str>,
    max_file_bytes: usize,
) -> Option<PreparedDoc> {
    let compact = analysis.map(|a| CompactAstAnalysis::from_analysis(&a));
    prepare_doc_inner(path, content, compact, sha256_hex, max_file_bytes, false)
}

/// Like [`prepare_doc_with_sha256`], accepting a pre-compacted arena analysis and dropping `content`
/// when external content backing holds the verified file bytes (preserving only raw length for shard metadata).
pub fn prepare_doc_with_sha256_compact(
    path: impl Into<String>,
    content: Arc<str>,
    analysis: Option<CompactAstAnalysis>,
    sha256_hex: Option<&str>,
    max_file_bytes: usize,
    drop_content: bool,
) -> Option<PreparedDoc> {
    prepare_doc_inner(path, content, analysis, sha256_hex, max_file_bytes, drop_content)
}

fn prepare_doc_inner(
    path: impl Into<String>,
    content: Arc<str>,
    analysis: Option<CompactAstAnalysis>,
    sha256_hex: Option<&str>,
    max_file_bytes: usize,
    drop_content: bool,
) -> Option<PreparedDoc> {
    let path = path.into();
    if ingest_guard::is_denied_secret_path(&path)
        || content.len() > max_file_bytes
        || content.as_bytes().contains(&0)
    {
        return None;
    }
    let minified = ingest_guard::is_minified_or_pathological(&content);
    let analysis = if !ast::is_parseable_path(&path) {
        None
    } else if minified {
        Some(CompactAstAnalysis::default())
    } else {
        analysis.or_else(|| {
            let parsed = ast::analyze_file(&path, &content);
            (!ast::last_parse_timed_out()).then(|| CompactAstAnalysis::from_analysis(&parsed))
        })
    };
    let symbols = if analysis.is_some() || minified {
        Vec::new()
    } else {
        extract_fallback_symbols(&path, &content)
    };

    let is_test_file = ast::is_test_file_path(&path);
    let mut prod_symbol_terms: HashMap<String, u32> = HashMap::new();
    let mut prod_symbol_len = 0usize;
    let mut test_symbol_terms: HashMap<String, u32> = HashMap::new();
    let mut test_symbol_len = 0usize;
    let parsed = analysis
        .iter()
        .flat_map(|a| a.symbols.iter().map(|s| (a.str(s.name), s.is_test)));
    for (name, is_test) in parsed.chain(symbols.iter().map(|def| (def.name.as_str(), is_test_file))) {
        if is_test {
            test_symbol_len += count_terms(name, &mut test_symbol_terms);
        } else {
            prod_symbol_len += count_terms(name, &mut prod_symbol_terms);
        }
    }

    scoring::add_stem_terms(&mut prod_symbol_terms);
    scoring::add_stem_terms(&mut test_symbol_terms);
    let clean_content = ingest_guard::strip_invisible_unicode(&content);
    let (path_terms, path_len) = field_terms(&path);
    let (doc_header_terms, doc_header_len) =
        field_terms(&scoring::extract_doc_header(&clean_content));
    // A non-code bulk or minified file posts no body terms, and stays a census candidate through `body_truncated`.
    let (body_terms, body_len, body_truncated) = if minified || compress::is_body_noise_path(&path) {
        (HashMap::new(), 0, true)
    } else {
        compress::body_terms(&clean_content)
    };

    // The fallback's ASCII word boundaries can split a Unicode token,
    // a normalized token or an overlong hyphenated chunk omitted by tokenization.
    let body_truncated = body_truncated || (compress::text_only(&path)
        && (clean_content.len() != content.len() || content
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .any(|chunk| chunk.len() > super::MAX_TOKEN_BYTES || !chunk.is_ascii())));
    let class = DocClass::of(&path, &content);
    let total_lines = content.lines().count();
    let sha256_str = std::sync::OnceLock::new();
    let sha256 = match sha256_hex {
        Some(hex) => match parse_sha256_hex(hex) {
            Some(bytes) => Some(bytes),
            None => {
                let _ = sha256_str.set(hex.to_owned().into_boxed_str());
                None
            }
        },
        None => Some(sha256_bytes(content.as_bytes())),
    };
    let extract = if drop_content { extract_worker_trigrams } else { extract_doc_trigrams };
    let trigrams = match extract(content.as_bytes(), body_truncated && !compress::text_only(&path)) {
        Some(keys) => PrecomputedTrigrams::Ready(keys),
        None => PrecomputedTrigrams::Unindexed,
    };
    // Keep RAM content for JS/TS config candidates until `upsert_ts_config` reads it on commit,
    // and for docs without a raw SHA-256 digest (which the shard writer always stores inline).
    let stored_content = if drop_content && sha256.is_some() && !graph::is_ts_config_candidate(&path) {
        CompressedContent::External { raw_len: content.len() }
    } else {
        CompressedContent::from_arc(content)
    };
    let doc = IndexedDoc {
        mentions: Box::default(),
        trigrams,
        path,
        content: stored_content,
        body_truncated,
        sha256,
        sha256_str,
        fallback_symbols: symbols.into_boxed_slice(),
        cached_symbols: std::sync::OnceLock::new(),
        prod_symbol_ids: Box::default(),
        prod_symbol_len,
        test_symbol_ids: Box::default(),
        test_symbol_len,
        path_ids: Box::default(),
        path_len,
        doc_header_ids: Box::default(),
        doc_header_len,
        body_ids: Box::default(),
        body_len,
        total_lines,
        is_test_file,
        class,
        fallback_symbol_is_test: Box::default(),
    };
    Some(PreparedDoc {
        doc,
        prod_symbol_terms,
        test_symbol_terms,
        path_terms,
        doc_header_terms,
        body_terms,
        analysis,
    })
}

/// A parseable file reaches this fallback only on timeout. The general extractor would run the
/// same parser again and overwrite the timeout flag the walk needs. Keep only line-local names.
fn extract_fallback_symbols(path: &str, content: &str) -> Vec<SymbolDef> {
    if !ast::is_parseable_path(path) {
        return super::extract_symbols(path, content);
    }
    let mut in_comment = false;
    let mut symbols = Vec::new();
    for (i, line) in content.lines().enumerate() {
        let code = super::symbols::strip_comments_and_strings(line, &mut in_comment);
        let mut words = code.split_whitespace();
        let Some(keyword) = words.find(|w| {
            !matches!(
                *w,
                "pub"
                    | "pub(crate)"
                    | "export"
                    | "default"
                    | "async"
                    | "unsafe"
                    | "public"
                    | "abstract"
            )
        }) else {
            continue;
        };
        let kind = match keyword {
            "fn" | "func" | "function" | "def" => SymbolKind::Function,
            "struct" => SymbolKind::Struct,
            "enum" => SymbolKind::Enum,
            "class" => SymbolKind::Class,
            "interface" => SymbolKind::Interface,
            "trait" => SymbolKind::Trait,
            "type" => SymbolKind::Type,
            "mod" => SymbolKind::Module,
            "const" => SymbolKind::Const,
            _ => continue,
        };
        let Some(word) = words.next() else { continue };
        let name = word
            .split(|c: char| c != '_' && !c.is_alphanumeric())
            .next()
            .unwrap_or_default();
        if !name.is_empty() {
            symbols.push(SymbolDef {
                name: name.to_owned(),
                kind,
                start_line: i + 1,
                end_line: i + 1,
            });
        }
    }
    symbols
}

#[test]
fn timeout_fallback_keeps_line_symbols_without_restarting_the_parser() {
    let before = ast::thread_parser_count();
    let defs = extract_fallback_symbols(
        "example.rs",
        "// fn skipped() {}\npub async fn resume() {}\n",
    );
    assert_eq!(ast::thread_parser_count(), before);
    assert_eq!(defs.len(), 1);
    assert_eq!(defs[0].name, "resume");
    assert_eq!(defs[0].start_line, 2);
}
