//! Field-weighted BM25 scoring over the index fields, and the symbols of a file a query matched.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use super::intern::DocId;
use super::symbols::{SymbolDef, SymbolKind};
use super::tokenize_code;

mod definitions;
mod relevance;
#[cfg(test)]
mod tests;

/// Ranking preferences from the caller's scope. These never admit a path.
#[derive(Clone, Copy, Debug, Default)]
pub struct SearchIntent<'a> {
    pub asked: super::DocClass,
    pub wants_tests: bool,
    /// Literal paths that explicitly override an earlier exclusion.
    pub preferred: &'a [&'a str],
}

/// What a test file's or test symbol's field weight is multiplied by, once, unless the query asks for tests.
pub(super) const TEST_ATTENUATION: f64 = 0.2;
/// Most symbols one hit names as matched.
pub(super) const MAX_MATCHED_SYMBOLS: usize = 4;
/// What the score of a file defining a symbol the query names whole is multiplied by.
pub(super) const EXACT_DEF_BOOST: f64 = 1.45;
/// What a query word's `~stem` key is weighted by, against its exact token's `1.0`.
pub(super) const STEM_WEIGHT: f64 = 0.45;
/// Most lines, and bytes, of a file's head [`extract_doc_header`] reads.
const DOC_HEADER_MAX_LINES: usize = 40;
const DOC_HEADER_MAX_BYTES: usize = 4096;
/// The openers of a Python docstring, each its own closer.
const DOCSTRING_QUOTES: &[&str] = &["\"\"\"", "'''"];
/// Words a prose query of at least [`PROSE_MIN_WORDS`] words is scored without.
const PROSE_STOPWORDS: &[&str] = &[
    "the", "a", "an", "to", "of", "in", "on", "for", "with", "by", "at", "is", "are", "was", "were", "be", "been", "as",
    "or", "and", "into", "from", "after", "before", "when", "where", "how", "what", "why", "does", "do", "did", "that",
    "this", "these", "those", "it", "its", "already", "not", "only", "than", "then", "about", "over", "under",
    "through", "between", "without",
];
/// Fewest whitespace words a query has before its stopwords are dropped.
const PROSE_MIN_WORDS: usize = 4;
/// Fewest content words that must remain for the stopwords to be dropped.
const PROSE_MIN_CONTENT_WORDS: usize = 2;

/// Query tokens that ask for test code, whatever the query's length.
const TEST_WORDS: &[&str] = &[
    "spec", "specs", "mock", "mocks", "stub", "fake", "fixture", "fixtures", "assert", "assertion", "proptest",
    "snapshot", "conformance", "regression", "unittest",
];
/// Query tokens that ask for test code only in a short query: in prose ("... after tests pass") they name a
/// condition, not the code wanted.
const GENERIC_TEST_WORDS: &[&str] = &["test", "tests", "testing"];
/// Most whitespace words a query has for [`GENERIC_TEST_WORDS`] to ask for test code.
const GENERIC_TEST_MAX_WORDS: usize = 3;
/// Substrings of the lowercased query that ask for test code.
const TEST_PATTERNS: &[&str] = &["test_", "_test", "#[test]", "cfg(test)", "tests/", ".test.", ".spec."];

/// Whether `query` asks for test code, so none of it is ranked down.
pub(crate) fn query_wants_tests(query: &str) -> bool {
    let lower = super::casefold::lowercase(query);
    let short = query.split_whitespace().count() <= GENERIC_TEST_MAX_WORDS;
    TEST_PATTERNS.iter().any(|pattern| lower.contains(pattern))
        || tokenize_code(query).iter().any(|token| {
            TEST_WORDS.contains(&token.as_str()) || (short && GENERIC_TEST_WORDS.contains(&token.as_str()))
        })
}

/// The lowercased whole words of `query`, split at everything but letters, digits and `_`.
pub(super) fn query_whole_words(query: &str) -> HashSet<String> {
    query
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Multiplier for a doc defining a non-`Impl` symbol (length >= 3) whose exact
/// case-insensitive name matches a whole query word. Attenuated for test files/symbols
/// when `!wants_tests` so test code never leapfrogs production definitions.
pub(super) fn exact_def_multiplier(
    symbols: &[SymbolDef],
    symbol_is_test: &[bool],
    is_test_file: bool,
    named_words: &HashSet<String>,
    wants_tests: bool,
) -> f64 {
    exact_def_multiplier_iter(
        symbols
            .iter()
            .enumerate()
            .filter(|(_, sym)| sym.kind != SymbolKind::Impl)
            .map(|(idx, sym)| (sym.name.as_str(), symbol_is_test.get(idx).copied().unwrap_or(false))),
        is_test_file,
        named_words,
        wants_tests,
    )
}

/// exact_def_multiplier over (name, is_test) pairs, so a caller holding borrowed symbol
/// fields need not materialize SymbolDefs to be scored. Impl filtering is left to the caller.
pub(super) fn exact_def_multiplier_iter<'a>(
    symbols: impl Iterator<Item = (&'a str, bool)>,
    is_test_file: bool,
    named_words: &HashSet<String>,
    wants_tests: bool,
) -> f64 {
    let mut best = 1.0_f64;
    for (name, symbol_is_test) in symbols {
        if name.len() < 3 {
            continue;
        }
        if named_words.contains(&name.to_ascii_lowercase()) {
            let is_test = is_test_file || symbol_is_test;
            let factor = if is_test && !wants_tests {
                1.0 + (EXACT_DEF_BOOST - 1.0) * TEST_ATTENUATION
            } else {
                EXACT_DEF_BOOST
            };
            best = best.max(factor);
        }
    }
    best
}

/// Whether `word`, bare of punctuation, is one of [`PROSE_STOPWORDS`].
fn is_prose_stopword(word: &str) -> bool {
    let bare = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
    PROSE_STOPWORDS.iter().any(|stop| bare.eq_ignore_ascii_case(stop))
}

/// The whitespace words of `query` it is scored on: without [`PROSE_STOPWORDS`] where it reads as prose (at least
/// [`PROSE_MIN_WORDS`] words, [`PROSE_MIN_CONTENT_WORDS`] of them content), else every word, so a short or
/// identifier query (`into`, `after_edit`) keeps all of them.
pub(super) fn content_words(query: &str) -> Vec<&str> {
    let words: Vec<&str> = query.split_whitespace().collect();
    let content: Vec<&str> = words.iter().copied().filter(|word| !is_prose_stopword(word)).collect();
    if words.len() >= PROSE_MIN_WORDS && content.len() >= PROSE_MIN_CONTENT_WORDS { content } else { words }
}

/// `s` with a trailing doubled consonant made single (`runn` -> `run`), except `ss`, `ll`, `zz` and `ff`.
fn undouble(s: &str) -> &str {
    match s.as_bytes() {
        [.., x, y] if x == y && !b"aeiouslzf".contains(x) => &s[..s.len() - 1],
        _ => s,
    }
}

/// `word` without one plural ending: `-ies` -> `-y`, `-sses`/`-shes`/`-ches`/`-xes` -> drop `es`, `-s` -> drop
/// `s` (not after `s`, `u` or `i`).
fn strip_plural(word: &str) -> String {
    let n = word.len();
    if n >= 5 && word.ends_with("ies") {
        format!("{}y", &word[..n - 3])
    } else if n >= 6 && ["sses", "shes", "ches", "xes"].iter().any(|end| word.ends_with(end)) {
        word[..n - 2].to_owned()
    } else if word.ends_with('s') && !["ss", "us", "is"].iter().any(|end| word.ends_with(end)) {
        word[..n - 1].to_owned()
    } else {
        word.to_owned()
    }
}

/// Derivational and tense endings, first match wins: (ending, least word length, replacement, whether a doubled
/// consonant left behind is made single).
const SUFFIXES: &[(&str, usize, &str, bool)] = &[
    ("ility", 7, "le", false), ("ity", 6, "", false), ("ation", 7, "", false), ("tion", 6, "t", false),
    ("tor", 7, "t", false), ("sor", 7, "s", false), ("ing", 6, "", true), ("ed", 5, "", true),
];

/// `word` without its first [`SUFFIXES`] ending, where at least 3 bytes holding a vowel remain.
fn strip_suffix(word: &str) -> String {
    let n = word.len();
    SUFFIXES
        .iter()
        .find(|(end, min, ..)| n >= *min && word.ends_with(end))
        .map(|&(end, _, with, undo)| {
            let base = &word[..n - end.len()];
            format!("{}{with}", if undo { undouble(base) } else { base })
        })
        .filter(|stem| stem.len() >= 3 && stem.bytes().any(|b| b"aeiouy".contains(&b)))
        .unwrap_or_else(|| word.to_owned())
}

/// The inflection-free stem of a lowercase ASCII word of at least 4 letters, so `commands`/`command`,
/// `collapse`/`collapsed`/`collapsing` and `stable`/`stability` each share one; `None` for any other token.
/// One plural ending goes, then one derivational or tense ending, then a silent `e` (on 5 or more letters).
pub(super) fn canonical_stem(tok: &str) -> Option<String> {
    if tok.len() < 4 || !tok.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    let mut stem = strip_suffix(&strip_plural(tok));
    if stem.len() >= 5 && stem.ends_with('e') && !["ee", "ie", "ye"].iter().any(|end| stem.ends_with(end)) {
        stem.pop();
    }
    Some(stem)
}

/// The `~`-prefixed index key of `tok`'s [`canonical_stem`]; no token holds `~`, so it never meets an exact one.
pub(super) fn stem_key(tok: &str) -> Option<String> {
    canonical_stem(tok).map(|stem| format!("~{stem}"))
}

/// Adds each exact term's [`stem_key`] to `terms`, counted as often as the term. Called once per field, after its
/// exact tokens are counted; the field's length stays the exact token count.
pub(super) fn add_stem_terms(terms: &mut HashMap<String, u32>) {
    add_stem_terms_capped(terms, usize::MAX);
}

/// [`add_stem_terms`] adding no new key once `terms` holds `max_unique`, while a key already there still counts.
/// Where the cap can bind, the stems go in key order, so which are kept never hangs on the map's order.
pub(super) fn add_stem_terms_capped(terms: &mut HashMap<String, u32>, max_unique: usize) {
    // No tilde-stem when its stem == term (e.g. search): the exact token is already indexed.
    let mut stems: Vec<(String, u32)> = terms
        .iter()
        .filter_map(|(term, &tf)| stem_key(term).filter(|key| key[1..] != *term).map(|key| (key, tf)))
        .collect();
    if terms.len().saturating_add(stems.len()) > max_unique {
        stems.sort_unstable();
    }
    for (key, tf) in stems {
        if let Some(count) = terms.get_mut(&key) {
            *count += tf;
        } else if terms.len() < max_unique {
            terms.insert(key, tf);
        }
    }
}

/// Whether a line before a Python module's docs is a coding comment or a `__future__` import.
fn is_python_preamble(line: &str) -> bool {
    line.starts_with("from __future__ import")
        || (line.starts_with('#') && (line.contains("-*-") || line.contains("coding:") || line.contains("coding=")))
}

/// `rest` up to `close`, or all of it with `block` left open on `close`.
fn open_block<'a>(rest: &'a str, close: &'static str, block: &mut Option<&'static str>) -> &'a str {
    if let Some(at) = rest.find(close) {
        return &rest[..at];
    }
    *block = Some(close);
    rest
}

/// The leading module or file doc comment of `content` (Rust `//!`, `///`, `/*! */`, `/** */`; Python `#` lines
/// and a module docstring; `//` and `/* */` headers), its delimiters stripped and its lines joined with `\n`.
/// Reads at most [`DOC_HEADER_MAX_LINES`] lines and [`DOC_HEADER_MAX_BYTES`] bytes; skips blank lines, a shebang
/// or inner attribute (`#!`), Python's coding comment and `__future__` imports, and copyright or SPDX lines;
/// stops at the first line of code.
pub(super) fn extract_doc_header(content: &str) -> String {
    let end = (0..=content.len().min(DOC_HEADER_MAX_BYTES)).rev().find(|&at| content.is_char_boundary(at)).unwrap_or(0);
    let mut out: Vec<&str> = Vec::new();
    let mut block: Option<&'static str> = None;
    for line in content[..end].lines().take(DOC_HEADER_MAX_LINES) {
        let line = line.trim();
        let text = if let Some(close) = block {
            let at = line.find(close);
            block = block.filter(|_| at.is_none());
            let inner = at.map_or(line, |at| &line[..at]);
            if close == "*/" { inner.trim_start_matches('*') } else { inner }
        } else if line.is_empty() || line.starts_with("#!") || is_python_preamble(line) {
            continue;
        } else if let Some(rest) = ["//!", "///", "//"].iter().find_map(|open| line.strip_prefix(open)) {
            rest
        } else if let Some(rest) = line.strip_prefix("/*") {
            open_block(rest, "*/", &mut block).trim_start_matches(['*', '!'])
        } else if let Some(quote) = DOCSTRING_QUOTES.iter().find(|q| line.trim_start_matches(['r', 'u', 'R', 'U']).starts_with(**q)) {
            open_block(&line.trim_start_matches(['r', 'u', 'R', 'U'])[quote.len()..], quote, &mut block)
        } else if line.starts_with('#') && line[1..].chars().next().is_none_or(|c| c.is_whitespace() || c == '#') {
            line.trim_start_matches('#')
        } else {
            break;
        };
        let text = text.trim();
        let lower = text.to_ascii_lowercase();
        if !text.is_empty() && !lower.contains("copyright") && !lower.contains("spdx-license-identifier") {
            out.push(text);
        }
    }
    out.join("\n")
}

/// One query word: its exact token and, where it has one, its `~stem` key. A doc matching either covers it once.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct QueryConcept {
    pub(super) exact: String,
    pub(super) stem: Option<String>,
}

/// Concept bitmasks for a single-token compound identifier query (e.g. `pin_checked` or `HttpHostAdmit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CompoundQuery {
    /// Bit for the concatenated compound concept (disjoint from `subtoken_mask`; only built when disjoint).
    pub(super) compound_mask: u64,
    /// Bits for the `>= 2` distinct sub-token concepts.
    pub(super) subtoken_mask: u64,
}

/// A key the fields are scored on, its weight (`1.0` exact, [`STEM_WEIGHT`] stem) and the concept it covers.
#[derive(Debug)]
pub(super) struct PlannedTerm {
    pub(super) key: String,
    pub(super) weight: f64,
    pub(super) concept: usize,
}

/// What a query is scored on, made once per search by [`plan_query`].
#[derive(Debug, Default)]
pub(super) struct QueryPlan {
    content_mask: u64,
    pub(super) path_intent: Option<super::DocClass>,
    pub(super) definitions: std::collections::BTreeMap<super::overlay::DocKey, super::graph::DefinitionRank>,
    /// The query's concepts, deduplicated by stem.
    pub(super) concepts: Vec<QueryConcept>,
    pub(super) terms: Vec<PlannedTerm>,
    /// The exact tokens, which name a hit's matched symbols.
    pub(super) exact: HashSet<String>,
    /// The exact tokens and their unprefixed stems, which choose a snippet's line.
    pub(super) snippet_terms: HashSet<String>,
    /// The whole content words, for [`exact_def_multiplier`].
    pub(super) named_words: HashSet<String>,
    /// Set for a single-token compound identifier query, to attenuate partial sub-token matches.
    pub(super) compound: Option<CompoundQuery>,
}

impl QueryPlan {
    pub(super) fn path_weight(&self, path: &str) -> f64 {
        self.path_intent.map_or(1.0, |asked| asked.path_weight(path))
    }

    /// [`coverage_multiplier`] for the concepts `mask` covers, attenuated when the query is one compound
    /// identifier and `mask` matches some but not all of its sub-tokens without the compound itself.
    pub(super) fn score_coverage_multiplier(&self, mask: u64) -> f64 {
        let mask = if self.conceptual() && self.concepts.len() <= 32 {
            (mask | (mask >> 32)) & u64::from(u32::MAX)
        } else { mask };
        let base = coverage_multiplier(mask, self.concepts.len());
        let Some(compound) = self.compound else {
            return base;
        };
        if (mask & compound.compound_mask) != 0 {
            return base;
        }
        let sub_total = compound.subtoken_mask.count_ones();
        if sub_total < 2 {
            return base;
        }
        let sub_matched = (mask & compound.subtoken_mask).count_ones();
        if sub_matched >= sub_total {
            return base;
        }
        let frac = f64::from(sub_matched) / f64::from(sub_total);
        base * frac * frac
    }
}

/// Whether `word`, stripped of leading and trailing wrapper delimiters (quotes, backtick, parentheses, comma,
/// semicolon), is a non-empty run of letters, digits, `_` and `-` (one identifier chunk such as `pin_checked`
/// or `HttpHostAdmit`); paths and qualified names keep their `.`, `/` or `:` and are rejected.
fn is_single_ident_chunk(word: &str) -> bool {
    let trimmed = word.trim_matches(['`', '"', '\'', '(', ')', ',', ';']);
    !trimmed.is_empty() && trimmed.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

/// The [`QueryPlan`] of `query`'s [`content_words`]: each distinct token scored exact, and each distinct stem
/// once, both covering the token's concept.
pub(super) fn plan_query(query: &str) -> QueryPlan {
    let words = content_words(query);
    let mut plan = QueryPlan { named_words: query_whole_words(&words.join(" ")), ..QueryPlan::default() };
    // Query-side aliases use the existing v16 postings. Both spellings
    // cover one concept without changing how identifiers are indexed.
    let prose = words.iter().filter(|w| !is_prose_stopword(w)).count() >= 3;
    let mut concept_of: HashMap<String, usize> = HashMap::new();
    let mut root_stems: Vec<(String, usize)> = Vec::new();
    let is_single_ident = words.len() == 1 && is_single_ident_chunk(words[0]);
    let single_tokens = if is_single_ident { tokenize_code(words[0]) } else { Vec::new() };
    let has_compound = is_single_ident
        && single_tokens.len() >= 3
        && single_tokens[0].len() == single_tokens[1..].iter().map(String::len).sum::<usize>()
        && single_tokens[0] == single_tokens[1..].concat();
    let tokens: Vec<String> = if is_single_ident {
        single_tokens
    } else {
        words.iter().flat_map(|word| tokenize_code(word)).collect()
    };
    let mut compound_concept: Option<usize> = None;
    let mut subtoken_mask: u64 = 0;
    // Pass 1: concepts and exact terms, in query order, each distinct token once.
    for (idx, tok) in tokens.into_iter().enumerate() {
        if !plan.exact.insert(tok.clone()) {
            continue;
        }
        let mut stem = canonical_stem(&tok);
        if prose && stem.as_deref() == Some("stabiliz") {
            stem = Some("stabl".into());
        }
        let key = stem.as_ref().map(|s| format!("~{s}"));
        let next = plan.concepts.len();
        let concept = *concept_of.entry(key.clone().unwrap_or_else(|| tok.clone())).or_insert(next);
        if concept == next {
            if let Some(key) = &key {
                plan.terms.push(PlannedTerm { key: key.clone(), weight: STEM_WEIGHT, concept });
                if prose && key == "~stabl" {
                    plan.terms.push(PlannedTerm { key: "~stabiliz".into(), weight: STEM_WEIGHT, concept });
                }
                root_stems.push((stem.clone().unwrap(), concept));
            }
            plan.concepts.push(QueryConcept { exact: tok.clone(), stem: key });
        }
        if idx == 0 && has_compound {
            compound_concept = Some(concept);
        }
        if is_single_ident && (idx > 0 || !has_compound) && concept < 64 {
            subtoken_mask |= 1u64 << concept;
        }
        if let Some(stem) = stem.as_ref().filter(|stem| **stem != tok) {
            plan.snippet_terms.insert(stem.clone());
        }
        plan.snippet_terms.insert(tok.clone());
        let weight = if stem.as_deref() == Some(tok.as_str()) { 1.0 + STEM_WEIGHT } else { 1.0 };
        plan.terms.push(PlannedTerm { key: tok, weight, concept });
    }
    if is_single_ident && plan.concepts.len() <= 64 && subtoken_mask.count_ones() >= 2 {
        let compound_bit = compound_concept.filter(|&c| c < 64).map_or(0, |c| 1u64 << c);
        if (compound_bit & subtoken_mask) == 0 {
            plan.compound = Some(CompoundQuery { compound_mask: compound_bit, subtoken_mask });
        }
    }
    // Pass 2: each concept's root-stem exact term, unless a query token already is that stem.
    for (stem, concept) in root_stems {
        if !plan.exact.contains(&stem) {
            plan.terms.push(PlannedTerm { key: stem, weight: STEM_WEIGHT, concept });
        }
    }
    if prose {
        plan.expand_concepts();
    }
    plan
}

/// What a doc's score is multiplied by for the share of a query's `total` concepts it covers (`mask`'s bits):
/// `0.5 + 0.5 * cov²`, so all covered is `1.0` and fewer fall off quadratically; `1.0` under 2 concepts.
pub(super) fn coverage_multiplier(mask: u64, total: usize) -> f64 {
    let total = total.min(64);
    if total < 2 {
        return 1.0;
    }
    let cov = (f64::from(mask.count_ones()) / total as f64).clamp(0.0, 1.0);
    0.5 + 0.5 * cov * cov
}

/// Per-doc BM25 sums over every field, and the bitmask of query concepts (the first 64) each doc matched.
#[derive(Debug, Default)]
pub(super) struct QueryScores {
    pub(super) scores: HashMap<DocId, f64>,
    pub(super) masks: HashMap<DocId, u64>,
}
/// The symbols whose names share a token with the query, best first and at most [`MAX_MATCHED_SYMBOLS`], each with
/// whether it is test code (`symbol_is_test` is parallel to `symbols`). Unless `wants_tests`, production symbols
/// come first; then a symbol the query names whole, then more matching tokens, then the earlier line.
pub(super) fn find_matched_symbols(
    symbols: &[SymbolDef],
    symbol_is_test: &[bool],
    query: &str,
    query_set: &HashSet<String>,
    wants_tests: bool,
) -> Vec<(SymbolDef, bool)> {
    find_matched_symbols_iter(
        symbols.iter().enumerate().map(|(idx, sym)| {
            (
                sym.name.as_str(),
                sym.kind,
                sym.start_line,
                sym.end_line,
                symbol_is_test.get(idx).copied().unwrap_or(false),
            )
        }),
        query,
        query_set,
        wants_tests,
    )
}

/// True for one-line module declarations (`mod foo;`, `pub mod foo;`) that carry no inline body.
pub(crate) fn is_declaration_stub(kind: SymbolKind, start_line: usize, end_line: usize) -> bool {
    kind == SymbolKind::Module && end_line <= start_line.saturating_add(1)
}

/// A matched symbol awaiting its rank in find_matched_symbols_iter, borrowing the caller's fields
/// so no SymbolDef is built unless it reaches the winners.
struct ScoredSymbol<'a> {
    test_first: bool,
    is_stub: bool,
    not_exact: bool,
    matched: Reverse<usize>,
    start_line: usize,
    idx: usize,
    name: &'a str,
    kind: SymbolKind,
    end_line: usize,
    is_test: bool,
}

/// find_matched_symbols over (name, kind, start_line, end_line, is_test) borrowed fields; a
/// SymbolDef is built only for the MAX_MATCHED_SYMBOLS winners.
pub(super) fn find_matched_symbols_iter<'a>(
    symbols: impl Iterator<Item = (&'a str, SymbolKind, usize, usize, bool)>,
    query: &str,
    query_set: &HashSet<String>,
    wants_tests: bool,
) -> Vec<(SymbolDef, bool)> {
    let named = query_whole_words(query);
    let mut scored: Vec<ScoredSymbol<'_>> = Vec::new();
    for (idx, (name, kind, start_line, end_line, is_test)) in symbols.enumerate() {
        let mut matched = 0usize;
        let mut counted = HashSet::new();
        for tok in tokenize_code(name) {
            if query_set.contains(&tok) && counted.insert(tok) {
                matched += 1;
            }
        }
        if matched > 0 {
            let lower = name.to_ascii_lowercase();
            let exact = named.contains(&lower) || query_set.contains(&lower);
            scored.push(ScoredSymbol {
                test_first: !wants_tests && is_test,
                is_stub: is_declaration_stub(kind, start_line, end_line),
                not_exact: !exact,
                matched: Reverse(matched),
                start_line,
                idx,
                name,
                kind,
                end_line,
                is_test,
            });
        }
    }
    scored.sort_by_key(|s| (s.test_first, s.is_stub, s.not_exact, s.kind == SymbolKind::Impl, s.matched, s.start_line, s.idx));
    scored
        .into_iter()
        .take(MAX_MATCHED_SYMBOLS)
        .map(|s| (SymbolDef { name: s.name.to_owned(), kind: s.kind, start_line: s.start_line, end_line: s.end_line }, s.is_test))
        .collect()
}
