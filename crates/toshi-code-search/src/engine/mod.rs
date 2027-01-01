//! Live, incremental, field-weighted BM25 and structural code search engine.
//!
//! Pure `std` implementation with zero filesystem, network, or process access:
//! - Identifier-aware code tokenizer (`camelCase`, `PascalCase`, acronyms, `snake_case`,
//!   `kebab-case`, path/module separators, and compound-token boosting).
//! - Error-tolerant tree-sitter symbol, import and reference extraction for Rust,
//!   TypeScript/JavaScript, Python, Go, C and Java (`ast`), and a line parser for Protobuf.
//! - Incremental field-weighted BM25 index across `symbol_defs`, `file_path`, `doc_header` and `body` fields
//!   with exact document-frequency maintenance on upsert/remove and UTF-8-safe bounded snippets; each field also
//!   indexes `~stem` keys, scored at a lower weight, and a multi-word query ranks by the share of it a file covers.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use sha2::{Digest, Sha256};

pub mod ast;
pub mod ast_arena;
mod ast_langs;
pub mod caller_check;
pub mod casefold;
pub mod compiler_edges;
#[cfg(test)]
mod compiler_edges_tests;
mod compress;
mod doc_class;
pub mod graph;
pub(crate) mod ingest_guard;
mod intern;
mod overlay;
mod graph_queries;
mod prepare;
pub use shard::cold::ColdShardBuilder;
pub use shard::trigram::clear_trigram_scratch;
pub mod scip_import;
pub mod sfc;
pub mod shaping;
pub(crate) mod scoring;
pub(super) mod shard;
mod snippet;
mod symbols;

pub use caller_check::multilevel::{
    CallerResolve, CallerTarget, LevelOpen, MultiLevelCallerCheck, is_docs_path, run_multilevel,
};
pub use caller_check::{CallerCheckReport, FrontierReason, FrontierSite, clear_caller_parse_cache};
pub use shard::content_cache::clear_shared_content_cache;
pub use graph_queries::clear_shared_caller_check_cache;
pub use ingest_guard::is_denied_secret_path;
use compiler_edges::CompilerEdgeStore;
pub use compiler_edges::{CompilerEdge, CompilerEdgeKind, EdgeSource};
pub use scip_import::{MAX_SCIP_BYTES, ScipError};
pub use graph::{
    DEFAULT_MAX_SITES_PER_SYMBOL, DependentFile, FileDiff, FileImpactReport, GraphCaps, GraphEdge, Implementer,
    ReachingTest, ReachingTests, RemovedSymbolImpact, RemovedSymbolsReport, StoppedHub, SurvivingSite,
    SurvivingSiteKind, SymbolGraph, SymbolLocation, TestHop, TraitDispatch, TransitiveCallerEdge,
    TransitiveCallersReport, verify_call_line_fresh,
};
pub use shaping::{ConfidenceTier, DirGroupCount, ShapedSearch, classify_search};
use compress::CompressedContent;
pub use doc_class::DocClass;
pub use scoring::SearchIntent;
pub use ast_arena::CompactAstAnalysis;
pub use prepare::{PreparedDoc, prepare_doc_with_sha256, prepare_doc_with_sha256_compact};
use prepare::prepare_doc;
use intern::{DocId, FieldIndex, TermId, TermInterner};
use overlay::{BaseLayer, DocRef};

#[cfg(test)]
use symbols::{strip_comments_and_strings, strip_comments_and_strings_owned};
pub use ast::{AstFileAnalysis, AstLang, analyze_file, clear_thread_parsers};
pub use ast::{is_c_header, is_test_path};
pub use symbols::{SymbolDef, SymbolKind, extract_symbols};

/// Maximum byte length for any emitted token so minified or base64 blobs cannot bloat memory.
const MAX_TOKEN_BYTES: usize = 128;
/// Most distinct body terms (exact tokens, then `~stem` keys) one file posts; its body length stays exact.
pub(crate) const MAX_UNIQUE_BODY_TOKENS: usize = 20_000;

/// Splits source code or a query into lowercase, identifier-aware tokens.
///
/// Handles `camelCase`, `PascalCase`, acronym boundaries (`HTMLParser` -> `html`, `parser`;
/// `getHTTPUrl` -> `get`, `http`, `url`), `snake_case`, `kebab-case`, `::`, `.`, `/`, and
/// punctuation. When an identifier splits into 2 or more sub-tokens, emits both the normalized
/// lowercase compound token (without `_` or `-`) and each individual sub-token so exact
/// identifier queries receive a natural boost while sub-token queries still match.
pub fn tokenize_code(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for_each_token(text, &mut |token| tokens.push(token.to_owned()));
    tokens
}

/// The sub-tokens of one identifier chunk, lowercased and stored back to back in `buf`, so a compound token is
/// the whole buffer and no token is a separate allocation.
#[derive(Default)]
struct Scratch {
    buf: Vec<u8>,
    ranges: Vec<(usize, usize)>,
}

/// Hands every token [`tokenize_code`] would return, in the same order, to `emit` without allocating one `String`
/// per token.
fn for_each_token(text: &str, emit: &mut impl FnMut(&str)) {
    let clean = ingest_guard::strip_invisible_unicode(text);
    let text = clean.as_ref();
    let mut scratch = Scratch::default();
    let mut chunk_start: Option<usize> = None;

    for (idx, ch) in text.char_indices() {
        let in_chunk = ch.is_alphanumeric() || ch == '_' || ch == '-';
        if in_chunk {
            if chunk_start.is_none() {
                chunk_start = Some(idx);
            }
        } else if let Some(start) = chunk_start.take() {
            emit_chunk_tokens(&text[start..idx], &mut scratch, emit);
        }
    }
    if let Some(start) = chunk_start {
        emit_chunk_tokens(&text[start..], &mut scratch, emit);
    }
}

fn emit_chunk_tokens(raw_chunk: &str, scratch: &mut Scratch, emit: &mut impl FnMut(&str)) {
    let trimmed = raw_chunk.trim_matches(['_', '-']);
    if trimmed.is_empty() || trimmed.len() > MAX_TOKEN_BYTES {
        return;
    }

    scratch.buf.clear();
    scratch.ranges.clear();
    for segment in trimmed.split(['_', '-']) {
        if segment.is_empty() || segment.len() > MAX_TOKEN_BYTES {
            continue;
        }
        split_camel_and_acronyms(segment, scratch);
    }

    if scratch.ranges.is_empty() {
        return;
    }

    let buf = std::str::from_utf8(&scratch.buf).expect("lowercased UTF-8 tokens");
    if scratch.ranges.len() >= 2 && buf.len() <= MAX_TOKEN_BYTES {
        emit(buf);
    }
    for &(from, to) in &scratch.ranges {
        emit(&buf[from..to]);
    }
}

fn split_camel_and_acronyms(segment: &str, scratch: &mut Scratch) {
    let mut chars = segment.char_indices().peekable();
    let Some((_, mut prev)) = chars.next() else {
        return;
    };

    let mut start = 0usize;
    while let Some((i, cur)) = chars.next() {
        let next = chars.peek().map(|&(_, ch)| ch);

        let boundary = (prev.is_lowercase() && cur.is_uppercase())
            || (prev.is_numeric() && cur.is_uppercase())
            || (prev.is_uppercase() && cur.is_uppercase() && next.is_some_and(char::is_lowercase));

        if boundary {
            push_lowercase_slice(&segment[start..i], scratch);
            start = i;
        }
        prev = cur;
    }
    push_lowercase_slice(&segment[start..], scratch);
}

fn push_lowercase_slice(slice: &str, scratch: &mut Scratch) {
    let from = scratch.buf.len();
    if !casefold::fold_ascii_lowercase_into(slice.as_bytes(), &mut scratch.buf) {
        scratch.buf.truncate(from);
        for c in slice.chars().flat_map(char::to_lowercase) {
            scratch.buf.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
    }
    let len = scratch.buf.len() - from;
    if len == 0 || len > MAX_TOKEN_BYTES {
        scratch.buf.truncate(from);
    } else {
        scratch.ranges.push((from, scratch.buf.len()));
    }
}

/// Configuration for [`CodeSearchIndex`].
#[derive(Debug, Clone)]
pub struct CodeSearchConfig {
    pub k1: f64,
    pub b: f64,
    pub symbol_weight: f64,
    pub path_weight: f64,
    pub doc_header_weight: f64,
    pub body_weight: f64,
    pub max_file_bytes: usize,
    pub max_line_bytes: usize,
    pub snippet_context_lines: usize,
    pub max_snippet_bytes: usize,
}

impl Default for CodeSearchConfig {
    fn default() -> Self {
        Self {
            k1: 1.2,
            b: 0.75,
            symbol_weight: 3.0,
            path_weight: 2.0,
            doc_header_weight: 2.0,
            body_weight: 1.0,
            max_file_bytes: 1_048_576,
            max_line_bytes: 4096,
            snippet_context_lines: 2,
            max_snippet_bytes: 1024,
        }
    }
}

/// A single ranked search result returned by [`CodeSearchIndex::search`].
#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    pub path: String,
    pub score: f64,
    pub matched_symbols: Vec<SymbolDef>,
    pub snippet: String,
    pub snippet_start_line: usize,
    pub snippet_end_line: usize,
    pub total_lines: usize,
    pub is_test_file: bool,
    /// Its file is generated or a fixture and the query asked for neither, so it was ranked down.
    pub demoted: bool,
}


#[derive(Debug, Default)]
pub(crate) enum PrecomputedTrigrams {
    #[default]
    Uncomputed,
    Unindexed,
    Ready(Box<[u32]>),
}

impl IndexedDoc {
    fn attach_graph(&mut self, graph: &mut graph::CallGraph, analysis: Option<CompactAstAnalysis>) {
        if let Some(analysis) = &analysis {
            graph.upsert_compact_file(&self.path, analysis);
        } else if graph::is_ts_config_candidate(&self.path) {
            let text = (self.content.raw_len() <= graph::MAX_TS_CONFIG_BYTES).then(|| self.content.as_cow());
            graph.upsert_ts_config(&self.path, text.as_deref());
        }
        self.attach_analysis(analysis);
    }

    fn attach_analysis(&mut self, analysis: Option<CompactAstAnalysis>) {
        if let Some(analysis) = analysis {
            self.mentions = analysis.mentions;
            self.fallback_symbols = Box::default();
            self.fallback_symbol_is_test = Box::default();
        } else {
            self.fallback_symbol_is_test = vec![self.is_test_file; self.fallback_symbols.len()].into_boxed_slice();
        }
    }
}

impl PrecomputedTrigrams {
    fn as_input(&self) -> Option<Option<&[u32]>> {
        match self {
            Self::Uncomputed => None,
            Self::Unindexed => Some(None),
            Self::Ready(keys) => Some(Some(keys)),
        }
    }
}

#[derive(Debug)]
struct IndexedDoc {
    path: String,
    /// The text, deflated where that is smaller.
    content: CompressedContent,
    trigrams: PrecomputedTrigrams,
    mentions: Box<[u8]>,
    /// Whether the body field leaves out some of the text's tokens (a cap, or a non-code bulk file), so no
    /// absence from its postings proves the text never names something.
    body_truncated: bool,
    /// Raw SHA-256 of the text's bytes; `None` (with `sha256_str` pre-set) only for a non-hex hash a caller supplied.
    sha256: Option<[u8; 32]>,
    sha256_str: std::sync::OnceLock<Box<str>>,
    /// Symbols of a file no AST parse covers (e.g. Protobuf); AST files keep theirs in the call graph.
    fallback_symbols: Box<[SymbolDef]>,
    cached_symbols: std::sync::OnceLock<Box<[SymbolDef]>>,
    /// Each field's distinct terms, as ids in the index's [`TermInterner`], and its exact token count.
    prod_symbol_ids: Box<[TermId]>,
    prod_symbol_len: usize,
    test_symbol_ids: Box<[TermId]>,
    test_symbol_len: usize,
    path_ids: Box<[TermId]>,
    path_len: usize,
    /// The leading module or file doc comment's terms ([`scoring::extract_doc_header`]).
    doc_header_ids: Box<[TermId]>,
    doc_header_len: usize,
    body_ids: Box<[TermId]>,
    body_len: usize,
    pub(super) total_lines: usize,
    pub(super) is_test_file: bool,
    class: DocClass,
    pub(super) fallback_symbol_is_test: Box<[bool]>,
}

const CALLER_CHECK_CACHE_MAX_ENTRIES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CallerCheckCacheKey {
    open_id: Option<u64>,
    path: String,
    symbol_name: String,
    symbol_kind: SymbolKind,
    start_line: usize,
    end_line: usize,
    admitted_digest: Option<[u8; 32]>,
    reported_digest: [u8; 32],
}

#[derive(Debug, Default)]
struct CallerCheckCache {
    version: u64,
    clock: u64,
    scope: Option<(u64, Vec<overlay::DocKey>, [u8; 32])>,
    entries: HashMap<CallerCheckCacheKey, (u64, CallerCheckReport)>,
    #[cfg(test)]
    hits: u64,
    #[cfg(test)]
    misses: u64,
}

impl CallerCheckCache {
    fn get(&mut self, version: u64, key: &CallerCheckCacheKey) -> Option<CallerCheckReport> {
        if version < self.version {
            return None;
        }
        if version > self.version {
            self.entries.clear();
            self.version = version;
            return None;
        }
        let (last_used, report) = self.entries.get_mut(key)?;
        self.clock += 1;
        *last_used = self.clock;
        #[cfg(test)]
        {
            self.hits += 1;
        }
        Some(report.clone())
    }

    fn insert(&mut self, version: u64, key: CallerCheckCacheKey, report: CallerCheckReport) {
        if version < self.version {
            return;
        }
        if version > self.version {
            self.entries.clear();
            self.version = version;
        }
        let limit = if key.open_id.is_some() { 256 } else { CALLER_CHECK_CACHE_MAX_ENTRIES };
        if !self.entries.contains_key(&key)
            && self.entries.len() >= limit
            && let Some(victim) = self.entries.iter().min_by_key(|(_, (used, _))| *used).map(|(k, _)| k.clone())
        {
            self.entries.remove(&victim);
        }
        self.clock += 1;
        self.entries.insert(key, (self.clock, report));
    }
}

/// Live, incremental, field-weighted BM25 code search index: a sealed base shard, where there is one, under the
/// delta every edit goes to (the internal overlay layer).
#[derive(Debug, Default)]
pub struct CodeSearchIndex {
    config: CodeSearchConfig,
    base: Option<BaseLayer>,
    delta_external: Option<Arc<shard::content_cache::ExternalContent>>,
    next_doc_id: DocId,
    path_to_id: HashMap<String, DocId>,
    docs: HashMap<DocId, IndexedDoc>,
    /// The one stored copy of every term the five field indexes post.
    interner: TermInterner,
    prod_symbol_index: FieldIndex,
    test_symbol_index: FieldIndex,
    path_index: FieldIndex,
    doc_header_index: FieldIndex,
    body_index: FieldIndex,
    graph: graph::CallGraph,
    compiler_edges: RwLock<CompilerEdgeStore>,
    content_version: AtomicU64,
    caller_check_cache: Mutex<CallerCheckCache>,
}

impl CodeSearchIndex {
    /// Creates an empty index with [`CodeSearchConfig::default`].
    pub fn new() -> Self {
        Self::with_config(CodeSearchConfig::default())
    }

    /// Creates an empty index with the given `config`.
    pub fn with_config(config: CodeSearchConfig) -> Self {
        Self { config, ..Self::default() }
    }

    /// Attach external content backing so cold walks can drop in-RAM file text while preserving verified reads.
    pub fn set_external_content_store(
        &mut self,
        store: &dyn crate::shard_store::IndexShardStore,
        workspace_root: &str,
    ) {
        self.delta_external = shard::content_cache::ExternalContent::for_store(store, Some(workspace_root));
    }

    /// Whether external content backing is active for unsealed documents.
    pub fn has_external_content(&self) -> bool {
        self.delta_external.is_some()
    }

    /// Read text for any live `DocRef`, consulting external backing if a cold-walk delta doc dropped its RAM text.
    pub(in crate::engine) fn doc_content<'a>(&self, doc: DocRef<'a>) -> Option<Cow<'a, str>> {
        match doc {
            DocRef::Delta(doc) => match doc.content.try_as_cow() {
                Some(cow) => Some(cow),
                None => self
                    .delta_external
                    .as_ref()?
                    .get_by_path_sha256(&doc.path, &doc.sha256?)
                    .map(|arc| Cow::Owned((*arc).to_owned())),
            },
            DocRef::Base(base, id) => base.shard.content(id),
        }
    }

    /// Inserts or replaces a file in the index.
    ///
    /// Returns `false` (and removes any stale entry for `path`) if `content` exceeds
    /// `max_file_bytes` or contains NUL bytes (binary content).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn upsert_file(&mut self, path: impl Into<String>, content: &str) -> bool {
        self.upsert_file_with_analysis(path, content, None)
    }

    /// [`CodeSearchIndex::upsert_file`] taking the file's parse from `analysis` where it is given, so a parse
    /// kept from an earlier walk of the same bytes is not made again. `analysis` is used only for a language
    /// [`ast::AstLang`] names; any other path keeps its line parser.
    pub fn upsert_file_with_analysis(
        &mut self,
        path: impl Into<String>,
        content: &str,
        analysis: Option<ast::AstFileAnalysis>,
    ) -> bool {
        let path = path.into();
        let max = self.config.max_file_bytes;
        let prepared = (content.len() <= max).then(|| prepare_doc(path.clone(), Arc::from(content), analysis, max));
        self.upsert_or_remove(&path, prepared.flatten())
    }

    /// [`CodeSearchIndex::upsert_file_with_analysis`] for a caller that has already hashed `content`:
    /// `sha256_hex`, where given, is the lowercase hex SHA-256 of its bytes and is not computed again.
    pub fn upsert_file_with_analysis_and_hash(
        &mut self,
        path: impl Into<String>,
        content: &str,
        analysis: Option<ast::AstFileAnalysis>,
        sha256_hex: Option<&str>,
    ) -> bool {
        let path = path.into();
        let max = self.config.max_file_bytes;
        let prepared = (content.len() <= max)
            .then(|| prepare_doc_with_sha256(path.clone(), Arc::from(content), analysis, sha256_hex, max));
        self.upsert_or_remove(&path, prepared.flatten())
    }

    /// Commits `prepared` as `path`'s entry; where there is none, `path`'s entry is removed and the answer is
    /// `false`.
    fn upsert_or_remove(&mut self, path: &str, prepared: Option<PreparedDoc>) -> bool {
        match prepared {
            Some(prepared) => self.upsert_prepared(prepared),
            None => {
                // Always remove any existing entry so doc frequencies stay exact.
                self.remove_file(path);
                false
            }
        }
    }

    /// Commits a [`PreparedDoc`] made without this index (for example via [`prepare_doc_with_sha256`]), replacing
    /// any entry for its path: the parse, tokens and hash are already made, so only the posting lists and the call
    /// graph change here. `false` (and any stale entry removed) where its content exceeds this index's `max_file_bytes`.
    pub fn upsert_prepared(&mut self, prepared: PreparedDoc) -> bool {
        let PreparedDoc { mut doc, prod_symbol_terms, test_symbol_terms, path_terms, doc_header_terms, body_terms, analysis } =
            prepared;
        // Remove first to invalidate compiler edges and keep doc frequencies exact.
        self.remove_file(&doc.path);
        if ingest_guard::is_denied_secret_path(&doc.path) {
            return false;
        }
        let doc_id = self.next_doc_id;
        let Some(next_doc_id) = doc_id.checked_add(1) else {
            return false;
        };
        if doc.content.raw_len() > self.config.max_file_bytes {
            return false;
        }
        // One parse feeds both the call graph and the symbol field; Protobuf keeps its line parser.
        let external_config = analysis.is_none() && self.delta_external.is_some()
            && doc.sha256.is_some() && graph::is_ts_config_candidate(&doc.path);
        doc.attach_graph(&mut self.graph, analysis);
        if external_config {
            doc.content = CompressedContent::External { raw_len: doc.content.raw_len() };
        }

        self.next_doc_id = next_doc_id;

        let interner = &mut self.interner;
        doc.prod_symbol_ids = self.prod_symbol_index.add_doc(doc_id, &prod_symbol_terms, doc.prod_symbol_len, interner).into_boxed_slice();
        doc.test_symbol_ids = self.test_symbol_index.add_doc(doc_id, &test_symbol_terms, doc.test_symbol_len, interner).into_boxed_slice();
        doc.path_ids = self.path_index.add_doc(doc_id, &path_terms, doc.path_len, interner).into_boxed_slice();
        doc.doc_header_ids = self.doc_header_index.add_doc(doc_id, &doc_header_terms, doc.doc_header_len, interner).into_boxed_slice();
        doc.body_ids = self.body_index.add_doc(doc_id, &body_terms, doc.body_len, interner).into_boxed_slice();

        self.path_to_id.insert(doc.path.clone(), doc_id);
        self.docs.insert(doc_id, doc);
        self.bump_content_version();

        true
    }

    /// Removes a file from the index, returning `true` if it was present: out of the delta, and tombstoned in the
    /// base (dropped once no base doc is left live).
    pub fn remove_file(&mut self, path: &str) -> bool {
        self.compiler_edges_mut().invalidate_file(path);
        self.bump_content_version();
        self.graph.remove_file(path);
        let in_base = self.base.as_mut().is_some_and(|base| base.lookup_live(path).is_some_and(|id| base.tombstone(id)));
        if self.base.as_ref().is_some_and(|base| base.live_doc_count() == 0) {
            self.base = None;
        }
        let Some(doc_id) = self.path_to_id.remove(path) else {
            return in_base;
        };
        if let Some(doc) = self.docs.remove(&doc_id) {
            self.prod_symbol_index.remove_doc(doc_id, &doc.prod_symbol_ids, doc.prod_symbol_len);
            self.test_symbol_index.remove_doc(doc_id, &doc.test_symbol_ids, doc.test_symbol_len);
            self.path_index.remove_doc(doc_id, &doc.path_ids, doc.path_len);
            self.doc_header_index.remove_doc(doc_id, &doc.doc_header_ids, doc.doc_header_len);
            self.body_index.remove_doc(doc_id, &doc.body_ids, doc.body_len);
        }
        true
    }

    /// Returns the number of indexed files.
    pub fn len(&self) -> usize {
        self.base_live_len() + self.docs.len()
    }

    /// Returns `true` if the index contains no files.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Approximate heap bytes held by the docs, term and field indexes and the call graph: map buckets and
    /// capacities, each doc's path, content, hash, symbols and term-id vecs, and the sub-indexes' own counts, plus
    /// a base's tombstones, requested digest text and external content cache (never the shard's own bytes, which its store backs).
    /// A fresh index computes `0`; an emptied one still counts the heap its interner, pools and maps retain.
    pub fn estimated_heap_bytes(&self) -> usize {
        let mut total = self.base_heap_bytes().saturating_add(self
            .path_to_id
            .capacity()
            .saturating_mul(std::mem::size_of::<(String, DocId)>().saturating_add(1))
            .saturating_add(self.path_to_id.keys().map(|k| k.capacity()).fold(0usize, usize::saturating_add)));
        total = total.saturating_add(
            self.docs
                .capacity()
                .saturating_mul(std::mem::size_of::<(DocId, IndexedDoc)>().saturating_add(1)),
        );
        for doc in self.docs.values() {
            total = total.saturating_add(doc.path.capacity());
            total = total.saturating_add(doc.content.heap_bytes()).saturating_add(doc.mentions.len());
            if let PrecomputedTrigrams::Ready(keys) = &doc.trigrams {
                total = total.saturating_add(std::mem::size_of_val(&**keys));
            }
            if let Some(s) = doc.sha256_str.get() { total = total.saturating_add(s.len()); }
            total = total.saturating_add(doc.fallback_symbols.len().saturating_mul(std::mem::size_of::<SymbolDef>()));
            total = total.saturating_add(doc.fallback_symbols.iter().map(|s| s.name.capacity()).fold(0usize, usize::saturating_add));
            if let Some(cached) = doc.cached_symbols.get() {
                total = total.saturating_add(cached.len().saturating_mul(std::mem::size_of::<SymbolDef>()));
                total = total.saturating_add(cached.iter().map(|s| s.name.capacity()).fold(0usize, usize::saturating_add));
            }
            for ids in [&doc.prod_symbol_ids, &doc.test_symbol_ids, &doc.path_ids, &doc.doc_header_ids, &doc.body_ids] {
                total = total.saturating_add(ids.len().saturating_mul(std::mem::size_of::<TermId>()));
            }
            total = total.saturating_add(doc.fallback_symbol_is_test.len().saturating_mul(std::mem::size_of::<bool>()));
        }
        total
            .saturating_add(self.interner.estimated_heap_bytes())
            .saturating_add(self.prod_symbol_index.estimated_heap_bytes())
            .saturating_add(self.test_symbol_index.estimated_heap_bytes())
            .saturating_add(self.path_index.estimated_heap_bytes())
            .saturating_add(self.doc_header_index.estimated_heap_bytes())
            .saturating_add(self.body_index.estimated_heap_bytes())
            .saturating_add(self.graph.estimated_heap_bytes())
    }

    /// Full text, or `None` if not indexed or the external file cannot be verified.
    pub fn file_content(&self, path: &str) -> Option<Cow<'_, str>> {
        self.doc_content(self.find(path)?)
    }

    /// Like [`Self::file_content`], sharing the index's cached text where available.
    pub fn file_content_arc(&self, path: &str) -> Option<Arc<str>> {
        match self.find(path)? {
            DocRef::Delta(doc) => match doc.content.try_to_arc() {
                Some(arc) => Some(arc),
                None => self
                    .delta_external
                    .as_ref()?
                    .get_by_path_sha256(&doc.path, &doc.sha256?),
            },
            DocRef::Base(base, id) => base.content_arc(id),
        }
    }

    /// Whether `path` is indexed, without reading its text.
    pub fn has_file(&self, path: &str) -> bool {
        self.find(path).is_some()
    }

    /// The byte length of `path`'s indexed text, without inflating it, or `None` if it is not indexed.
    pub fn file_raw_len(&self, path: &str) -> Option<usize> {
        self.find(path).map(DocRef::raw_len)
    }

    /// Releases spare capacity in every map, field index and the call graph, keeping every entry.
    pub fn shrink_to_fit(&mut self) {
        self.path_to_id.shrink_to_fit();
        self.docs.shrink_to_fit();
        self.interner.shrink_to_fit();
        self.prod_symbol_index.shrink_to_fit(); self.test_symbol_index.shrink_to_fit();
        self.path_index.shrink_to_fit();
        self.doc_header_index.shrink_to_fit();
        self.body_index.shrink_to_fit();
        self.graph.shrink_to_fit();
        self.caller_check_cache.get_mut().unwrap_or_else(PoisonError::into_inner).entries.shrink_to_fit();
    }

    /// Whether `path` is generated code or a fixture; neither where it is not indexed.
    pub fn doc_class(&self, path: &str) -> DocClass {
        self.find(path).map(DocRef::class).unwrap_or_default()
    }

    /// The raw SHA-256 bytes of `path`'s indexed text, or `None` if it is not indexed (or no hex digest was kept).
    pub fn file_sha256_bytes(&self, path: &str) -> Option<[u8; 32]> {
        self.find(path).and_then(DocRef::sha256)
    }

    /// The `"sha256:<64 hex>"` of the indexed text of `path`, formatted into a cache on first call, or `None`.
    pub fn file_sha256(&self, path: &str) -> Option<&str> {
        self.find(path)?.sha256_text_borrowed()
    }

    /// The manifest digest, without retaining its formatted representation.
    pub fn file_sha256_hex(&self, path: &str) -> Option<String> {
        if let Some(raw) = self.file_sha256_bytes(path) {
            return Some(crate::sha256::digest_hex(raw));
        }
        self.file_sha256(path)?.strip_prefix("sha256:").map(str::to_owned)
    }

    fn doc(&self, path: &str) -> Option<&IndexedDoc> {
        self.path_to_id.get(path).and_then(|id| self.docs.get(id))
    }

    /// Returns the extracted structural symbols for an indexed file, or an empty slice if absent.
    /// Live delta docs borrow from the index; base shard docs read directly on demand without caching on the heap.
    pub fn symbols_in(&self, path: &str) -> Cow<'_, [SymbolDef]> {
        let doc = match self.find(path) {
            Some(DocRef::Delta(doc)) => doc,
            Some(DocRef::Base(base, id)) => return Cow::Owned(base.symbols(id)),
            None => return Cow::Borrowed(&[]),
        };
        if !doc.fallback_symbols.is_empty() {
            return Cow::Borrowed(&doc.fallback_symbols);
        }
        let names = Default::default();
        let view = self.graph_view(&names);
        if view.has_file_symbols(path) {
            let cached: &[SymbolDef] = doc.cached_symbols.get_or_init(|| view.file_symbol_defs(path).into_boxed_slice());
            return Cow::Borrowed(cached);
        }
        Cow::Borrowed(&[])
    }

    fn compiler_edges(&self) -> RwLockReadGuard<'_, CompilerEdgeStore> {
        self.compiler_edges.read().unwrap_or_else(|e| e.into_inner())
    }

    fn compiler_edges_mut(&self) -> RwLockWriteGuard<'_, CompilerEdgeStore> {
        self.compiler_edges.write().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn bump_content_version(&self) {
        self.content_version.fetch_add(1, Ordering::Release);
    }

    #[cfg(test)]
    pub(super) fn caller_check_cache_stats(&self) -> (u64, u64) {
        let cache = self.caller_check_cache.lock().unwrap_or_else(PoisonError::into_inner);
        (cache.hits, cache.misses)
    }

    pub(super) fn clear_caller_check_cache(&self) {
        let mut cache = self.caller_check_cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.scope = None;
        cache.entries.clear();
        cache.entries.shrink_to_fit();
    }

    pub fn record_compiler_edges(&self, edges: impl IntoIterator<Item = CompilerEdge>) -> usize {
        let mut store = self.compiler_edges_mut();
        let inserted = store.insert_edges(edges);
        self.bump_content_version();
        inserted
    }

    pub fn mark_compiler_edges_harvested(&self, rel: &str, symbol: &str, digest: &str) {
        self.compiler_edges_mut().mark_harvested(rel, symbol, digest);
    }

    pub fn compiler_edges_harvested(&self, rel: &str, symbol: &str, digest: &str) -> bool {
        self.compiler_edges().is_harvested(rel, symbol, digest)
    }

    pub(super) fn encode_live_compiler_edges(&self) -> Result<Vec<u8>, &'static str> {
        self.compiler_edges().encode_with_base(self.base.as_ref(), |p| !self.path_to_id.contains_key(p))
    }

    pub fn scip_already_ingested(&self, digest: &str, scope_key: &str) -> bool {
        self.compiler_edges().scip_ingested(digest, scope_key)
    }

    pub fn ingest_scip_bytes(
        &self, bytes: &[u8], digest: &str, scope_key: &str, allow_path: impl Fn(&str) -> bool,
    ) -> Result<usize, ScipError> {
        if self.scip_already_ingested(digest, scope_key) {
            return Ok(0);
        }
        let edges = scip_import::import_scip_bytes(bytes, allow_path)?;
        let mut store = self.compiler_edges_mut();
        if store.scip_ingested(digest, scope_key) {
            return Ok(0);
        }
        store.mark_scip_ingested(digest, scope_key);
        let inserted = store.insert_edges(edges);
        self.bump_content_version();
        Ok(inserted)
    }


    /// Borrow live paths from both layers, without materializing another set of strings.
    pub fn live_paths(&self) -> impl Iterator<Item = &str> {
        self.live_docs().map(|(_, doc)| doc.path())
    }

    /// Sorted borrowed paths for deterministic merges and shard keys.
    pub fn sorted_paths(&self) -> Vec<&str> {
        let mut paths: Vec<_> = self.live_paths().collect();
        paths.sort_unstable();
        paths
    }

    /// The sum of live raw document lengths without another path lookup.
    pub fn indexed_bytes(&self) -> usize {
        self.live_docs().map(|(_, doc)| doc.raw_len()).sum()
    }

    /// Every indexed path `allow_path` admits, sorted.
    pub fn indexed_paths(&self, allow_path: impl Fn(&str) -> bool) -> Vec<String> {
        let mut paths: Vec<String> = self.live_paths().filter(|p| allow_path(p)).map(str::to_owned).collect();
        paths.sort_unstable();
        paths
    }

}

#[cfg(test)]
mod tests;
