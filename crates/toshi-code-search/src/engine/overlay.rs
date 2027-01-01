//! The overlay of a code search index: an immutable base shard ([`ImmutableShard`]), with a tombstone for each of
//! its docs replaced or removed since it was sealed, under the live delta the index edits in place. Reads, search and
//! the caller census see one index: a path is the delta's where the delta holds it, else the live base's, and BM25's
//! doc count, document frequencies and average field lengths are summed over the live docs of both layers, each
//! doc's terms summed in the same order, so a score is bit for bit the one a fresh index of the same files gives.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use super::doc_class::DocClass;
use super::graph::{CallGraph, base_symbol_defs};
use super::intern::{DocId, ResolvedTerm, TermId};
use super::scoring::{self, QueryPlan, QueryScores, TEST_ATTENUATION, find_matched_symbols};
use super::shard::content_cache::ExternalContent;
use super::shard::trigram::TrigramQuery;
use super::shard::{
    FIELD_COUNT, ImmutableShard, ShardDoc, ShardDocInput, ShardFieldInput, ShardInput,
    write_shard_file_sliced, write_shard_with_compiler_edges,
};
use super::symbols::{SymbolDef, SymbolKind};
use super::{CodeSearchConfig, CodeSearchIndex, FieldIndex, IndexedDoc, SearchHit, snippet};
use crate::trigram_grep::ShardTrigramSnapshot;
use crate::shard_store::IndexShardStore;

/// A doc of either layer: a delta doc's id as is, a base doc's id with [`BASE_BIT`] set.
pub(super) type DocKey = u64;
const BASE_BIT: DocKey = 1 << 63;

/// Per-doc BM25 sums and matched-concept masks, by [`DocKey`].
type Scores = (HashMap<DocKey, f64>, HashMap<DocKey, u64>);

/// A field's index, its weight, whether all of it is test code, and a delta doc's exact token count in it.
type ScoredField<'a> = (&'a FieldIndex, f64, bool, fn(&IndexedDoc) -> usize);

pub(super) fn delta_key(id: DocId) -> DocKey {
    DocKey::from(id)
}

pub(super) fn base_key(id: u32) -> DocKey {
    BASE_BIT | DocKey::from(id)
}

/// A sealed shard and which of its docs are gone: their bits, and what they added to each field's statistics.
pub(crate) struct BaseLayer {
    pub(super) shard: ImmutableShard,
    /// Keeps the store's `Weak<ImmutableShard>` alive while this worktree mounts the shard.
    _opened_pin: Option<Arc<ImmutableShard>>,
    /// One bit per base doc, set once it is replaced or removed.
    tombstones: Vec<u64>,
    tombstoned_count: usize,
    tombstoned_field_tokens: [usize; FIELD_COUNT],
    tombstoned_field_docs: [usize; FIELD_COUNT],
}

impl std::fmt::Debug for BaseLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaseLayer")
            .field("docs", &self.shard.doc_count())
            .field("tombstoned", &self.tombstoned_count)
            .finish_non_exhaustive()
    }
}

fn tombstoned(bits: &[u64], id: u32) -> bool {
    bits.get(id as usize / 64).is_none_or(|word| word & (1 << (id % 64)) != 0)
}

impl ShardTrigramSnapshot {
    pub fn is_tombstoned(&self, id: u32) -> bool {
        tombstoned(&self.tombstones, id)
    }
}

impl BaseLayer {
    /// Mount `opened` with a per-worktree external content handle, pinning the shared `Arc`.
    pub(super) fn new_pinned(opened: Arc<ImmutableShard>, external: Option<Arc<ExternalContent>>) -> Self {
        let shard = (*opened).clone().with_external_content(external);
        let docs = shard.doc_count() as usize;
        Self {
            tombstones: vec![0; docs.div_ceil(64)],
            tombstoned_count: 0,
            tombstoned_field_tokens: [0; FIELD_COUNT],
            tombstoned_field_docs: [0; FIELD_COUNT],
            shard,
            _opened_pin: Some(opened),
        }
    }

    /// Whether base doc `id` is gone (or no doc at all).
    pub(super) fn is_tombstoned(&self, id: u32) -> bool {
        tombstoned(&self.tombstones, id)
    }

    pub(super) fn live_doc_count(&self) -> usize {
        (self.shard.doc_count() as usize).saturating_sub(self.tombstoned_count)
    }

    /// Field `field`'s tokens and docs with any token in it, over the live base docs.
    pub(super) fn live_field_stats(&self, field: usize) -> (usize, usize) {
        let (tokens, docs) = self.shard.field_stats(field).unwrap_or((0, 0));
        (
            usize::try_from(tokens).unwrap_or(usize::MAX).saturating_sub(self.tombstoned_field_tokens[field]),
            (docs as usize).saturating_sub(self.tombstoned_field_docs[field]),
        )
    }

    /// Marks base doc `id` gone and takes it out of the field statistics; `false` where it already was.
    pub(super) fn tombstone(&mut self, id: u32) -> bool {
        if self.is_tombstoned(id) {
            return false;
        }
        let Some(doc) = self.shard.doc(id) else {
            return false;
        };
        for (field, &len) in doc.field_lens.iter().enumerate() {
            self.tombstoned_field_tokens[field] = self.tombstoned_field_tokens[field].saturating_add(len);
            self.tombstoned_field_docs[field] += usize::from(len > 0);
        }
        self.tombstones[id as usize / 64] |= 1 << (id % 64);
        self.tombstoned_count += 1;
        true
    }

    /// The base id of `path`, where it is live.
    pub(super) fn lookup_live(&self, path: &str) -> Option<u32> {
        self.shard.doc_id_by_path(path).filter(|&id| !self.is_tombstoned(id))
    }

    /// Every live base id, ascending (so in path order).
    pub(super) fn live_ids(&self) -> impl Iterator<Item = u32> + '_ {
        (0..self.shard.doc_count()).filter(|&id| !self.is_tombstoned(id))
    }

    pub(super) fn path(&self, id: u32) -> &str {
        self.shard.path(id).unwrap_or_default()
    }

    /// The live `(base id, tf)` postings of shard term `term` in `field`, ascending.
    pub(super) fn live_postings(&self, field: usize, term: u32) -> Vec<(u32, u32)> {
        let mut postings = self.shard.postings(field, term).unwrap_or_default();
        if self.tombstoned_count > 0 {
            postings.retain(|&(id, _)| !self.is_tombstoned(id));
        }
        postings
    }

    /// Base doc `id`'s symbols, read on demand from the shard (fallback symbols, else call graph section),
    /// retaining zero permanent heap copies.
    pub(super) fn symbols(&self, id: u32) -> Vec<SymbolDef> {
        if id >= self.shard.doc_count() {
            return Vec::new();
        }
        let fallback = self.shard.fallback_symbols(id).map(|(symbols, _)| symbols).unwrap_or_default();
        if fallback.is_empty() { base_symbol_defs(self, id) } else { fallback }
    }

    pub(super) fn content_arc(&self, id: u32) -> Option<Arc<str>> {
        self.shard.content_arc(id)
    }

    /// Tombstones, formatted hashes and verified text.
    fn heap_bytes(&self) -> usize {
        self.tombstones.capacity().saturating_mul(8).saturating_add(self.shard.hash_cache_bytes())
            .saturating_add(self.shard.external_cache_bytes())
    }
}

/// One live doc, of either layer.
#[derive(Clone, Copy)]
pub(super) enum DocRef<'a> {
    Delta(&'a IndexedDoc),
    Base(&'a BaseLayer, u32),
}

impl<'a> DocRef<'a> {
    fn record(self) -> Option<ShardDoc<'a>> {
        match self {
            Self::Delta(_) => None,
            Self::Base(base, id) => base.shard.doc(id),
        }
    }

    pub(super) fn path(self) -> &'a str {
        match self {
            Self::Delta(doc) => &doc.path,
            Self::Base(base, id) => base.path(id),
        }
    }

    fn is_test_file(self) -> bool {
        match self {
            Self::Delta(doc) => doc.is_test_file,
            Self::Base(..) => self.record().is_some_and(|r| r.is_test_file),
        }
    }

    pub(super) fn class(self) -> DocClass {
        match self {
            Self::Delta(doc) => doc.class,
            Self::Base(..) => self.record().map(|r| r.class).unwrap_or_default(),
        }
    }

    fn total_lines(self) -> usize {
        match self {
            Self::Delta(doc) => doc.total_lines,
            Self::Base(..) => self.record().map_or(0, |r| r.total_lines),
        }
    }

    pub(super) fn body_truncated(self) -> bool {
        match self {
            Self::Delta(doc) => doc.body_truncated,
            Self::Base(..) => self.record().is_some_and(|r| r.body_truncated),
        }
    }

    pub(super) fn content_opt(self) -> Option<Cow<'a, str>> {
        match self {
            Self::Delta(doc) => Some(doc.content.as_cow()),
            Self::Base(base, id) => base.shard.content(id),
        }
    }

    pub(super) fn content(self) -> Cow<'a, str> {
        self.content_opt().unwrap_or_default()
    }

    pub(super) fn content_arc(self) -> Option<Arc<str>> {
        match self {
            Self::Delta(doc) => Some(doc.content.to_arc()),
            Self::Base(base, id) => base.content_arc(id),
        }
    }

    pub(super) fn raw_len(self) -> usize {
        match self {
            Self::Delta(doc) => doc.content.raw_len(),
            Self::Base(..) => self.record().map_or(0, |r| r.raw_len),
        }
    }

    pub(super) fn sha256(self) -> Option<[u8; 32]> {
        match self {
            Self::Delta(doc) => doc.sha256,
            Self::Base(..) => self.record()?.sha256,
        }
    }

    /// Format a raw digest only if the caller needs its text.
    pub(super) fn sha256_text_borrowed(self) -> Option<&'a str> {
        let doc = match self {
            Self::Delta(doc) => doc,
            Self::Base(base, id) => return base.shard.sha256_text_borrowed(id),
        };
        if let Some(text) = doc.sha256_str.get() {
            return Some(text.as_ref());
        }
        let bytes = doc.sha256?;
        let text = doc.sha256_str.get_or_init(|| ShardDoc::format_sha256(bytes).into_boxed_str());
        Some(text.as_ref())
    }

    /// The fallback symbols of a file no AST parse covers, and whether each is test code.
    fn fallback(self) -> (Cow<'a, [SymbolDef]>, Cow<'a, [bool]>) {
        match self {
            Self::Delta(doc) => (Cow::Borrowed(&*doc.fallback_symbols), Cow::Borrowed(&*doc.fallback_symbol_is_test)),
            Self::Base(base, id) => {
                let (symbols, tests) = base.shard.fallback_symbols(id).unwrap_or_default();
                (Cow::Owned(symbols), Cow::Owned(tests))
            }
        }
    }
}

/// A query key resolved in each layer, with its weight and the concept it covers.
struct OverlayTerm {
    base: Option<u32>,
    delta: Option<TermId>,
    weight: f64,
    concept: usize,
}

/// A live base doc's text and symbols, copied out for a shard sealed over a base.
struct BaseCopy<'a> {
    id: u32,
    record: ShardDoc<'a>,
    content: Cow<'a, str>,
    symbols: Vec<SymbolDef>,
    tests: Vec<bool>,
}

impl CodeSearchIndex {
    /// The live doc at `path`: the delta's, else the base's.
    pub(super) fn find(&self, path: &str) -> Option<DocRef<'_>> {
        if let Some(doc) = self.doc(path) {
            return Some(DocRef::Delta(doc));
        }
        let base = self.base.as_ref()?;
        base.lookup_live(path).map(|id| DocRef::Base(base, id))
    }

    fn key_doc(&self, key: DocKey) -> Option<DocRef<'_>> {
        if key & BASE_BIT == 0 {
            return self.docs.get(&(key as DocId)).map(DocRef::Delta);
        }
        let base = self.base.as_ref()?;
        let id = (key & !BASE_BIT) as u32;
        (!base.is_tombstoned(id)).then_some(DocRef::Base(base, id))
    }

    /// Every live doc of both layers, with its key.
    pub(super) fn live_docs(&self) -> impl Iterator<Item = (DocKey, DocRef<'_>)> {
        let delta = self.docs.iter().map(|(&id, doc)| (delta_key(id), DocRef::Delta(doc)));
        let base = self.base.iter().flat_map(|base| base.live_ids().map(move |id| (base_key(id), DocRef::Base(base, id))));
        delta.chain(base)
    }

    pub(super) fn base_live_len(&self) -> usize {
        self.base.as_ref().map_or(0, BaseLayer::live_doc_count)
    }

    pub(super) fn base_heap_bytes(&self) -> usize {
        self.base.as_ref().map_or(0, BaseLayer::heap_bytes)
    }

    /// The base shard's mapping identity `(ptr, len)`, where the index reads from one.
    pub fn base_shard_identity(&self) -> Option<(usize, usize)> {
        self.base.as_ref().map(|base| base.shard.mapping_identity())
    }

    /// Whether the index reads from a sealed base shard.
    #[cfg(any(test, feature = "test-support"))]
    pub fn has_base_shard(&self) -> bool {
        self.base.is_some()
    }

    fn scored_fields(&self) -> [ScoredField<'_>; FIELD_COUNT] {
        let CodeSearchConfig { symbol_weight, path_weight, doc_header_weight, body_weight, .. } = self.config;
        [
            (&self.prod_symbol_index, symbol_weight, false, |d| d.prod_symbol_len),
            (&self.test_symbol_index, symbol_weight, true, |d| d.test_symbol_len),
            (&self.path_index, path_weight, false, |d| d.path_len),
            (&self.doc_header_index, doc_header_weight, false, |d| d.doc_header_len),
            (&self.body_index, body_weight, false, |d| d.body_len),
        ]
    }

    /// Searches the index with field-weighted BM25 and returns up to `limit` hits, ordered by
    /// descending score and ascending `path` for deterministic tie-breaking.
    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        self.search_filtered(query, limit, |_| true)
    }

    /// [`CodeSearchIndex::search`] over only the files `allow_path` admits: a rejected file is dropped before the
    /// ranking is cut to `limit`, and only the hits kept have their symbols and snippet made. A file defining a
    /// symbol the query names whole is ranked up (`exact_def_multiplier`), and generated code and fixtures the query
    /// doesn't ask for are ranked down ([`Self::search_scoped`]).
    pub fn search_filtered(&self, query: &str, limit: usize, allow_path: impl Fn(&str) -> bool) -> Vec<SearchHit> {
        self.search_scoped(query, limit, DocClass::default(), allow_path)
    }

    /// [`CodeSearchIndex::search_filtered`] for a caller whose scope already asks for `asked`
    /// ([`DocClass::asked_by_scope`]). Generated code and fixtures keep their full score where that scope or the
    /// query asks for them, or where a file is the only admitted place a symbol the query names whole is defined; a
    /// rejected file never decides it.
    pub fn search_scoped(
        &self,
        query: &str,
        limit: usize,
        asked: DocClass,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<SearchHit> {
        if limit == 0 || self.is_empty() {
            return Vec::new();
        }
        let plan = scoring::plan_query(query);
        if plan.terms.is_empty() {
            return Vec::new();
        }
        let wants_tests = scoring::query_wants_tests(query);
        let (mut scores, masks) = match &self.base {
            None => self.delta_scores(&plan, wants_tests),
            Some(base) => self.overlay_scores(base, &plan, wants_tests),
        };
        scores.retain(|&key, score| {
            *score > 0.0 && score.is_finite() && self.key_doc(key).is_some_and(|doc| allow_path(doc.path()))
        });
        let view = self.graph_view();
        let asked = asked.or(DocClass::asked_by_query(query, wants_tests));
        // The symbols the query names whole that hand-written code defines, and the lower-ranked docs defining any.
        let mut handwritten: HashSet<String> = HashSet::new();
        let mut copies: Vec<(DocKey, f64, HashSet<String>)> = Vec::new();
        for (key, score) in &mut scores {
            if let Some(doc) = self.key_doc(*key) {
                let named = &plan.named_words;
                let exact = match view.file_symbols_iter(doc.path()) {
                    Some(iter) => scoring::exact_def_multiplier_iter(iter.filter(|(_, kind, ..)| *kind != SymbolKind::Impl).map(|(name, _, _, _, is_test)| (name, is_test)), doc.is_test_file(), named, wants_tests),
                    None => {
                        let (symbols, tests) = doc.fallback();
                        scoring::exact_def_multiplier(&symbols, &tests, doc.is_test_file(), named, wants_tests)
                    }
                };
                *score *= exact * plan.score_coverage_multiplier(masks.get(key).copied().unwrap_or(0));
                let class = doc.class();
                let weight = class.weight(asked);
                let exact_names = || self.exact_names(doc, named);
                if weight < 1.0 {
                    copies.push((*key, weight, if exact > 1.0 { exact_names() } else { HashSet::new() }));
                } else if exact > 1.0 && class.is_handwritten() {
                    handwritten.extend(exact_names());
                }
            }
        }
        let mut demoted: HashSet<DocKey> = HashSet::new();
        for (key, weight, names) in copies {
            if names.is_subset(&handwritten)
                && let Some(score) = scores.get_mut(&key)
            {
                *score *= weight;
                demoted.insert(key);
            }
        }
        let mut ranked: Vec<(DocKey, f64)> = scores.into_iter().collect();
        ranked.sort_by(|&(key_a, score_a), &(key_b, score_b)| {
            score_b.total_cmp(&score_a).then_with(|| {
                let path_a = self.key_doc(key_a).map_or("", |d| d.path());
                let path_b = self.key_doc(key_b).map_or("", |d| d.path());
                path_a.cmp(path_b)
            })
        });
        ranked.truncate(limit);

        let mut hits = Vec::with_capacity(ranked.len());
        for (key, score) in ranked {
            let Some(doc) = self.key_doc(key) else {
                continue;
            };
            let path = doc.path();
            let matched = match view.file_symbols_iter(path) {
                Some(iter) => scoring::find_matched_symbols_iter(iter, query, &plan.exact, wants_tests),
                None => {
                    let (symbols, tests) = doc.fallback();
                    find_matched_symbols(&symbols, &tests, query, &plan.exact, wants_tests)
                }
            };
            let content = doc.content();
            let is_test_file = doc.is_test_file();
            let symbols = self.symbols_in(path);
            let source = snippet::SnippetSource {
                content: &content,
                symbols: &symbols,
                prod_only: !wants_tests && !is_test_file,
            };
            let (snippet, snippet_start_line, snippet_end_line) =
                snippet::extract_snippet(&source, &matched, wants_tests, &plan.snippet_terms, &self.config);
            let matched_symbols = matched.into_iter().map(|(symbol, _)| symbol).collect();
            hits.push(SearchHit {
                path: path.to_owned(),
                score,
                matched_symbols,
                snippet,
                snippet_start_line,
                snippet_end_line,
                total_lines: doc.total_lines(),
                is_test_file,
                demoted: demoted.contains(&key),
            });
        }
        hits
    }

    /// The names of `doc`'s definitions that are one of `named`, lowercased: those `exact_def_multiplier` ranks up.
    fn exact_names(&self, doc: DocRef<'_>, named: &HashSet<String>) -> HashSet<String> {
        self.symbols_in(doc.path())
            .iter()
            .filter(|s| s.kind != SymbolKind::Impl && s.name.len() >= 3)
            .map(|s| s.name.to_ascii_lowercase())
            .filter(|name| named.contains(name))
            .collect()
    }

    /// The BM25 sums of an index with no base: each field scored over the delta alone.
    fn delta_scores(&self, plan: &QueryPlan, wants_tests: bool) -> Scores {
        // Each key resolved once for all five fields; a key no field ever held posts nowhere.
        let terms: Vec<ResolvedTerm> = plan
            .terms
            .iter()
            .filter_map(|t| Some(ResolvedTerm { id: self.interner.lookup(&t.key)?, weight: t.weight, concept: t.concept }))
            .collect();
        let num_docs = self.docs.len();
        // A test file's weights, and every test symbol's, are cut once unless the query asks for tests.
        let attenuation = |is_test: bool| if is_test && !wants_tests { TEST_ATTENUATION } else { 1.0 };
        let in_test_file = |id: DocId| self.docs.get(&id).is_some_and(|d| d.is_test_file);
        let CodeSearchConfig { k1, b, .. } = self.config;
        let mut acc = QueryScores::default();
        for (index, field_weight, test_field, len_of) in self.scored_fields() {
            index.score_query(
                &terms,
                num_docs,
                k1,
                b,
                |id| field_weight * attenuation(test_field || in_test_file(id)),
                |id| self.docs.get(&id).map_or(0, len_of),
                &mut acc,
            );
        }
        let QueryScores { scores, masks } = acc;
        (
            scores.into_iter().map(|(id, score)| (delta_key(id), score)).collect(),
            masks.into_iter().map(|(id, mask)| (delta_key(id), mask)).collect(),
        )
    }

    /// The BM25 sums over the live base docs and the delta together: the doc count, each term's document frequency
    /// and each field's average length summed over both, each doc's terms added in [`Self::delta_scores`]' order.
    fn overlay_scores(&self, base: &BaseLayer, plan: &QueryPlan, wants_tests: bool) -> Scores {
        let terms: Vec<OverlayTerm> = plan
            .terms
            .iter()
            .filter_map(|t| {
                let (base, delta) = (base.shard.lookup_term(&t.key), self.interner.lookup(&t.key));
                (base.is_some() || delta.is_some()).then_some(OverlayTerm { base, delta, weight: t.weight, concept: t.concept })
            })
            .collect();
        let wanted: HashSet<TermId> = terms.iter().filter_map(|t| t.delta).collect();
        let num_docs = self.len();
        let n = num_docs as f64;
        let attenuation = |is_test: bool| if is_test && !wants_tests { TEST_ATTENUATION } else { 1.0 };
        let CodeSearchConfig { k1, b, .. } = self.config;
        let (mut scores, mut masks): Scores = (HashMap::new(), HashMap::new());
        for (field, (index, field_weight, test_field, len_of)) in self.scored_fields().into_iter().enumerate() {
            let (base_tokens, base_docs) = base.live_field_stats(field);
            let total_tokens = base_tokens.saturating_add(index.total_tokens());
            if num_docs == 0 || total_tokens == 0 {
                continue;
            }
            let avgdl = (total_tokens as f64) / ((base_docs + index.doc_count()).max(1) as f64);
            if avgdl <= 0.0 {
                continue;
            }
            // The delta is small once sealed: one pass over its postings finds every query term's.
            let delta: HashMap<TermId, &[(DocId, u32)]> = if wanted.is_empty() || self.docs.is_empty() {
                HashMap::new()
            } else {
                index.postings_iter().filter(|(id, _)| wanted.contains(id)).collect()
            };
            for term in &terms {
                let base_postings = term.base.map(|id| base.live_postings(field, id)).unwrap_or_default();
                let delta_postings = term.delta.and_then(|id| delta.get(&id).copied()).unwrap_or(&[]);
                if base_postings.is_empty() && delta_postings.is_empty() {
                    continue;
                }
                let df = (base_postings.len() + delta_postings.len()) as f64;
                let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                if idf <= 0.0 {
                    continue;
                }
                let from_base = base_postings.iter().map(|&(id, tf)| {
                    let record = base.shard.doc(id);
                    (base_key(id), tf, record.map_or(0, |r| r.field_lens[field]), record.is_some_and(|r| r.is_test_file))
                });
                let from_delta = delta_postings.iter().map(|&(id, tf)| {
                    let doc = self.docs.get(&id);
                    (delta_key(id), tf, doc.map_or(0, len_of), doc.is_some_and(|d| d.is_test_file))
                });
                for (key, tf, dl, is_test) in from_base.chain(from_delta) {
                    let tf_f = f64::from(tf);
                    let dl = dl as f64;
                    let denom = tf_f + k1 * (1.0 - b + b * (dl / avgdl));
                    if denom > 0.0 {
                        let doc_weight = field_weight * attenuation(test_field || is_test);
                        let contrib = term.weight * doc_weight * idf * (tf_f * (k1 + 1.0)) / denom;
                        *scores.entry(key).or_insert(0.0) += contrib;
                        if term.concept < 64 {
                            *masks.entry(key).or_insert(0) |= 1u64 << term.concept;
                        }
                    }
                }
            }
        }
        (scores, masks)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn seal_to_shard(&mut self, store: &dyn IndexShardStore, key: &str) -> bool {
        self.seal_to_shard_in(store, key, None)
    }

    fn clear_unsealed_state(&mut self) {
        self.path_to_id = HashMap::default();
        self.docs = HashMap::default();
        self.interner = Default::default();
        self.prod_symbol_index = FieldIndex::default();
        self.test_symbol_index = FieldIndex::default();
        self.path_index = FieldIndex::default();
        self.doc_header_index = FieldIndex::default();
        self.body_index = FieldIndex::default();
        self.graph = CallGraph::default();
        self.clear_caller_check_cache();
    }

    /// Seal all live docs under their exact key and drop the delta. Failure leaves the index unchanged.
    pub fn seal_to_shard_in(&mut self, store: &dyn IndexShardStore, key: &str, workspace_root: Option<&str>) -> bool {
        let live = self.len();
        if live == 0 {
            return false;
        }
        let external = ExternalContent::for_store(store, workspace_root);
        let usable = |s: &ImmutableShard| s.doc_count() as usize == live
            && (external.is_some() || !s.has_external_content()) && !shard_holds_denied_path(s);
        let opened = if let Some(kept) = store.load_opened_shard(key).filter(|s| usable(s)) {
            self.clear_unsealed_state();
            kept
        } else {
            let Some(bytes) = self.live_shard_bytes(external.is_some()) else {
                return false;
            };
            // Persist raw bytes first so a failing store leaves the live index intact, then drop
            // the serialized buffer and unsealed maps BEFORE inflating the newly sealed shard.
            let Some(stored) = store.store_shard(key, &bytes) else {
                return false;
            };
            drop(bytes);
            self.base = None;
            self.clear_unsealed_state();
            let Some(opened) = ImmutableShard::open_fresh(stored).filter(usable).map(Arc::new) else {
                return false;
            };
            store.cache_opened_shard(key, &opened);
            opened
        };
        self.base = Some(BaseLayer::new_pinned(opened, external));
        self.bump_content_version();
        true
    }

    /// Keep only the information grep needs after releasing the workspace lock.
    pub fn trigram_prefilter_snapshot(&self, query: &TrigramQuery) -> Option<ShardTrigramSnapshot> {
        let base = self.base.as_ref()?;
        let mut candidates = base.shard.trigram_candidates(query)?;
        candidates.retain(|&id| !base.is_tombstoned(id));
        let live = base.live_doc_count();
        if live > 0 && candidates.len() >= live {
            return None;
        }
        Some(ShardTrigramSnapshot {
            shard: base.shard.clone(),
            tombstones: base.tombstones.clone(),
            delta_paths: self.docs.values().map(|doc| doc.path.clone()).collect(),
            candidate_base_ids: candidates,
        })
    }

    /// Whether the index is one sealed base and nothing else.
    pub fn is_sealed(&self) -> bool {
        self.base.is_some() && self.docs.is_empty()
    }

    /// Whether the index has no base shard, has any overlay churn without repository lineage (so the saved manifest's
    /// shard key must exist on disk), or has overlay churn (`tombstoned + delta`) exceeding `max(200, base_docs / 10)`.
    pub fn needs_reseal(&self, has_lineage: bool) -> bool {
        let Some(base) = &self.base else {
            return true;
        };
        let churn = base.tombstoned_count.saturating_add(self.docs.len());
        if !has_lineage {
            return churn > 0;
        }
        let base_docs = base.shard.doc_count() as usize;
        churn > 200usize.max(base_docs / 10)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reopen_nearest_shard(
        &mut self, store: &dyn IndexShardStore, candidate_keys: &[String],
        live_files: &BTreeMap<String, Option<String>>, min_files: usize, max_indexed_bytes: usize,
    ) -> Option<(HashSet<String>, usize, String)> {
        self.reopen_nearest_shard_in(store, candidate_keys, live_files, min_files, max_indexed_bytes, None)
    }

    /// Mount the best eligible base (>= 70% overlap), tombstoning every unmatched path.
    pub fn reopen_nearest_shard_in(
        &mut self,
        store: &dyn IndexShardStore,
        candidate_keys: &[String],
        live_files: &BTreeMap<String, Option<String>>,
        min_files: usize,
        max_indexed_bytes: usize,
        workspace_root: Option<&str>,
    ) -> Option<(HashSet<String>, usize, String)> {
        if !self.is_empty() || live_files.is_empty() {
            return None;
        }
        let eligible_live = live_files.keys().filter(|p| !super::ingest_guard::is_denied_secret_path(p)).count();
        if eligible_live == 0 {
            return None;
        }
        let external = ExternalContent::for_store(store, workspace_root);
        let allow_external = external.is_some();
        let mut ranked = Vec::new();
        for (idx, key) in candidate_keys.iter().enumerate() {
            let Some(prefix) = store.load_shard_prefix(key) else {
                continue;
            };
            let Some((matched, tombstones, is_full)) = ImmutableShard::score_overlap_prefix_with_eligible(
                (*prefix).as_ref(),
                live_files,
                eligible_live,
                min_files,
                allow_external,
            ) else {
                continue;
            };
            ranked.push((matched, tombstones, idx, key, is_full.then_some(prefix)));
        }
        ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
        for (_, _, _, key, full_bytes) in ranked {
            let Some(opened) = (if let Some(bytes) = full_bytes {
                ImmutableShard::open(bytes).map(Arc::new)
            } else {
                store.load_opened_shard(key)
            }) else {
                continue;
            };
            let base_docs = opened.doc_count() as usize;
            if base_docs < min_files || (!allow_external && opened.has_external_content()) || shard_holds_denied_path(&opened) {
                continue;
            }
            let mut base = BaseLayer::new_pinned(opened, external.clone());
            let mut matched_paths = HashSet::new();
            let mut live_base_bytes = 0usize;
            for id in 0..base.shard.doc_count() {
                let path = base.shard.path(id).unwrap_or_default();
                let hex = live_files.get(path).and_then(Option::as_deref);
                let matches = !super::ingest_guard::is_denied_secret_path(path)
                    && hex.is_some_and(|hex| base.shard.doc(id).is_some_and(|doc| doc.matches_sha256_hex(hex)));
                if matches {
                    live_base_bytes = live_base_bytes.saturating_add(base.shard.doc(id).map_or(0, |d| d.raw_len));
                    matched_paths.insert(path.to_owned());
                } else {
                    base.tombstone(id);
                }
            }
            let denom = eligible_live.max(base_docs);
            if matched_paths.len().saturating_mul(10) < denom.saturating_mul(7) {
                continue;
            }
            if live_base_bytes > max_indexed_bytes {
                return None;
            }
            self.base = Some(base);
            self.bump_content_version();
            return Some((matched_paths, live_base_bytes, key.clone()));
        }
        None
    }

    /// Installs the shard `store` keeps under `key` as this empty index's base, where it opens holding exactly
    /// `files`, each at the `(path, SHA-256 hex)` given, and none of them is denied by ingest secret policy.
    /// `false`, with nothing changed, otherwise.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reopen_shard(&mut self, store: &dyn IndexShardStore, key: &str, files: &BTreeMap<String, String>) -> bool {
        if !self.is_empty() || files.keys().any(|path| super::ingest_guard::is_denied_secret_path(path)) {
            return false;
        }
        let Some(opened) = store.load_opened_shard(key) else {
            return false;
        };
        let holds = |(path, hex): (&String, &String)| {
            opened.doc_id_by_path(path).and_then(|id| opened.doc(id)).is_some_and(|doc| doc.matches_sha256_hex(hex))
        };
        if opened.has_external_content() || opened.doc_count() as usize != files.len() || shard_holds_denied_path(&opened) || !files.iter().all(holds) {
            return false;
        }
        self.base = Some(BaseLayer::new_pinned(opened, None));
        self.bump_content_version();
        true
    }

    /// Every live doc of both layers as one shard's bytes. The delta's terms keep their ids and its docs theirs;
    /// a live base doc is named past every delta id, and a base term the delta lacks takes the next id.
    fn live_shard_bytes(&self, external_content: bool) -> Option<Vec<u8>> {
        let offset = self.next_doc_id;
        let mut terms: Vec<&str> = (0..self.interner.count()).map(|id| self.interner.term_str(id as TermId)).collect();
        let mut owned: [HashMap<TermId, Vec<(u32, u32)>>; FIELD_COUNT] = Default::default();
        let mut copies = Vec::new();
        if let Some(base) = &self.base {
            offset.checked_add(base.shard.doc_count())?;
            for id in base.live_ids() {
                let (symbols, tests) = base.shard.fallback_symbols(id)?;
                copies.push(BaseCopy { id, record: base.shard.doc(id)?, content: base.shard.content(id)?, symbols, tests });
            }
            for term in 0..base.shard.term_count() {
                let text = base.shard.term(term)?;
                let id = match self.interner.lookup(text) {
                    Some(id) => id,
                    None => {
                        terms.push(text);
                        (terms.len() - 1) as TermId
                    }
                };
                for (field, postings) in owned.iter_mut().enumerate() {
                    let live = base.live_postings(field, term);
                    if !live.is_empty() {
                        postings.insert(id, live.into_iter().map(|(doc, tf)| (offset + doc, tf)).collect());
                    }
                }
            }
        }
        let fields = self.scored_fields();
        for (postings, (index, ..)) in owned.iter_mut().zip(&fields) {
            for (term, slice) in index.postings_iter() {
                if let Some(merged) = postings.get_mut(&term) {
                    merged.extend_from_slice(slice);
                }
            }
        }
        let field_inputs: [ShardFieldInput<'_>; FIELD_COUNT] = std::array::from_fn(|field| {
            let index = fields[field].0;
            let (base_tokens, base_docs) = self.base.as_ref().map_or((0, 0), |b| b.live_field_stats(field));
            let mut postings: Vec<(u32, &[(u32, u32)])> = owned[field].iter().map(|(&t, v)| (t, v.as_slice())).collect();
            postings.extend(index.postings_iter().filter(|(t, _)| !owned[field].contains_key(t)));
            ShardFieldInput { total_tokens: base_tokens + index.total_tokens(), doc_count: base_docs + index.doc_count(), postings }
        });
        let mut docs = Vec::with_capacity(self.docs.len() + copies.len());
        for (&doc_id, doc) in &self.docs {
            let (content, raw_len, content_deflated) = doc.content.raw_or_deflate();
            docs.push(ShardDocInput {
                doc_id,
                path: &doc.path,
                content,
                raw_len,
                content_deflated,
                precomputed_trigrams: doc.trigrams.as_input(),
                sha256: doc.sha256,
                sha256_ascii: if doc.sha256.is_none() { DocRef::Delta(doc).sha256_text_borrowed() } else { None },
                total_lines: doc.total_lines,
                field_lens: [doc.prod_symbol_len, doc.test_symbol_len, doc.path_len, doc.doc_header_len, doc.body_len],
                is_test_file: doc.is_test_file,
                body_truncated: doc.body_truncated,
                class: doc.class,
                fallback_symbols: &doc.fallback_symbols,
                fallback_symbol_is_test: &doc.fallback_symbol_is_test,
            });
        }
        let base = self.base.as_ref();
        for copy in &copies {
            docs.push(ShardDocInput {
                doc_id: offset + copy.id,
                path: base.map_or("", |b| b.path(copy.id)),
                content: copy.content.as_bytes(),
                raw_len: copy.content.len(),
                content_deflated: false,
                precomputed_trigrams: None,
                sha256: copy.record.sha256,
                sha256_ascii: copy.record.sha256_ascii,
                total_lines: copy.record.total_lines,
                field_lens: copy.record.field_lens,
                is_test_file: copy.record.is_test_file,
                body_truncated: copy.record.body_truncated,
                class: copy.record.class,
                fallback_symbols: &copy.symbols,
                fallback_symbol_is_test: &copy.tests,
            });
        }
        let paths = &self.path_to_id;
        let graph = self.graph_view().shard_input(offset, |path| paths.get(path).copied())?;
        let compiler_edges = self.encode_live_compiler_edges().ok()?;
        let input = ShardInput { docs, terms, fields: field_inputs, graph };
        if external_content {
            write_shard_file_sliced(&input, &compiler_edges).ok()
        } else {
            write_shard_with_compiler_edges(&input, &compiler_edges).ok()
        }
    }
}

/// Whether `shard` holds any document whose path is denied by ingest secret policy.
fn shard_holds_denied_path(shard: &ImmutableShard) -> bool {
    (0..shard.doc_count()).any(|id| shard.path(id).is_none_or(super::ingest_guard::is_denied_secret_path))
}
