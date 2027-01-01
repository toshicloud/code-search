//! Find a sound superset of the files that can name the target or any of its import aliases.

use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::Arc;
use super::super::shard::{ImmutableShard, mentions::Cache};
use super::super::ast::AstLang;
use std::collections::{HashMap, HashSet};

use super::super::ast::{ImportEntry, last_segment};
use super::super::compress::{text_only, is_hex_hash_token};
use super::super::graph::{GraphView, SymbolGraph};
use super::super::intern::{DocId, ResolvedTerm, TermId};
use super::super::overlay::{BaseLayer, DocKey, DocRef, base_key, delta_key};
use super::super::scoring::QueryScores;
use super::super::shard::trigram::extract_trigram_query;
use super::super::shard::{FIELD_BODY, FIELD_PROD_SYMBOL, FIELD_TEST_SYMBOL};
use super::super::symbols::SymbolDef;
use super::super::{CodeSearchIndex, MAX_TOKEN_BYTES, tokenize_code};
use super::is_plain_name;

/// Scan threads share the admitted method containers; type-name misses stay local to each thread.
pub(super) struct KnownTypeCache<'a> {
    method_containers: &'a HashSet<&'a str>,
    type_names: RefCell<HashMap<String, bool>>,
    inheriting: RefCell<HashMap<String, bool>>,
}

impl<'a> KnownTypeCache<'a> {
    pub(super) fn new(method_containers: &'a HashSet<&'a str>) -> Self {
        Self { method_containers, type_names: RefCell::default(), inheriting: RefCell::default() }
    }

    /// Whether the type `name` takes the audited method from `container`, above it: it defines none itself.
    pub(super) fn inherits(&self, graph: &GraphView<'_>, allowed: &HashSet<&str>, name: &str, container: &str) -> bool {
        if self.method_containers.contains(name) {
            return false;
        }
        let mut inheriting = self.inheriting.borrow_mut();
        if let Some(&known) = inheriting.get(name) {
            return known;
        }
        let known = graph.supertype_names(None, name, &|p| allowed.contains(p)).may_include(container);
        inheriting.insert(name.to_owned(), known);
        known
    }

    pub(super) fn is_known_type(&self, graph: &GraphView<'_>, allowed: &HashSet<&str>, name: &str) -> bool {
        if self.method_containers.contains(name) {
            return true;
        }
        let mut types = self.type_names.borrow_mut();
        if let Some(&known) = types.get(name) {
            return known;
        }
        let known = graph.is_type_def(name, &|p| allowed.contains(p));
        types.insert(name.to_owned(), known);
        known
    }
}

/// The body tokens of any text that spells `name` as one identifier, or `None` where they cannot prove a mention
/// (a name too long, empty of tokens, or hash-like, which the body field leaves out). The compound token is dropped
/// as it exists only for a whole chunk: `x-fooBar` has `foo` and `bar` but no `foobar`.
fn name_tokens(name: &str) -> Option<Vec<String>> {
    if name.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let mut tokens = tokenize_code(name);
    if tokens.len() >= 3 && tokens[0] == tokens[1..].concat() {
        tokens.remove(0);
    }
    (!tokens.is_empty() && !tokens.iter().any(|t| is_hex_hash_token(t))).then_some(tokens)
}

/// A borrowed shard candidate, or the verified text of a fallback candidate.
pub(in super::super) struct CensusDoc<'a> {
    pub(in super::super) path: CensusPath<'a>,
    pub(in super::super) unreadable: bool,
    doc: DocRef<'a>,
    ids: Arc<HashMap<String, u32>>,
    raw_len: usize,
    bytes: Option<Cow<'static, [u8]>>,
    text: Option<Cow<'a, str>>,
}

#[derive(Clone, Copy)]
pub(in super::super) struct ScanDoc<'a> {
    pub path: &'a str,
    pub text: Option<&'a str>,
    pub raw_len: usize,
    pub sha256: Option<[u8; 32]>,
    pub shared: Option<(&'a ImmutableShard, &'a HashMap<String, u32>)>,
    pub bytes: Option<&'a [u8]>,
}

impl<'a> ScanDoc<'a> {
    #[cfg(test)]
    pub fn raw(path: &'a str, text: &'a str) -> Self {
        Self { path, text: Some(text), raw_len: text.len(), sha256: None, shared: None, bytes: None }
    }

    pub(super) fn facts(self) -> Option<super::facts::File<'a>> {
        self.bytes.and_then(super::facts::File::open)
    }
}

/// A census file's path, which outlives the [`CensusDoc`] it is read from.
#[derive(Clone, Copy)]
pub(in super::super) struct CensusPath<'a>(&'a str);

impl<'a> CensusPath<'a> {
    pub(in super::super) fn as_str(&self) -> &'a str {
        self.0
    }
}

impl<'a> CensusDoc<'a> {
    pub(super) fn of(
        index: &'a CodeSearchIndex, doc: DocRef<'a>, ids: Arc<HashMap<String, u32>>,
        filter: &[u32], cache: &mut Cache,
    ) -> Self {
        let path = doc.path();
        let raw_len = doc.raw_len();
        let bytes: Option<Cow<'static, [u8]>> = match doc {
            DocRef::Base(base, id) if raw_len <= super::MAX_PARSE_BYTES && AstLang::from_path(path).is_some() => {
                match base.shard.mention_bloom_may_contain(id, filter) {
                    // A forced import path still participates in alias discovery.
                    Some(false) => Some(Cow::Borrowed(super::facts::EMPTY)),
                    Some(true) => Some(Cow::Owned(base.shard.mentions_cached(id, cache).unwrap_or_default().to_vec())),
                    None => Some(Cow::default()),
                }
            }
            _ => index.base.as_ref().map(|_| Cow::default()),
        };
        let clean = bytes.as_deref().and_then(super::facts::File::open).is_some();
        let text = if clean {
            None
        } else if raw_len > 32 * 1024 && text_only(path) && let DocRef::Base(base, id) = doc {
            base.shard.uncached_content(id)
        } else {
            index.doc_content(doc)
        };
        Self { path: CensusPath(path), doc, ids, raw_len, bytes, unreadable: !clean && text.is_none(), text }
    }

    fn matches(&self, names: &HashSet<String>, ids: &[u32]) -> bool {
        match &self.text {
            Some(text) => names.iter().any(|n| super::contains_ident_word(text, n)),
            None => self.bytes.as_deref().and_then(super::facts::File::open).is_none_or(|f| f.contains_any(ids)),
        }
    }

    pub(in super::super) fn scan(&self) -> ScanDoc<'_> {
        ScanDoc { path: self.path.0, text: self.text.as_deref(), raw_len: self.raw_len,
            shared: match self.doc {
                DocRef::Base(base, _) => Some((&base.shard, &self.ids)),
                DocRef::Delta(_) => None,
            },
            sha256: self.doc.sha256(), bytes: self.bytes.as_deref() }
    }
}

/// Include unindexed files until the facts or fallback text rule out every spelling.
pub(super) struct CandidateRefs<'a> {
    pub(super) refs: Vec<(DocKey, DocRef<'a>)>,
    names: HashSet<String>,
    must_keep: HashSet<DocKey>,
    all_allowed: bool,
    forced: bool,
    read_failed: bool,
}

/// Inflate independent chunks in parallel, preserving input order within and across chunks.
fn inflate_docs<'a>(
    index: &'a CodeSearchIndex,
    refs: &[(DocKey, DocRef<'a>)],
    ids: Arc<HashMap<String, u32>>,
    filter: &[u32],
    keep: impl Fn(DocKey, &CensusDoc<'a>) -> bool + Sync,
) -> Vec<CensusDoc<'a>> {
    let inflate = |chunk: &[(DocKey, DocRef<'a>)]| {
        let mut cache = Cache::default();
        chunk.iter().filter_map(|&(key, doc)| {
            let doc = CensusDoc::of(index, doc, ids.clone(), filter, &mut cache);
            (doc.unreadable || keep(key, &doc)).then_some(doc)
        }).collect::<Vec<_>>()
    };
    if refs.len() < 32 {
        return inflate(refs);
    }
    std::thread::scope(|s| {
        let threads: Vec<_> = refs.chunks(refs.len().div_ceil(8))
            .map(|chunk| s.spawn(|| inflate(chunk)))
            .collect();
        threads.into_iter().flat_map(|w| w.join().expect("census inflation")).collect()
    })
}

impl CodeSearchIndex {
    /// The docs holding `id` in the body, production symbol or test symbol field. Scored as the one term, which
    /// puts exactly its posting's docs in the result.
    fn docs_with_term(&self, id: TermId) -> HashSet<DocId> {
        let term = [ResolvedTerm {
            id,
            weight: 1.0,
            concept: 0,
        }];
        let mut acc = QueryScores::default();
        let num_docs = self.docs.len().max(1);
        for index in [&self.body_index, &self.prod_symbol_index, &self.test_symbol_index] {
            index.score_query(&term, num_docs, 1.0, 0.5, |_| 1.0, |_| 1, &mut acc);
        }
        acc.scores.into_keys().collect()
    }

    /// Delta postings only: a successful base trigram query needs no base term lookups.
    fn docs_with_token(&self, token: &str) -> HashSet<DocId> {
        self.interner
            .lookup(token)
            .map_or_else(HashSet::new, |id| self.docs_with_term(id))
    }

    /// Live, admitted candidates for one spelling. None means no index can rule out a mention.
    fn candidate_keys_for_name(&self, name: &str, allowed: &HashSet<&str>, read_failed: &mut bool) -> Option<HashSet<DocKey>> {
        let mut keys = HashSet::new();
        if let Some(base) = &self.base {
            let ids = (name.is_ascii() && name.len() >= 3)
                .then(|| extract_trigram_query(name, true, true))
                .flatten()
                .and_then(|query| base.shard.trigram_candidates(&query));
            if let Some(ids) = ids {
                // The shard includes all unindexed docs (including truncated bodies) in this result.
                for id in ids {
                    if !base.is_tombstoned(id) && base.shard.path(id).is_some_and(|p| allowed.contains(p)) {
                        keys.insert(base_key(id));
                    }
                }
            } else {
                let tokens = name_tokens(name)?;
                let posted = intersect_tokens(&tokens, |token| base_docs_with_token(base, token));
                let truncated = base.live_ids().filter(|&id| DocRef::Base(base, id).body_truncated());
                keys.extend(
                    posted
                        .into_iter()
                        .chain(truncated)
                        .filter(|&id| allowed.contains(base.path(id)))
                        .map(base_key),
                );
            }
        }
        if !self.docs.is_empty() {
            if let Some(tokens) = name_tokens(name) {
                let posted = intersect_tokens(&tokens, |token| self.docs_with_token(token));
                for id in posted {
                    if self
                        .docs
                        .get(&id)
                        .is_some_and(|doc| allowed.contains(doc.path.as_str()))
                    {
                        keys.insert(delta_key(id));
                    }
                }
                for (&id, doc) in &self.docs {
                    if doc.body_truncated && allowed.contains(doc.path.as_str()) {
                        keys.insert(delta_key(id));
                    }
                }
            } else {
                // Hash-like or overlong identifiers need not appear in the delta postings.
                for (&id, doc) in &self.docs {
                    if allowed.contains(doc.path.as_str())
                        && (doc.body_truncated || self.doc_content(DocRef::Delta(doc)).map_or_else(
                            || { *read_failed = true; false }, |c| c.contains(name),
                        ))
                    {
                        keys.insert(delta_key(id));
                    }
                }
            }
        }
        Some(keys)
    }

    /// Resolve a candidate without walking the live docs. Both layers use a u32 id in the low bits.
    fn census_doc(&self, key: DocKey) -> Option<DocRef<'_>> {
        let id = key as u32;
        if key == delta_key(id) {
            return self.docs.get(&id).map(DocRef::Delta);
        }
        let base = self.base.as_ref()?;
        (!base.is_tombstoned(id)).then_some(DocRef::Base(base, id))
    }

    /// Only inflate files that can name the symbol or an alias, plus the definition and reported sites.
    #[cfg(test)]
    pub(in super::super) fn census_candidates(
        &self,
        path: &str,
        symbol: &SymbolDef,
        reported: &SymbolGraph,
        allowed: &HashSet<&str>,
    ) -> Vec<CensusDoc<'_>> {
        self.census_inputs(path, symbol, reported, allowed).0
    }

    pub(in super::super) fn census_inputs(
        &self, path: &str, symbol: &SymbolDef, reported: &SymbolGraph, allowed: &HashSet<&str>,
    ) -> (Vec<CensusDoc<'_>>, bool, bool) {
        let CandidateRefs { mut refs, names, must_keep, all_allowed, forced, read_failed } =
            self.census_candidate_refs(path, symbol, reported, allowed);
        // Share only when the definition and reported edges added no extra files.
        // Otherwise even a non-mention could change the alias closure for a sibling.
        let can_prefilter = !all_allowed && !names.contains("default");
        let shareable = std::sync::atomic::AtomicBool::new(!forced);
        let mut ids = HashMap::new();
        if let Some(base) = &self.base {
            for name in &names {
                ids.insert(name.clone(), base.shard.mention_id(name).unwrap_or(0));
            }
        }
        let filter = ids.values().copied().filter(|&id| id != 0).collect::<Vec<_>>();
        // Trigrams prove only substring membership. Unparsed files check the
        // original spelling alone; a complete body posting can disprove it.
        if let Some(base) = &self.base && let Some(tokens) = name_tokens(&symbol.name) {
            let posted = std::cell::OnceCell::new();
            refs.retain(|&(_, doc)| {
                let DocRef::Base(_, id) = doc else { return true };
                !text_only(doc.path()) || doc.body_truncated() || posted.get_or_init(|| {
                    intersect_tokens(&tokens, |token| {
                        base.shard.lookup_term(token).map_or_else(HashSet::new, |term| {
                            base.live_postings(FIELD_BODY, term).map(|(id, _)| id).collect()
                        })
                    })
                }).contains(&id)
            });
        }
        // Adjacent base IDs share a block and are often directory siblings.
        refs.sort_unstable_by_key(|&(key, _)| key);
        let docs = inflate_docs(self, &refs, Arc::new(ids), &filter, |key, doc| {
            if !can_prefilter || doc.matches(&names, &filter) {
                return true;
            }
            if must_keep.contains(&key) {
                shareable.store(false, std::sync::atomic::Ordering::Relaxed);
                return true;
            }
            false
        });
        let failed = read_failed || docs.iter().any(|d| d.unreadable);
        (docs, shareable.into_inner(), failed)
    }

    pub(super) fn census_candidate_refs(
        &self,
        path: &str,
        symbol: &SymbolDef,
        reported: &SymbolGraph,
        allowed: &HashSet<&str>,
    ) -> CandidateRefs<'_> {
        let mut matched_keys = HashSet::new();
        let mut target_indexed = false;
        let mut read_failed = false;
        let mut forced = false;
        let mut all_allowed = false;
        let scratch = Default::default();
        let Aliases { mut names, paths: mut alias_paths, imports } = alias_names(
            self.graph_view(&scratch),
            &symbol.name,
            |frontier| {
                let mut paths = HashSet::new();
                for name in frontier {
                    if all_allowed {
                        return allowed.clone();
                    }
                    let Some(keys) = self.candidate_keys_for_name(name, allowed, &mut read_failed) else {
                        all_allowed = true;
                        return allowed.clone();
                    };
                    target_indexed |= name == &symbol.name;
                    if name == "default" {
                        // JS/TS default imports name only the local binding. Check all allowed
                        // import metadata without adding every file body to the census.
                        paths.extend(allowed.iter().copied());
                    } else {
                        paths.extend(keys.iter().filter_map(|&key| self.census_doc(key).map(DocRef::path)));
                    }
                    matched_keys.extend(keys.into_iter().filter(|&key| {
                        name == &symbol.name || self.census_doc(key).is_some_and(|doc| !text_only(doc.path()))
                    }));
                }
                paths
            },
        );
        // Non-plain local imports do not expand the global alias closure,
        // but their own file may use them. Include them in the Bloom probe.
        for (path, entries) in imports {
            for imp in entries {
                if !is_plain_name(&imp.local_name) && names.contains(last_segment(&imp.imported_name)) {
                    names.insert(imp.local_name);
                    alias_paths.insert(path);
                }
            }
        }
        let mut must_keep = HashSet::new();
        if all_allowed {
            let refs = self.live_docs().filter(|(key, d)| allowed.contains(d.path())
                && (!target_indexed || !text_only(d.path()) || matched_keys.contains(key))).collect();
            return CandidateRefs { refs, names, must_keep, all_allowed, forced, read_failed };
        }
        let reported_paths = reported.callers.iter().chain(&reported.tests).map(|e| e.path.as_str());
        for p in [path].into_iter().chain(reported_paths).chain(alias_paths) {
            if !allowed.contains(p) {
                continue;
            }
            let key = if let Some(&id) = self.path_to_id.get(p) {
                delta_key(id)
            } else if let Some(id) = self.base.as_ref().and_then(|base| base.lookup_live(p)) {
                base_key(id)
            } else {
                continue;
            };
            if matched_keys.insert(key) {
                forced = true;
            }
            must_keep.insert(key);
        }
        let refs: Vec<_> = matched_keys
            .into_iter()
            .filter_map(|key| self.census_doc(key).map(|doc| (key, doc)))
            .filter(|(_, doc)| allowed.contains(doc.path()))
            .collect();
        CandidateRefs { refs, names, must_keep, all_allowed, forced, read_failed }
    }
}

fn base_docs_with_token(base: &BaseLayer, token: &str) -> HashSet<u32> {
    let mut found = HashSet::new();
    if let Some(term) = base.shard.lookup_term(token) {
        for field in [FIELD_BODY, FIELD_PROD_SYMBOL, FIELD_TEST_SYMBOL] {
            found.extend(base.live_postings(field, term).map(|(id, _)| id));
        }
    }
    found
}

fn intersect_tokens(tokens: &[String], postings: impl Fn(&str) -> HashSet<u32>) -> HashSet<u32> {
    let mut sets = tokens.iter().map(|token| postings(token));
    let mut ids = sets.next().unwrap_or_default();
    while !ids.is_empty() {
        let Some(next) = sets.next() else { break };
        ids.retain(|id| next.contains(id));
    }
    ids
}

/// One phase's alias closure and the import metadata used to compute it.
struct Aliases<'a> {
    names: HashSet<String>,
    paths: HashSet<&'a str>,
    imports: HashMap<&'a str, Vec<ImportEntry>>,
}

/// Follow re-exports to a fixed point. Revisit a path when it can import a newly discovered name:
/// even two imports in the same file may form a chain, in either declaration order.
fn alias_names<'a, Paths: IntoIterator<Item = &'a str>>(
    graph: GraphView<'_>,
    name: &str,
    mut paths_for: impl FnMut(&[String]) -> Paths,
) -> Aliases<'a> {
    let mut names = HashSet::from([name.to_owned()]);
    let mut alias_paths = HashSet::new();
    let mut imports = HashMap::new();
    let mut frontier = vec![name.to_owned()];
    while !frontier.is_empty() {
        let paths = paths_for(&frontier);
        frontier.clear();
        for path in paths {
            for imp in imports.entry(path).or_insert_with(|| graph.imports_of(path)).iter() {
                let imported = last_segment(&imp.imported_name);
                if imp.local_name != imported
                    && is_plain_name(&imp.local_name)
                    && names.contains(imported)
                    && names.insert(imp.local_name.clone())
                {
                    frontier.push(imp.local_name.clone());
                    alias_paths.insert(path);
                }
            }
        }
    }
    Aliases { names, paths: alias_paths, imports }
}

/// Every spelling in the already selected files, including aliases introduced by re-exports.
#[cfg(test)]
pub(in super::super) fn target_names(graph: GraphView<'_>, symbol: &SymbolDef, allowed: &HashSet<&str>) -> Vec<String> {
    alias_names(graph, &symbol.name, |_| allowed.iter().copied()).names
        .into_iter()
        .collect()
}

/// Keep local spellings per file (including non-plain import names), reusing the imports
/// already read to compute the transitive set of plain aliases.
pub(super) fn doc_extra_targets<'a>(
    graph: GraphView<'_>, symbol: &SymbolDef, docs: &[ScanDoc<'a>],
) -> HashMap<&'a str, Vec<String>> {
    let Aliases { names: aliases, imports, .. } = alias_names(graph, &symbol.name, |_| docs.iter().map(|d| d.path));
    let mut extra = HashMap::<_, Vec<String>>::new();
    for (path, entries) in imports {
        for imp in entries {
            if imp.local_name != symbol.name && aliases.contains(last_segment(&imp.imported_name)) {
                let names = extra.entry(path).or_default();
                if !names.contains(&imp.local_name) {
                    names.push(imp.local_name);
                }
            }
        }
    }
    extra
}

impl ScanDoc<'_> {
    pub(super) fn target_id(self, name: &str) -> u32 {
        let Some((shard, ids)) = self.shared else { return 0 };
        ids.get(name).copied().or_else(|| shard.mention_id(name)).unwrap_or(0)
    }
}
