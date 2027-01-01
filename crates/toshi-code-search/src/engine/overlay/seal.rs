//! Serialize the base and delta as one new shard.
use super::*;

/// A live base doc's text and symbols, copied out for a shard sealed over a base.
struct BaseCopy<'a> {
    id: u32,
    record: ShardDoc<'a>,
    content: Cow<'a, str>,
    symbols: Vec<SymbolDef>,
    tests: Vec<bool>,
}

impl IndexedDoc {
    pub(in crate::engine) fn shard_input(&self, doc_id: u32) -> ShardDocInput<'_> {
        let (content, raw_len, content_deflated) = self.content.raw_or_deflate();
        ShardDocInput {
            doc_id,
            path: &self.path,
            content,
            raw_len,
            content_deflated,
            precomputed_trigrams: self.trigrams.as_input(),
            sha256: self.sha256,
            sha256_ascii: if self.sha256.is_none() { DocRef::Delta(self).sha256_text_borrowed() } else { None },
            total_lines: self.total_lines,
            field_lens: [self.prod_symbol_len, self.test_symbol_len, self.path_len, self.doc_header_len, self.body_len],
            is_test_file: self.is_test_file,
            body_truncated: self.body_truncated,
            class: self.class,
            fallback_symbols: &self.fallback_symbols,
            fallback_symbol_is_test: &self.fallback_symbol_is_test,
        }
    }
}

impl CodeSearchIndex {

    /// Every live doc of both layers as one shard's bytes. The delta's terms keep their ids and its docs theirs;
    /// a live base doc is named past every delta id, and a base term the delta lacks takes the next id.
    pub(super) fn live_shard(&self, external_content: bool) -> Option<EncodedShard> {
        let offset = self.next_doc_id;
        let mut base_terms = Vec::new();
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
                let id = match self.interner.lookup(&text) {
                    Some(id) => id,
                    None => {
                        base_terms.push(text);
                        (terms.len() + base_terms.len() - 1) as TermId
                    }
                };
                for (field, postings) in owned.iter_mut().enumerate() {
                    let mut live = base.live_postings(field, term).peekable();
                    if live.peek().is_some() {
                        postings.insert(id, live.map(|(doc, tf)| (offset + doc, tf)).collect());
                    }
                }
            }
        }
        terms.extend(base_terms.iter().map(|text| text.as_ref()));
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
            docs.push(doc.shard_input(doc_id));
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
        let names = Default::default();
        let graph = self.graph_view(&names).shard_input(offset, paths)?;
        let compiler_edges = self.encode_live_compiler_edges().ok()?;
        let input = ShardInput { docs, terms, fields: field_inputs, graph };
        encode_shard(&input, compiler_edges, external_content, |id| {
            if id < offset {
                (&self.docs[&id].mentions[..], None)
            } else {
                base.map(|b| (b.shard.mentions(id - offset).unwrap_or_default(), Some(&b.shard))).unwrap_or_default()
            }
        }).ok()
    }
}
