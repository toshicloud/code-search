//! Rehydrate the small mutable index from sealed postings, graph and caller
//! facts. This path deliberately never enters document preparation or parsing.
use super::{CodeSearchIndex, FIELD_COUNT, ImmutableShard};
use crate::engine::{
    CompressedContent, IndexedDoc, PreparedDoc, ast_arena::CompactAstBuilder, caller_check::facts,
};
use crate::sha256::sha256_bytes;
use std::collections::HashMap;
use std::sync::Arc;

pub(super) fn restore(index: &mut CodeSearchIndex, shard: &ImmutableShard) -> Option<()> {
    type Fields = [HashMap<String, u32>; FIELD_COUNT];
    let mut fields = vec![Fields::default(); shard.doc_count() as usize];
    for term in 0..shard.term_count() {
        let name = shard.term(term)?;
        for field in 0..FIELD_COUNT {
            if let Some(postings) = shard.postings(field, term) {
                for (id, tf) in postings {
                    fields.get_mut(id as usize)?[field].insert(name.to_string(), tf);
                }
            }
        }
    }
    let names = Default::default();
    let graph = shard.graph(&names);
    let mut cache = Default::default();
    for (id, terms) in fields.into_iter().enumerate() {
        let id = id as u32;
        let path = shard.path(id)?.to_owned();
        let record = shard.doc(id)?;
        let text = shard.content(id)?;
        if text.len() != record.raw_len || Some(sha256_bytes(text.as_bytes())) != record.sha256 {
            return None;
        }
        let (symbols, tests) = shard.fallback_symbols(id)?;
        let [
            prod_symbol_len,
            test_symbol_len,
            path_len,
            doc_header_len,
            body_len,
        ] = record.field_lens;
        let doc = IndexedDoc {
            path,
            content: CompressedContent::from_arc(Arc::from(text.as_ref())),
            trigrams: Default::default(),
            mentions: Default::default(),
            body_truncated: record.body_truncated,
            sha256: record.sha256,
            sha256_str: Default::default(),
            fallback_symbols: symbols.into_boxed_slice(),
            fallback_symbol_is_test: tests.into_boxed_slice(),
            cached_symbols: Default::default(),
            prod_symbol_ids: Default::default(),
            prod_symbol_len,
            test_symbol_ids: Default::default(),
            test_symbol_len,
            path_ids: Default::default(),
            path_len,
            doc_header_ids: Default::default(),
            doc_header_len,
            body_ids: Default::default(),
            body_len,
            total_lines: record.total_lines,
            is_test_file: record.is_test_file,
            class: record.class,
        };
        let mentions = shard.mentions_cached(id, &mut cache)?;
        let analysis = if graph.has_file_graph(id) {
            let mut builder = CompactAstBuilder::with_capacity(0, 0, 0);
            for s in graph.file_syms(id) {
                let container = match s.container {
                    Some(c) => Some(graph.sym_str(c.get())?),
                    None => None,
                };
                builder
                    .push_symbol(
                        graph.sym_str(s.name.get())?,
                        s.kind,
                        s.start(),
                        s.end(),
                        container,
                        s.is_test,
                    )
                    .then_some(())?;
            }
            for i in graph.file_imps(id) {
                builder
                    .push_import(
                        graph.sym_str(i.local_name.get())?,
                        graph.sym_str(i.imported_name.get())?,
                        graph.sym_str(i.module_path.get())?,
                        i.is_reexport,
                        i.line as usize,
                    )
                    .then_some(())?;
            }
            for r in graph.file_refs(id) {
                let receiver = match r.receiver {
                    Some(c) => Some(graph.sym_str(c.get())?),
                    None => None,
                };
                builder
                    .push_ref(
                        graph.sym_str(r.target_name.get())?,
                        receiver,
                        r.enclosing(),
                        r.line(),
                        r.is_call(),
                        r.is_in_test(),
                        r.is_implements(),
                    )
                    .then_some(())?;
            }
            let mut analysis = builder.finish();
            if analysis.refs.len() != graph.file_ref_count(id) as usize {
                return None;
            }
            analysis.mentions = facts::inline_mentions(mentions, shard)?;
            Some(analysis)
        } else {
            None
        };
        let [
            prod_symbol_terms,
            test_symbol_terms,
            path_terms,
            doc_header_terms,
            body_terms,
        ] = terms;
        index
            .upsert_prepared(PreparedDoc {
                doc,
                prod_symbol_terms,
                test_symbol_terms,
                path_terms,
                doc_header_terms,
                body_terms,
                analysis,
            })
            .then_some(())?;
    }
    Some(())
}
