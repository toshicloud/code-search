//! Single-pass external-content build. Only document metadata and the compact
//! call graph survive a batch; neither posting direction lives in the index.
mod merge;
mod runs;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use super::super::{
    CodeSearchIndex, CompressedContent, IndexedDoc, PrecomputedTrigrams, PreparedDoc, graph,
    overlay,
};
use super::content_cache::ExternalContent;
use super::{EncodedShard, FIELD_COUNT, ImmutableShard, MAX_ADDRESS, graph_write, write};
use crate::shard_store::IndexShardStore;
use runs::{Field, Runs, Trigram};

/// Accepts prepared documents in strictly increasing relative-path order.
/// Discard the builder on any error. No output is published until finish.
pub struct ColdShardBuilder {
    store: Arc<dyn IndexShardStore>,
    docs: Vec<IndexedDoc>,
    graph: graph::CallGraph,
    fields: Runs<Field>,
    stats: [(usize, usize); FIELD_COUNT],
    trigrams: Runs<Trigram>,
    unindexed: Vec<u64>,
}

impl ColdShardBuilder {
    /// Split the posting budget between field rows (including term storage)
    /// and fixed-width trigram rows. Return None for non-spilling stores.
    pub fn new(store: Arc<dyn IndexShardStore>, budget: usize) -> Option<Self> {
        store.content_backing()?;
        store.create_scratch_file()?;
        Some(Self {
            store,
            docs: Vec::new(),
            graph: graph::CallGraph::default(),
            fields: Runs::new(budget / 2),
            stats: [(0, 0); FIELD_COUNT],
            trigrams: Runs::new(budget / 2),
            unindexed: Vec::new(),
        })
    }

    /// Canonical input for the store's content-addressed key.
    pub fn files(&self) -> impl ExactSizeIterator<Item = (&str, [u8; 32])> {
        self.docs
            .iter()
            .map(|d| (d.path.as_str(), d.sha256.expect("checked at ingestion")))
    }

    /// Consume one document, releasing its forward postings immediately.
    pub fn push(&mut self, prepared: PreparedDoc) -> io::Result<()> {
        let PreparedDoc {
            mut doc,
            prod_symbol_terms,
            test_symbol_terms,
            path_terms,
            doc_header_terms,
            body_terms,
            analysis,
        } = prepared;
        if doc.sha256.is_none()
            || self.docs.len() >= MAX_ADDRESS
            || self.docs.last().is_some_and(|last| last.path >= doc.path)
        {
            return Err(io::Error::other(
                "expected sorted unique paths with SHA-256",
            ));
        }
        let store = self.store.as_ref();
        let id = self.docs.len() as u32;
        doc.attach_graph(&mut self.graph, analysis);
        doc.content = CompressedContent::External {
            raw_len: doc.content.raw_len(),
        };
        let lengths = doc.shard_input(id).field_lens;
        let maps = [
            prod_symbol_terms,
            test_symbol_terms,
            path_terms,
            doc_header_terms,
            body_terms,
        ];
        for (i, terms) in maps.into_iter().enumerate() {
            self.stats[i].0 += lengths[i];
            self.stats[i].1 += usize::from(lengths[i] != 0);
            for (term, tf) in terms {
                let bytes = term.capacity();
                self.fields.push(store, (term, i as u8, id, tf), bytes)?;
            }
        }
        if id.is_multiple_of(64) {
            self.unindexed.push(0);
        }
        match std::mem::take(&mut doc.trigrams) {
            PrecomputedTrigrams::Ready(keys) => {
                for key in keys {
                    self.trigrams.push(store, (key, id), 0)?;
                }
            }
            _ => self.unindexed[id as usize / 64] |= 1 << (id % 64),
        }
        self.docs.push(doc);
        Ok(())
    }

    fn encode(mut self) -> io::Result<EncodedShard> {
        let store = self.store.as_ref();
        let count = self.docs.len();
        self.fields.flush(store)?;
        self.trigrams.flush(store)?;

        // Keep the graph sort peak separate from both runs and merge readers.
        let graph = encode_graph(self.graph, &self.docs).map_err(io::Error::other)?;
        let inputs: Vec<_> = self
            .docs
            .iter()
            .enumerate()
            .map(|(i, doc)| doc.shard_input(i as u32))
            .collect();
        let order: Vec<_> = inputs.iter().collect();
        let paths = write::paths_section(&order).map_err(io::Error::other)?;
        let (docs, symbols, content) =
            write::doc_sections(&order, true).map_err(io::Error::other)?;
        let mentions = write::mentions_section(&order, |id| &self.docs[id as usize].mentions)
            .map_err(io::Error::other)?;
        drop(order);
        drop(inputs);
        drop(self.docs);
        let (terms, fields) = merge::fields(store, self.fields.merge(store)?, count, self.stats)?;
        let trigrams = merge::trigrams(store, self.trigrams.merge(store)?, count, self.unindexed)?;
        Ok(EncodedShard::new(
            count as u32,
            [
                paths.into(),
                docs.into(),
                symbols.into(),
                content.into(),
                terms,
                fields,
                graph.into(),
                trigrams,
                Default::default(),
                mentions.into(),
            ],
        ))
    }

    /// Publish atomically and install the verified base into an empty index.
    pub fn finish(self, index: &mut CodeSearchIndex, key: &str, root: &str) -> io::Result<()> {
        let count = self.docs.len();
        if count == 0 || !index.is_empty() {
            return Err(io::Error::other(
                "expected a nonempty build and empty destination",
            ));
        }
        let store = self.store.clone();
        let external = ExternalContent::for_store(store.as_ref(), Some(root))
            .ok_or_else(|| io::Error::other("missing content backing"))?;
        let stored = self
            .encode()?
            .store(store.as_ref(), key)
            .ok_or_else(|| io::Error::other("cannot publish cold shard"))?;
        // The streaming callback has consumed and closed every scratch part.
        let opened = ImmutableShard::open_fresh(stored)
            .filter(|s| s.doc_count() as usize == count && !overlay::shard_holds_denied_path(s))
            .map(Arc::new)
            .ok_or_else(|| io::Error::other("cannot open cold shard"))?;
        store.cache_opened_shard(key, &opened);
        index.base = Some(overlay::BaseLayer::new_pinned(opened, Some(external)));
        index.bump_content_version();
        Ok(())
    }
}

fn encode_graph(graph: graph::CallGraph, docs: &[IndexedDoc]) -> Result<Vec<u8>, &'static str> {
    let names = Default::default();
    let paths: HashMap<_, _> = docs
        .iter()
        .enumerate()
        .map(|(id, d)| (d.path.clone(), id as u32))
        .collect();
    let view = graph::GraphView::with_names(None, &graph, &names);
    let input = view.shard_input(0, &paths).ok_or("missing graph path")?;
    let ids = (0..docs.len() as u32).map(|id| (id, id)).collect();
    graph_write::graph_section(&input, &ids, docs.len())
}
