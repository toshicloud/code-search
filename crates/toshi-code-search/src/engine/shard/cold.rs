//! External-content build. Spill postings and per-document graph records;
//! only the graph string dictionary and document metadata survive a batch.
mod graph;
mod merge;
mod runs;
#[cfg(test)]
mod tests;

use std::io::{self, BufReader, Read};
use super::super::caller_check::facts::Dictionary;
use std::sync::Arc;

use super::super::{CodeSearchIndex, CompressedContent, PrecomputedTrigrams, PreparedDoc, overlay};
use super::content_cache::ExternalContent;
use super::{EncodedShard, FIELD_COUNT, ImmutableShard, MAX_ADDRESS, write};
use crate::shard_store::IndexShardStore;
use runs::{Field, Runs, Spill, Trigram};

/// Accepts prepared documents in strictly increasing relative-path order.
/// Discard the builder on any error. No output is published until finish.
pub struct ColdShardBuilder {
    store: Arc<dyn IndexShardStore>,
    files: Vec<(String, [u8; 32])>,
    records: write::DocSections,
    mentions: Spill,
    dictionary: Dictionary,
    mention_lengths: Vec<u32>,
    graph: graph::GraphSpill,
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
        let mentions = Spill::new(store.as_ref()).ok()?;
        let graph = graph::GraphSpill::new(store.as_ref(), budget).ok()?;
        Some(Self {
            store,
            files: Vec::new(),
            records: write::DocSections::external(),
            mentions,
            mention_lengths: Vec::new(),
            dictionary: Dictionary::default(),
            graph,
            fields: Runs::new(budget / 2),
            stats: [(0, 0); FIELD_COUNT],
            trigrams: Runs::new(budget / 2),
            unindexed: Vec::new(),
        })
    }

    /// Canonical input for the store's content-addressed key.
    pub fn files(&self) -> impl ExactSizeIterator<Item = (&str, [u8; 32])> {
        self.files.iter().map(|(path, sha)| (path.as_str(), *sha))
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
            || self.files.len() >= MAX_ADDRESS
            || self.files.last().is_some_and(|(path, _)| path >= &doc.path)
        {
            return Err(io::Error::other(
                "expected sorted unique paths with SHA-256",
            ));
        }
        let store = self.store.as_ref();
        let id = self.files.len() as u32;
        self.graph.push(analysis.as_ref(), &doc.path)?;
        doc.attach_analysis(analysis);
        doc.content = CompressedContent::External {
            raw_len: doc.content.raw_len(),
        };
        let input = doc.shard_input(id);
        self.records.append(&input).map_err(io::Error::other)?;
        let lengths = input.field_lens;
        let blob = write::mention_blob(&doc.path, &doc.mentions);
        self.dictionary.collect((blob, None)).map_err(io::Error::other)?;
        self.mentions.append(blob)?;
        self.mention_lengths
            .push(u32::try_from(blob.len()).map_err(io::Error::other)?);
        drop(doc.mentions);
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
                self.fields.field(store, &term, i as u8, id, tf)?;
            }
        }
        if id.is_multiple_of(64) {
            self.unindexed.push(0);
        }
        match std::mem::take(&mut doc.trigrams) {
            PrecomputedTrigrams::Ready(keys) => {
                for key in keys {
                    self.trigrams.push(store, (key, id))?;
                }
            }
            _ => self.unindexed[id as usize / 64] |= 1 << (id % 64),
        }
        self.files
            .push((doc.path, doc.sha256.expect("checked at ingestion")));
        Ok(())
    }

    fn encode(mut self) -> io::Result<EncodedShard> {
        let store = self.store.as_ref();
        let count = self.files.len();
        // Sort independent runs in parallel, before allocating the graph merge arena.
        std::thread::scope(|scope| {
            let fields = scope.spawn(|| self.fields.flush(store));
            self.trigrams.flush(store)?;
            fields.join().map_err(|_| io::Error::other("field sort failed"))?
        })?;

        // Replay one blob at a time after the sorted dictionary ids are final.
        let order = self.graph.name_order();
        let table = self.dictionary.assign(order.iter().map(|&id| self.graph.name(id)))
            .map_err(io::Error::other)?;
        let mut input = BufReader::new(self.mentions.finish(store)?);
        let mut body = Spill::new(store)?;
        let mut encoder = super::mentions::Encoder::new(count);
        let (mut raw, mut encoded) = (Vec::new(), Vec::new());
        for len in self.mention_lengths {
            raw.resize(len as usize, 0);
            input.read_exact(&mut raw)?;
            encoded.clear();
            let bloom = self.dictionary.append((&raw, None), &mut encoded).map_err(io::Error::other)?;
            encoder.push(&encoded, bloom, &mut body)?;
        }
        drop(self.dictionary);
        let mentions = encoder.finish(body, table, |spill| spill.part(store))?;

        // Release the path list and graph dictionary before merging postings.
        let paths = write::strings_section(self.files.iter().map(|(path, _)| path.as_str()))
            .map_err(io::Error::other)?;
        drop(self.files);
        let graph = self.graph.encode(store, count, order)?;
        let (docs, symbols, content) = self.records.finish().map_err(io::Error::other)?;
        let ((terms, fields), trigrams) = std::thread::scope(|scope| {
            let fields = scope.spawn(|| merge::fields(store, self.fields.merge(store)?, count, self.stats));
            let trigrams = merge::trigrams(store, self.trigrams.merge(store)?, count, self.unindexed)?;
            let fields = fields.join().map_err(|_| io::Error::other("field merge failed"))??;
            Ok::<_, io::Error>((fields, trigrams))
        })?;
        Ok(EncodedShard::new(
            count as u32,
            [
                paths.into(),
                docs.into(),
                symbols.into(),
                content.into(),
                terms,
                fields,
                graph,
                trigrams,
                Default::default(),
                mentions,
            ],
        ))
    }

    /// Publish atomically and install the verified base into an empty index.
    pub fn finish(self, index: &mut CodeSearchIndex, key: &str, root: &str) -> io::Result<()> {
        let count = self.files.len();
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
