//! [`encode_shard`]: a [`ShardInput`] laid out as one `TSHCS001` shard, its docs ranked by path.

use std::collections::HashMap;
use std::io::{self, Read};

use crate::shard_store::{IndexShardStore, ShardBytes};
use sha2::{Digest, Sha256};

use super::super::compiler_edges::CompilerEdgeStore;
use super::super::compress::compress_content_bytes;
use super::super::doc_class::DocClass;
use super::front::terms_section;
use super::super::symbols::SymbolDef;
use super::graph_write::{ShardGraphInput, graph_section};
use super::trigram::{TRIGRAM_HEADER_LEN, extract_doc_trigrams};
use super::*;
use super::super::caller_check::facts::Dictionary;

/// One document as the index holds it, named by its live doc id, which the postings name it by too.
pub(crate) struct ShardDocInput<'a> {
    pub(crate) doc_id: u32,
    pub(crate) path: &'a str,
    /// The text as held: raw UTF-8, or deflated where `content_deflated`.
    pub(crate) content: &'a [u8],
    /// The text's length in bytes.
    pub(crate) raw_len: usize,
    pub(crate) content_deflated: bool,
    /// None: extract now; Some(None): known unindexed; Some(Some(keys)): sorted distinct keys.
    pub(crate) precomputed_trigrams: Option<Option<&'a [u32]>>,
    pub(crate) sha256: Option<[u8; 32]>,
    /// The hash text a caller gave that is no hex digest, kept as given (at most 71 bytes, no NUL).
    pub(crate) sha256_ascii: Option<&'a str>,
    pub(crate) total_lines: usize,
    /// Its exact token count in each field, in [`FIELD_COUNT`] order.
    pub(crate) field_lens: [usize; FIELD_COUNT],
    pub(crate) is_test_file: bool,
    pub(crate) body_truncated: bool,
    pub(crate) class: DocClass,
    pub(crate) fallback_symbols: &'a [SymbolDef],
    /// Whether each fallback symbol is test code: one per symbol, or none (each then `false`).
    pub(crate) fallback_symbol_is_test: &'a [bool],
}

/// One field's postings: per term id, the live `(doc_id, tf)` pairs, ascending by doc.
pub(crate) struct ShardFieldInput<'a> {
    pub(crate) total_tokens: usize,
    pub(crate) doc_count: usize,
    pub(crate) postings: Vec<(u32, &'a [(u32, u32)])>,
}

/// Everything a shard holds: the docs in any order, the terms by id, and the five fields.
pub(crate) struct ShardInput<'a> {
    pub(crate) docs: Vec<ShardDocInput<'a>>,
    /// Every term, at its term id.
    pub(crate) terms: Vec<&'a str>,
    pub(crate) fields: [ShardFieldInput<'a>; FIELD_COUNT],
    /// The call graph, its files named by live doc id.
    pub(crate) graph: ShardGraphInput<'a>,
}

/// `input` as one shard's bytes, or why it can't be one (a duplicate path, doc or term, a posting naming no doc,
/// text that is no UTF-8, a graph [`graph_section`] refuses, or a count past the format's limits).
#[cfg(test)]
pub(crate) fn write_shard(input: &ShardInput<'_>) -> Result<Vec<u8>, &'static str> {
    write_shard_with_compiler_edges(input, &[])
}

#[cfg(test)]
pub(crate) fn write_shard_with_compiler_edges(
    input: &ShardInput<'_>,
    compiler_edges: &[u8],
) -> Result<Vec<u8>, &'static str> {
    encode_shard(input, compiler_edges.to_vec(), false, |_| (&[], None)).map(EncodedShard::into_bytes)
}

#[cfg(test)]
pub(crate) fn write_shard_file_sliced(
    input: &ShardInput<'_>,
    compiler_edges: &[u8],
) -> Result<Vec<u8>, &'static str> {
    encode_shard(input, compiler_edges.to_vec(), true, |_| (&[], None)).map(EncodedShard::into_bytes)
}

pub(crate) fn encode_shard<'a>(
    input: &ShardInput<'_>,
    compiler_edges: Vec<u8>,
    external_content: bool,
    facts: impl Fn(u32) -> (&'a [u8], Option<(&'a ImmutableShard, u32)>),
) -> Result<EncodedShard, &'static str> {
    if !compiler_edges.is_empty() {
        CompilerEdgeStore::decode(&compiler_edges)?;
    }
    if input.docs.len() > MAX_ADDRESS {
        return Err("too many docs");
    }
    let mut order: Vec<&ShardDocInput<'_>> = input.docs.iter().collect();
    order.sort_by(|a, b| a.path.cmp(b.path));
    if order.windows(2).any(|w| w[0].path == w[1].path) {
        return Err("duplicate path");
    }
    let mut base_of: HashMap<u32, u32> = HashMap::with_capacity(order.len());
    for (base, doc) in order.iter().enumerate() {
        if base_of.insert(doc.doc_id, base as u32).is_some() {
            return Err("duplicate doc id");
        }
    }

    // Live ids reflect insertion order. Assign disk ids by text, including terms with no postings.
    let mut sorted: Vec<_> = input.terms.iter().copied().zip(0..).collect();
    sorted.sort_unstable_by_key(|&(term, _)| term);
    if sorted.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err("duplicate term");
    }
    let mut canon_terms = Vec::with_capacity(sorted.len());
    let mut old_to_new = vec![0; sorted.len()];
    for (term, old_id) in sorted {
        old_to_new[old_id] = to_u32(canon_terms.len(), "too many terms")?;
        canon_terms.push(term);
    }
    // Build the largest temporary index first. Its reverse postings are gone
    // before allocating graph sort rows or the field encoder's scratch space.
    let trigrams = trigrams_section(&order)?;
    let (graph, graph_names) = graph_section(&input.graph, &base_of, order.len())?;
    let fields = fields_section(input, &base_of, &old_to_new)?;
    drop(old_to_new);
    let terms = terms_section(&canon_terms)?;
    let paths = strings_section(order.iter().map(|doc| doc.path))?;
    let mut records = DocSections {
        docs: Vec::with_capacity(order.len() * DOC_RECORD_LEN),
        external_content,
        ..Default::default()
    };
    for doc in &order {
        records.append(doc)?;
    }
    let (docs, symbols, content) = records.finish()?;
    let mentions = mentions_section(&order, facts, graph_names)?;
    let sections = [paths.into(), docs.into(), symbols.into(), content.into(), terms.into(),
        fields.into(), graph, trigrams.into(), compiler_edges.into(), mentions];
    Ok(EncodedShard::new(order.len() as u32, sections))
}

pub(super) fn mention_blob<'a>(path: &str, bytes: &'a [u8]) -> &'a [u8] {
    if bytes == [super::super::ast::OMITTED_MENTIONS] {
        &[]
    } else if bytes.is_empty() && super::super::sfc::is_sfc_path(path) {
        &[super::super::caller_check::facts::SFC]
    } else {
        bytes
    }
}

fn mention_source<'a>(
    bytes: &'a [u8],
    prior: Option<(&'a ImmutableShard, u32)>,
    cache: &'a mut mentions::Cache,
) -> (&'a [u8], Option<&'a ImmutableShard>) {
    match prior {
        Some((shard, id)) => (shard.mentions_cached(id, cache).unwrap_or_default(), Some(shard)),
        None => (bytes, None),
    }
}

fn mentions_section<'a>(
    order: &[&ShardDocInput<'_>],
    facts: impl Fn(u32) -> (&'a [u8], Option<(&'a ImmutableShard, u32)>),
    graph_names: Vec<&str>,
) -> Result<Section, &'static str> {
    let mut dictionary = Dictionary::default();
    let mut cache = mentions::Cache::default();
    let mut encoder = mentions::Encoder::new(order.len());
    let mut body = Vec::new();
    let mut encoded = Vec::new();
    let inputs = || order.iter().map(|doc| {
        let (bytes, prior) = facts(doc.doc_id);
        (mention_blob(doc.path, bytes), prior)
    });
    for (bytes, prior) in inputs() {
        dictionary.collect(mention_source(bytes, prior, &mut cache))?;
    }
    let table = dictionary.assign(graph_names.into_iter())?;
    for (bytes, prior) in inputs() {
        let source = mention_source(bytes, prior, &mut cache);
        encoded.clear();
        let bloom = dictionary.append(source, &mut encoded)?;
        encoder.push(&encoded, bloom, &mut body).map_err(|_| "invalid mention block")?;
    }
    encoder.finish(body, table, |data| Ok(Part::Bytes(data))).map_err(|_| "invalid mention section")
}

/// A body may interleave small directories and scratch-backed posting streams.
pub(super) enum Part {
    Bytes(Vec<u8>),
    Scratch(std::fs::File, usize),
}

#[derive(Default)]
pub(super) struct Section {
    parts: Vec<Part>,
    cold: std::ops::Range<usize>,
    len: usize,
}

impl From<Vec<u8>> for Section {
    fn from(bytes: Vec<u8>) -> Self {
        let mut section = Self::default();
        section.push(Part::Bytes(bytes));
        section
    }
}

impl Section {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn push(&mut self, part: Part) {
        self.len += match &part {
            Part::Bytes(bytes) => bytes.len(),
            Part::Scratch(_, len) => *len,
        };
        self.parts.push(part);
    }

    pub(super) fn push_cold(&mut self, part: Part) {
        let index = self.parts.len();
        if self.cold.is_empty() { self.cold.start = index; }
        self.cold.end = index + 1;
        self.push(part);
    }

    // Keep hot bytes off both boundary pages, even with an unaligned section start.
    fn align_graph(&mut self, start: usize) {
        let Part::Bytes(header) = &mut self.parts[0] else { unreachable!() };
        let first = usize_at(header, GP_REF_FRAMES * 16).unwrap();
        if first == self.len { return; }
        let pad = (start + first).next_multiple_of(GRAPH_PAGE) - (start + first);
        for at in [GP_REF_FRAMES, GP_SITE_FRAMES] {
            let at = at * 16;
            let offset = usize_at(header, at).unwrap() + pad;
            header[at..at + 8].copy_from_slice(&(offset as u64).to_le_bytes());
        }
        self.parts.insert(self.cold.start, Part::Bytes(vec![0; pad]));
        self.cold.start += 1;
        self.cold.end += 1;
        self.len += pad;
        let end = start + self.len;
        self.push_cold(Part::Bytes(vec![0; end.next_multiple_of(GRAPH_PAGE) - end]));
    }

    fn emit(self, mut send: impl FnMut(usize, &[u8]) -> io::Result<()>) -> io::Result<()> {
        for (i, part) in self.parts.into_iter().enumerate() {
            match part {
                Part::Bytes(data) => send(i, &data)?,
                Part::Scratch(mut file, mut left) => {
                    let mut buf = vec![0; 64 * 1024];
                    while left != 0 {
                        let chunk = left.min(buf.len());
                        file.read_exact(&mut buf[..chunk])?;
                        send(i, &buf[..chunk])?;
                        left -= chunk;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Stage only encoded bodies, then emit once in directory order. The seal
/// covers padding and all sections, via commitments for graph and caller data.
pub(crate) struct EncodedShard {
    header: [u8; HEADER_LEN],
    sections: [Section; SECTIONS.len()],
    total_len: usize,
}

impl EncodedShard {
    pub(super) fn new(count: u32, mut sections: [Section; SECTIONS.len()]) -> Self {
        let mut header = [0; HEADER_LEN];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&count.to_le_bytes());
        header[16..20].copy_from_slice(&(SECTIONS.len() as u32).to_le_bytes());
        let mut end = HEADER_LEN;
        let (directory, _) = header[HEADER_FIXED_LEN..].as_chunks_mut::<DIR_ENTRY_LEN>();
        for ((entry, id), body) in directory.iter_mut().zip(SECTIONS).zip(&mut sections) {
            let offset = end.next_multiple_of(SECTION_ALIGN);
            if id == SEC_GRAPH { body.align_graph(offset); }
            entry[..4].copy_from_slice(&id.to_le_bytes());
            entry[4..12].copy_from_slice(&(offset as u64).to_le_bytes());
            entry[12..20].copy_from_slice(&(body.len() as u64).to_le_bytes());
            end = offset + body.len();
        }
        Self { header, sections, total_len: end + DIGEST_LEN }
    }

    fn write_to(self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        let mut hash = Sha256::new();
        hash.update(self.header);
        out.write_all(&self.header)?;
        let mut end = HEADER_LEN;
        for body in self.sections {
            let padding = end.next_multiple_of(SECTION_ALIGN) - end;
            let zeros = &[0; SECTION_ALIGN][..padding];
            out.write_all(zeros)?;
            hash.update(zeros);
            end += padding + body.len();
            let cold = body.cold.clone();
            body.emit(|part, chunk| {
                if !cold.contains(&part) { hash.update(chunk); }
                out.write_all(chunk)
            })?;
        }
        out.write_all(&hash.finalize())
    }

    pub(crate) fn store(self, store: &dyn IndexShardStore, key: &str) -> Option<ShardBytes> {
        let len = self.total_len as u64;
        let mut shard = Some(self);
        store.store_shard_streaming(key, len, &mut |out| {
            shard.take().ok_or_else(|| std::io::Error::other("shard already written"))?.write_to(out)
        })
    }

    pub(super) fn bounded_bytes(self, limit: usize) -> Option<Vec<u8>> {
        (self.total_len <= limit).then(|| self.into_bytes())
    }

    fn into_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_len);
        self.write_to(&mut out).expect("writing to a Vec");
        out
    }
}

pub(super) fn to_u32(value: usize, what: &'static str) -> Result<u32, &'static str> {
    u32::try_from(value).map_err(|_| what)
}

/// Fallback for documents not prepared by the walk.
pub(super) fn doc_trigrams(doc: &ShardDocInput<'_>) -> Option<Box<[u32]>> {
    if doc.body_truncated && !super::super::compress::text_only(doc.path) {
        return None;
    }
    let text;
    let raw = if doc.content_deflated {
        text = super::super::compress::inflate_bytes_bounded(doc.content, doc.raw_len)?;
        text.as_bytes()
    } else {
        doc.content
    };
    extract_doc_trigrams(raw, false)
}

/// [`SEC_TRIGRAMS`]: each posting is already strictly ascending in path order.
fn trigrams_section(order: &[&ShardDocInput<'_>]) -> Result<Vec<u8>, &'static str> {
    let mut unindexed = vec![0u64; order.len().div_ceil(64)];
    let mut lists = HashMap::<u32, Vec<u32>>::new();
    for (id, doc) in order.iter().enumerate() {
        let extracted;
        let keys = match doc.precomputed_trigrams {
            Some(keys) => keys,
            None => {
                extracted = doc_trigrams(doc);
                extracted.as_deref()
            }
        };
        let Some(keys) = keys else {
            unindexed[id / 64] |= 1 << (id % 64);
            continue;
        };
        for &key in keys {
            lists.entry(key).or_default().push(id as u32);
        }
    }
    let mut entries: Vec<_> = lists.into_iter().collect();
    entries.sort_unstable_by_key(|&(key, _)| key);
    let mut selection = trigram::Selection::default();
    entries.retain(|(key, ids)| selection.keep(*key, ids.len()));
    let entries_len = entries.len();
    let dir = splits::Directory::new(entries_len, order.len());
    let postings = TRIGRAM_HEADER_LEN + dir.len();
    let mut out = vec![0; postings];
    for (i, (key, docs)) in entries.into_iter().enumerate() {
        let off = out.len() - postings;
        let meta = adaptive::encode(adaptive::List::Docs(&docs), order.len(), &mut out, off)?;
        dir.put(&mut out[TRIGRAM_HEADER_LEN..postings], i, key, meta);
    }
    let header = trigram_header(entries_len, unindexed.len(), postings, out.len() - postings);
    out[..TRIGRAM_HEADER_LEN].copy_from_slice(&header);
    for word in unindexed {
        out.extend_from_slice(&word.to_le_bytes());
    }
    Ok(out)
}

pub(super) fn trigram_header(count: usize, words: usize, postings: usize, len: usize) -> [u8; TRIGRAM_HEADER_LEN] {
    let mut out = [0; TRIGRAM_HEADER_LEN];
    out[..4].copy_from_slice(&(count as u32).to_le_bytes());
    out[4..8].copy_from_slice(&(words as u32).to_le_bytes());
    out[8..16].copy_from_slice(&(TRIGRAM_HEADER_LEN as u64).to_le_bytes());
    out[16..24].copy_from_slice(&(postings as u64).to_le_bytes());
    let bits = postings + len;
    out[24..32].copy_from_slice(&((bits - postings) as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(bits as u64).to_le_bytes());
    out
}

pub(super) fn field_header(total_tokens: usize, doc_count: usize, entry_count: u32, entries_off: u64, directory_len: usize, len: usize) -> Result<Vec<u8>, &'static str> {
    let postings_off = entries_off + directory_len as u64;
    let mut head = Vec::with_capacity(FIELD_HEADER_LEN);
    head.extend_from_slice(&(total_tokens as u64).to_le_bytes());
    head.extend_from_slice(&to_u32(doc_count, "field doc count past u32")?.to_le_bytes());
    head.extend_from_slice(&entry_count.to_le_bytes());
    head.extend_from_slice(&entries_off.to_le_bytes());
    head.extend_from_slice(&postings_off.to_le_bytes());
    head.extend_from_slice(&(len as u64).to_le_bytes());
    Ok(head)
}

/// `offsets: [u32; N + 1]` then the strings, back to back.
pub(super) fn strings_section<'a>(strings: impl ExactSizeIterator<Item = &'a str>) -> Result<Vec<u8>, &'static str> {
    let mut offsets = Vec::with_capacity(4 * (strings.len() + 1));
    offsets.extend_from_slice(&0u32.to_le_bytes());
    let mut buf = Vec::new();
    for text in strings {
        buf.extend_from_slice(text.as_bytes());
        offsets.extend_from_slice(&to_u32(buf.len(), "string bytes past u32")?.to_le_bytes());
    }
    Ok([offsets, buf].concat())
}

/// Accumulate v14 records in base id order. Cold builds can release each
/// document as soon as its record and fallback symbols have been copied.
#[derive(Default)]
pub(super) struct DocSections {
    docs: Vec<u8>,
    custom_hashes: Vec<u8>,
    records: Vec<u8>,
    names: Vec<u8>,
    sym_count: usize,
    content: Vec<u8>,
    external_content: bool,
}

type DocBodies = (Vec<u8>, Vec<u8>, Vec<u8>);

impl DocSections {
    pub(super) fn external() -> Self {
        Self { external_content: true, ..Default::default() }
    }

    pub(super) fn append(&mut self, doc: &ShardDocInput<'_>) -> Result<(), &'static str> {
        let Self { docs, custom_hashes, records, names, sym_count, content, .. } = self;
        let mut flags = 0u32;
        let mut digest = [0; 32];
        if doc.sha256_ascii.is_some_and(|text| text.len() > MAX_CUSTOM_HASH_LEN || text.as_bytes().contains(&0)) {
            return Err("sha256 text longer than 71 bytes or holding NUL");
        }
        if let Some(raw) = doc.sha256 {
            digest = raw;
            flags |= FLAG_HAS_SHA256;
        } else if let Some(text) = doc.sha256_ascii {
            let off = to_u32(custom_hashes.len(), "custom hashes past u32")?;
            digest[..4].copy_from_slice(&off.to_le_bytes());
            digest[4..8].copy_from_slice(&(text.len() as u32).to_le_bytes());
            custom_hashes.extend_from_slice(text.as_bytes());
            flags |= FLAG_HAS_SHA256_ASCII;
        }
        flags |= if doc.is_test_file { FLAG_IS_TEST_FILE } else { 0 };
        flags |= if doc.body_truncated { FLAG_BODY_TRUNCATED } else { 0 };
        flags |= if doc.class.generated { FLAG_IS_GENERATED } else { 0 };
        flags |= if doc.class.fixture { FLAG_IS_FIXTURE } else { 0 };
        let (content_off, content_len) = if self.external_content && doc.sha256.is_some() {
            flags |= FLAG_CONTENT_EXTERNAL;
            (0, 0)
        } else {
            if !doc.content_deflated && (std::str::from_utf8(doc.content).is_err() || doc.raw_len != doc.content.len()) {
                return Err("raw content is not its own UTF-8 text");
            }
            let compressed = if doc.content_deflated { None } else { compress_content_bytes(doc.content) };
            let stored = compressed.as_deref().unwrap_or(doc.content);
            if doc.content_deflated || compressed.is_some() {
                flags |= FLAG_CONTENT_DEFLATED;
            }
            let off = content.len() as u64;
            let len = to_u32(stored.len(), "content past u32")?;
            content.extend_from_slice(stored);
            (off, len)
        };
        let tests = doc.fallback_symbol_is_test;
        if !tests.is_empty() && tests.len() != doc.fallback_symbols.len() {
            return Err("fallback symbol test flags do not match the symbols");
        }

        docs.extend_from_slice(&digest);
        docs.extend_from_slice(&content_off.to_le_bytes());
        docs.extend_from_slice(&content_len.to_le_bytes());
        docs.extend_from_slice(&to_u32(doc.raw_len, "raw length past u32")?.to_le_bytes());
        docs.extend_from_slice(&to_u32(doc.total_lines, "line count past u32")?.to_le_bytes());
        for len in doc.field_lens {
            docs.extend_from_slice(&to_u32(len, "field length past u32")?.to_le_bytes());
        }
        docs.extend_from_slice(&to_u32(*sym_count, "too many symbols")?.to_le_bytes());
        docs.extend_from_slice(&to_u32(doc.fallback_symbols.len(), "too many symbols")?.to_le_bytes());
        docs.extend_from_slice(&flags.to_le_bytes());

        for (at, sym) in doc.fallback_symbols.iter().enumerate() {
            records.extend_from_slice(&to_u32(names.len(), "symbol names past u32")?.to_le_bytes());
            records.extend_from_slice(&to_u32(sym.name.len(), "symbol name past u32")?.to_le_bytes());
            records.push(kind_code(sym.kind));
            records.push(u8::from(tests.get(at).copied().unwrap_or(false)));
            records.extend_from_slice(&[0, 0]);
            records.extend_from_slice(&(sym.start_line as u64).to_le_bytes());
            records.extend_from_slice(&(sym.end_line as u64).to_le_bytes());
            names.extend_from_slice(sym.name.as_bytes());
        }
        *sym_count += doc.fallback_symbols.len();
        Ok(())
    }

    pub(super) fn finish(self) -> Result<DocBodies, &'static str> {
        let Self { mut docs, custom_hashes, records, names, sym_count, content, .. } = self;
        docs.extend_from_slice(&custom_hashes);
        let mut symbols = Vec::with_capacity(8 + records.len() + names.len());
        symbols.extend_from_slice(&to_u32(sym_count, "too many symbols")?.to_le_bytes());
        symbols.extend_from_slice(&to_u32(names.len(), "symbol names past u32")?.to_le_bytes());
        symbols.extend_from_slice(&records);
        symbols.extend_from_slice(&names);
        Ok((docs, symbols, content))
    }
}

/// [`SEC_FIELDS`]: the five headers, then each field's entries and postings, its docs named by base id.
fn fields_section(input: &ShardInput<'_>, base_of: &HashMap<u32, u32>, old_to_new: &[u32]) -> Result<Vec<u8>, &'static str> {
    let mut out = vec![0u8; FIELD_HEADER_LEN * FIELD_COUNT];
    for (at, field) in input.fields.iter().enumerate() {
        let mut terms = field.postings.clone();
        for (term, _) in &mut terms {
            *term = *old_to_new.get(*term as usize).ok_or("posting names no term")?;
        }
        terms.sort_unstable_by_key(|&(term, _)| term);
        if terms.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err("duplicate term in a field");
        }
        let mut entries = Vec::with_capacity(terms.len() * 4);
        let mut directory = field_dir::Encoder::default();
        let mut postings = Vec::new();
        let mut pairs = Vec::new();
        let mut entry_count = 0u32;
        for (term, posting) in terms {
            pairs.clear();
            for &(doc, tf) in posting {
                pairs.push((*base_of.get(&doc).ok_or("posting names no doc")?, tf));
            }
            pairs.sort_unstable_by_key(|&(doc, _)| doc);
            if pairs.windows(2).any(|w| w[0].0 == w[1].0) {
                return Err("duplicate doc in a posting");
            }
            if pairs.is_empty() { continue; }
            let off = postings.len();
            let meta = adaptive::encode(adaptive::List::Field(&pairs), input.docs.len(), &mut postings, off)?;
            directory.push(&mut entries, term, meta, postings.len() - off)?;
            entry_count += 1;
        }
        out.resize(out.len().next_multiple_of(SECTION_ALIGN), 0);
        let entries_off = out.len() as u64;
        out.extend_from_slice(&directory.splits);
        out.extend_from_slice(&entries);
        out.extend_from_slice(&postings);
        let header = at * FIELD_HEADER_LEN;
        let head = field_header(field.total_tokens, field.doc_count, entry_count, entries_off, directory.splits.len() + entries.len(), postings.len())?;
        out[header..header + FIELD_HEADER_LEN].copy_from_slice(&head);
    }
    Ok(out)
}
