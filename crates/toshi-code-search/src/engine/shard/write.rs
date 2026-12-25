//! [`write_shard`]: a [`ShardInput`] laid out as one `TSHCS001` shard, its docs ranked by path.

use std::collections::HashMap;

use crate::sha256::sha256_bytes;

use super::super::compiler_edges::CompilerEdgeStore;
use super::super::compress::compress_content_bytes;
use super::super::doc_class::DocClass;
use super::super::intern::TermInterner;
use super::super::symbols::SymbolDef;
use super::graph_write::{ShardGraphInput, graph_section};
use super::trigram::{TRIGRAM_HEADER_LEN, extract_doc_trigrams};
use super::*;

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
pub(crate) fn write_shard(input: &ShardInput<'_>) -> Result<Vec<u8>, &'static str> {
    write_shard_inner(input, &[], false)
}

pub(crate) fn write_shard_with_compiler_edges(
    input: &ShardInput<'_>,
    compiler_edges: &[u8],
) -> Result<Vec<u8>, &'static str> {
    write_shard_inner(input, compiler_edges, false)
}

pub(crate) fn write_shard_file_sliced(
    input: &ShardInput<'_>,
    compiler_edges: &[u8],
) -> Result<Vec<u8>, &'static str> {
    write_shard_inner(input, compiler_edges, true)
}

fn maybe_deflate_section(id: u32, body: Vec<u8>) -> (u32, Vec<u8>) {
    if can_deflate(id) && (256..=MAX_SECTION_RAW_BYTES).contains(&body.len()) {
        let compressed = miniz_oxide::deflate::compress_to_vec(&body, 1);
        if compressed.len() + 8 < body.len() {
            let mut stored = Vec::with_capacity(compressed.len() + 8);
            stored.extend_from_slice(&(body.len() as u64).to_le_bytes());
            stored.extend_from_slice(&compressed);
            return (id | SEC_FLAG_DEFLATED, stored);
        }
    }
    (id, body)
}

fn write_shard_inner(
    input: &ShardInput<'_>,
    compiler_edges: &[u8],
    external_content: bool,
) -> Result<Vec<u8>, &'static str> {
    if !compiler_edges.is_empty() {
        CompilerEdgeStore::decode(compiler_edges)?;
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
    let sections = std::thread::scope(|scope| {
        let t_terms = scope.spawn(|| terms_section(&canon_terms).map(|b| maybe_deflate_section(SEC_TERMS, b)));
        let t_fields = scope.spawn(|| {
            fields_section(input, &base_of, &old_to_new).map(|b| maybe_deflate_section(SEC_FIELDS, b))
        });
        let t_graph = scope.spawn(|| {
            graph_section(&input.graph, &base_of, order.len()).map(|b| maybe_deflate_section(SEC_GRAPH, b))
        });
        let t_trigrams = scope.spawn(|| trigrams_section(&order).map(|b| maybe_deflate_section(SEC_TRIGRAMS, b)));
        let paths = paths_section(&order);
        let records = doc_sections(&order, external_content);
        // Join every handle before propagating errors, including errors on the main thread.
        let [terms, fields, graph, trigrams] = [t_terms, t_fields, t_graph, t_trigrams]
            .map(|handle| handle.join().map_err(|_| "shard section thread panicked"));
        let (docs, symbols, content) = records?;
        Ok::<_, &'static str>([
            (SEC_PATHS, paths?),
            (SEC_DOCS, docs),
            (SEC_FALLBACK_SYMS, symbols),
            (SEC_CONTENT, content),
            terms??,
            fields??,
            graph??,
            trigrams??,
            (SEC_COMPILER_EDGES, compiler_edges.to_vec()),
        ])
    })?;

    let total: usize = sections.iter().map(|(_, body)| body.len() + SECTION_ALIGN).sum();
    let mut out = Vec::with_capacity(HEADER_LEN + total + DIGEST_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&(order.len() as u32).to_le_bytes());
    out.extend_from_slice(&(sections.len() as u32).to_le_bytes());
    out.resize(HEADER_LEN, 0);
    for (at, (id, body)) in sections.into_iter().enumerate() {
        out.resize(out.len().next_multiple_of(SECTION_ALIGN), 0);
        let entry = HEADER_FIXED_LEN + at * DIR_ENTRY_LEN;
        let offset = out.len() as u64;
        out.extend_from_slice(&body);
        let stored_len = body.len() as u64;
        out[entry..entry + 4].copy_from_slice(&id.to_le_bytes());
        out[entry + 4..entry + 12].copy_from_slice(&offset.to_le_bytes());
        out[entry + 12..entry + 20].copy_from_slice(&stored_len.to_le_bytes());
    }
    let digest = sha256_bytes(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

pub(super) fn to_u32(value: usize, what: &'static str) -> Result<u32, &'static str> {
    u32::try_from(value).map_err(|_| what)
}

/// Fallback for documents not prepared by the walk.
pub(super) fn doc_trigrams(doc: &ShardDocInput<'_>) -> Option<Box<[u32]>> {
    if doc.body_truncated {
        return None;
    }
    let text;
    let raw = if doc.content_deflated {
        text = super::super::compress::inflate_bytes_bounded(doc.content, doc.raw_len)?;
        text.as_bytes()
    } else {
        doc.content
    };
    extract_doc_trigrams(raw, doc.body_truncated)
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
    let postings = TRIGRAM_HEADER_LEN + entries.len() * ENTRY_LEN;
    let mut out = vec![0; postings];
    out[..4].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    out[4..8].copy_from_slice(&(unindexed.len() as u32).to_le_bytes());
    out[8..16].copy_from_slice(&(TRIGRAM_HEADER_LEN as u64).to_le_bytes());
    out[16..24].copy_from_slice(&(postings as u64).to_le_bytes());
    for (i, (key, docs)) in entries.into_iter().enumerate() {
        let meta = if let [doc] = docs.as_slice() {
            META_INLINE | (u64::from(*doc) << 32) | 1
        } else {
            let offset = out.len() - postings;
            if offset > MAX_ADDRESS {
                return Err("trigram postings past 31 bits");
            }
            let meta = ((offset as u64) << 32) | docs.len() as u64;
            let mut prev = 0;
            for doc in docs {
                push_varint(&mut out, doc - prev);
                prev = doc;
            }
            meta
        };
        let at = TRIGRAM_HEADER_LEN + i * ENTRY_LEN;
        out[at..at + 4].copy_from_slice(&key.to_le_bytes());
        out[at + 4..at + ENTRY_LEN].copy_from_slice(&meta.to_le_bytes());
    }
    let bits = out.len();
    out[24..32].copy_from_slice(&((bits - postings) as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(bits as u64).to_le_bytes());
    for word in unindexed {
        out.extend_from_slice(&word.to_le_bytes());
    }
    Ok(out)
}

/// `offsets: [u32; N + 1]` then the strings, back to back.
fn strings_section<'a>(strings: impl ExactSizeIterator<Item = &'a str>, prefix: &[u8]) -> Result<Vec<u8>, &'static str> {
    let count = strings.len();
    let mut offsets = Vec::with_capacity(prefix.len() + 4 * (count + 1));
    offsets.extend_from_slice(prefix);
    offsets.extend_from_slice(&0u32.to_le_bytes());
    let mut buf = Vec::new();
    for text in strings {
        buf.extend_from_slice(text.as_bytes());
        offsets.extend_from_slice(&to_u32(buf.len(), "string bytes past u32")?.to_le_bytes());
    }
    Ok([offsets, buf].concat())
}

fn paths_section(order: &[&ShardDocInput<'_>]) -> Result<Vec<u8>, &'static str> {
    strings_section(order.iter().map(|doc| doc.path), &[])
}

/// The bodies of [`SEC_DOCS`], [`SEC_FALLBACK_SYMS`] and [`SEC_CONTENT`].
type DocSections = (Vec<u8>, Vec<u8>, Vec<u8>);

/// [`SEC_DOCS`], [`SEC_FALLBACK_SYMS`] and [`SEC_CONTENT`], over the docs in base id order.
fn doc_sections(order: &[&ShardDocInput<'_>], external_content: bool) -> Result<DocSections, &'static str> {
    let mut docs = Vec::with_capacity(order.len() * DOC_RECORD_LEN);
    let mut custom_hashes = Vec::new();
    let mut records = Vec::new();
    let mut names = Vec::new();
    let mut sym_count = 0usize;
    let mut content = Vec::new();
    for doc in order {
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
        let (content_off, content_len) = if external_content && doc.sha256.is_some() {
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
        docs.extend_from_slice(&to_u32(sym_count, "too many symbols")?.to_le_bytes());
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
        sym_count += doc.fallback_symbols.len();
    }
    docs.extend_from_slice(&custom_hashes);
    let mut symbols = Vec::with_capacity(8 + records.len() + names.len());
    symbols.extend_from_slice(&to_u32(sym_count, "too many symbols")?.to_le_bytes());
    symbols.extend_from_slice(&to_u32(names.len(), "symbol names past u32")?.to_le_bytes());
    symbols.extend_from_slice(&records);
    symbols.extend_from_slice(&names);
    Ok((docs, symbols, content))
}

/// [`SEC_TERMS`]: the header, the offsets, the probe table, the terms.
pub(super) fn terms_section(terms: &[&str]) -> Result<Vec<u8>, &'static str> {
    let count = to_u32(terms.len(), "too many terms")?;
    let table_len = term_table_len(terms.len());
    let mut table = vec![0u32; table_len];
    for (id, term) in terms.iter().enumerate() {
        let mut slot = home_slot(TermInterner::fnv1a_hash(term), table_len);
        while table[slot] != 0 {
            if terms[table[slot] as usize - 1] == *term {
                return Err("duplicate term");
            }
            slot = (slot + 1) & (table_len - 1);
        }
        table[slot] = id as u32 + 1;
    }
    let buf_len: usize = terms.iter().map(|term| term.len()).sum();
    let mut header = Vec::with_capacity(12);
    header.extend_from_slice(&count.to_le_bytes());
    header.extend_from_slice(&to_u32(table_len, "term table past u32")?.to_le_bytes());
    header.extend_from_slice(&to_u32(buf_len, "term bytes past u32")?.to_le_bytes());
    let strings = strings_section(terms.iter().copied(), &header)?;
    let split = 12 + 4 * (terms.len() + 1);
    let mut out = Vec::with_capacity(strings.len() + 4 * table_len);
    out.extend_from_slice(&strings[..split]);
    for slot in table {
        out.extend_from_slice(&slot.to_le_bytes());
    }
    out.extend_from_slice(&strings[split..]);
    Ok(out)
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
        let mut entries = Vec::with_capacity(terms.len() * ENTRY_LEN);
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
            let meta = match pairs.as_slice() {
                [] => continue,
                [(doc, tf)] => META_INLINE | (u64::from(*doc) << 32) | u64::from(*tf),
                many => {
                    if postings.len() > MAX_ADDRESS {
                        return Err("postings past 31 bits");
                    }
                    let meta = ((postings.len() as u64) << 32) | many.len() as u64;
                    let mut prev = 0u32;
                    for (i, &(doc, tf)) in many.iter().enumerate() {
                        push_varint(&mut postings, if i == 0 { doc } else { doc - prev });
                        push_varint(&mut postings, tf);
                        prev = doc;
                    }
                    meta
                }
            };
            entries.extend_from_slice(&term.to_le_bytes());
            entries.extend_from_slice(&meta.to_le_bytes());
            entry_count += 1;
        }
        out.resize(out.len().next_multiple_of(SECTION_ALIGN), 0);
        let entries_off = out.len() as u64;
        out.extend_from_slice(&entries);
        let postings_off = out.len() as u64;
        out.extend_from_slice(&postings);
        let header = at * FIELD_HEADER_LEN;
        let mut head = Vec::with_capacity(FIELD_HEADER_LEN);
        head.extend_from_slice(&(field.total_tokens as u64).to_le_bytes());
        head.extend_from_slice(&to_u32(field.doc_count, "field doc count past u32")?.to_le_bytes());
        head.extend_from_slice(&entry_count.to_le_bytes());
        head.extend_from_slice(&entries_off.to_le_bytes());
        head.extend_from_slice(&postings_off.to_le_bytes());
        head.extend_from_slice(&(postings.len() as u64).to_le_bytes());
        out[header..header + FIELD_HEADER_LEN].copy_from_slice(&head);
    }
    Ok(out)
}
