//! [`ImmutableShard`]: a `TSHCS001` shard read in place from its shared bytes, every range, table and text checked
//! once on open so no later read can run off its section or hand out text that is no UTF-8.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

fn next_open_id() -> Option<u64> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut id = NEXT.load(Ordering::Relaxed);
    loop {
        match NEXT.compare_exchange_weak(id, id.checked_add(1)?, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(id),
            Err(current) => id = current,
        }
    }
}


use super::super::compiler_edges::CompilerEdgeStore;
use super::super::compress::inflate_bytes_bounded;
use super::super::doc_class::DocClass;
use super::super::ingest_guard::is_denied_secret_path;
use super::front::StringTable;
use super::postings::PostingCursor;
use super::scratch::TextSlots;
use super::super::symbols::SymbolDef;
use super::content_cache::ExternalContent;
use super::graph_read::{GraphView, ShardGraph};
use super::trigram::{ShardTrigrams, TrigramQuery};
use super::*;
use crate::shard_store::ShardBytes;

/// A `[u32; count + 1]` offset table at `offsets` over the string bytes at `buf`, both absolute.
#[derive(Clone, Copy, Debug, Default)]
struct Strings {
    count: usize,
    offsets: usize,
    buf: usize,
}

impl Strings {
    /// Checks a table of `count + 1` offsets at `offsets` over `buf_len` bytes at `buf`: starting at `0`, never
    /// falling, ending at `buf_len`, every one on a character boundary of valid UTF-8.
    fn open(bytes: &[u8], count: usize, offsets: usize, buf: usize, buf_len: usize) -> Option<Self> {
        let text = std::str::from_utf8(slice_at(bytes, buf, buf_len)?).ok()?;
        let mut prev = 0usize;
        for at in 0..=count {
            let off = u32_at(bytes, offsets.checked_add(at.checked_mul(4)?)?)? as usize;
            if (at == 0 && off != 0) || off < prev || !text.is_char_boundary(off) {
                return None;
            }
            prev = off;
        }
        (prev == buf_len).then_some(Self { count, offsets, buf })
    }

    fn get<'a>(&self, bytes: &'a [u8], at: usize) -> Option<&'a str> {
        if at >= self.count {
            return None;
        }
        let start = u32_at(bytes, self.offsets + at * 4)? as usize;
        let end = u32_at(bytes, self.offsets + at * 4 + 4)? as usize;
        std::str::from_utf8(slice_at(bytes, self.buf + start, end.checked_sub(start)?)?).ok()
    }
}

/// One field's header, its entries and postings absolute.
#[derive(Clone, Copy, Debug, Default)]
struct Field {
    total_tokens: u64,
    doc_count: u32,
    entry_count: usize,
    entries: usize,
    postings: usize,
    postings_len: usize,
}

type SectionRanges = [(usize, usize); SECTIONS.len()];

/// A shard opened over its bytes, every section's place checked and kept.
#[derive(Clone)]
pub struct ImmutableShard {
    pub(in crate::engine) open_id: u64,
    bytes: ShardBytes,
    doc_count: usize,
    paths: Strings,
    docs: usize,
    custom_hashes: std::ops::Range<usize>,
    caches: Arc<TextSlots>,
    sym_count: usize,
    sym_records: usize,
    sym_names: usize,
    sym_names_len: usize,
    content: usize,
    content_len: usize,
    has_external_content: bool,
    pub(crate) has_copies: bool,
    pub(crate) min_lengths: [usize; FIELD_COUNT],
    external: Option<Arc<ExternalContent>>,

    terms: StringTable,
    fields: [Field; FIELD_COUNT],
    graph: ShardGraph,
    trigrams: ShardTrigrams,
    mentions: mentions::Directory,
    compiler_edges: Arc<CompilerEdgeStore>,
}

/// One doc's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardDoc<'a> {
    pub(crate) sha256: Option<[u8; 32]>,
    pub(crate) sha256_ascii: Option<&'a str>,
    pub raw_len: usize,
    pub(crate) total_lines: usize,
    pub(crate) field_lens: [usize; FIELD_COUNT],
    pub(crate) is_test_file: bool,
    pub body_truncated: bool,
    pub(crate) class: DocClass,
    pub(crate) content_deflated: bool,
    pub(crate) content_external: bool,
    content_off: usize,
    content_len: usize,
    sym_start: usize,
    sym_count: usize,
}

impl<'a> ShardDoc<'a> {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    pub(crate) fn format_sha256(raw: [u8; 32]) -> String {
        let mut text = String::with_capacity(71);
        text.push_str("sha256:");
        for byte in raw {
            text.push(Self::HEX[(byte >> 4) as usize] as char);
            text.push(Self::HEX[(byte & 15) as usize] as char);
        }
        text
    }

    pub(crate) fn sha256_text(&self) -> Option<Cow<'a, str>> {
        match self.sha256 {
            Some(raw) => Some(Cow::Owned(Self::format_sha256(raw))),
            None => self.sha256_ascii.map(Cow::Borrowed),
        }
    }

    pub fn matches_sha256_text(&self, text: &str) -> bool {
        if self.sha256.is_none() {
            return self.sha256_ascii == Some(text);
        }
        text.strip_prefix("sha256:").is_some_and(|hex| self.matches_sha256_hex(hex))
    }

    /// The reopen census carries bare hex, whereas file stats include the prefix.
    pub(crate) fn matches_sha256_hex(&self, hex: &str) -> bool {
        let Some(raw) = &self.sha256 else {
            return self.sha256_ascii.and_then(|s| s.strip_prefix("sha256:")) == Some(hex);
        };
        let (pairs, _) = hex.as_bytes().as_chunks::<2>();
        hex.len() == 64 && raw.iter().zip(pairs).all(|(&b, &pair)| {
            pair == [Self::HEX[(b >> 4) as usize], Self::HEX[(b & 15) as usize]]
        })
    }
}

impl ImmutableShard {
    /// Byte length of the fixed shard header and section directory (`MAGIC` through all section entries).
    pub const HEADER_LEN: usize = HEADER_LEN;

    /// Byte length of the leading prefix (`0..max(paths_end, docs_end)`) needed to score overlap for a shard of
    /// total size `file_len` without reading search sections. Returns `None` if `header` fails magic,
    /// version, section count, alignment, non-overlap, or `file_len` bounds checks.
    pub fn prefix_len(header: &[u8], file_len: u64) -> Option<usize> {
        let body_len = usize::try_from(file_len.checked_sub(DIGEST_LEN as u64)?).ok()?;
        if body_len < HEADER_LEN {
            return None;
        }
        let (_, ranges) = Self::parse_header_directory(header, Some(body_len))?;
        let [paths, docs, ..] = ranges;
        Some((paths.0 + paths.1).max(docs.0 + docs.1))
    }

    /// Score overlap against `live_files` using only the shard header, [`SEC_PATHS`], and [`SEC_DOCS`] (no full
    /// SHA-256 verification, no decompression, and no trigram/graph parsing). Returns `Some((matched, tombstones))`
    /// when the prefix is structurally valid, has at least `min_files` docs, obeys `allow_external` and secret-path
    /// rules, and reaches `>= 70%` overlap.
    pub(crate) fn score_overlap_prefix(
        bytes: &[u8],
        live_files: &BTreeMap<String, Option<String>>,
        min_files: usize,
        allow_external: bool,
    ) -> Option<(usize, usize)> {
        let eligible_live = live_files.keys().filter(|p| !is_denied_secret_path(p)).count();
        Self::score_overlap_prefix_with_eligible(bytes, live_files, eligible_live, min_files, allow_external)
            .map(|(matched, tombstones, _)| (matched, tombstones))
    }

    /// Like [`Self::score_overlap_prefix`], taking precomputed `eligible_live` and also reporting whether `bytes`
    /// already covers the full shard through its trailing digest (so callers can avoid a second store read).
    pub(crate) fn score_overlap_prefix_with_eligible(
        bytes: &[u8],
        live_files: &BTreeMap<String, Option<String>>,
        eligible_live: usize,
        min_files: usize,
        allow_external: bool,
    ) -> Option<(usize, usize, bool)> {
        if eligible_live == 0 {
            return None;
        }
        let (doc_count, ranges) = Self::parse_header_directory(bytes, None)?;
        if doc_count < min_files {
            return None;
        }
        let [paths, docs, ..] = ranges;
        let paths_end = paths.0 + paths.1;
        let docs_end = docs.0 + docs.1;
        if paths_end > bytes.len() || docs_end > bytes.len() {
            return None;
        }
        let paths_buf = paths.0.checked_add(doc_count.checked_add(1)?.checked_mul(4)?)?;
        let paths = Strings::open(bytes, doc_count, paths.0, paths_buf, paths_end.checked_sub(paths_buf)?)?;
        let records_len = doc_count.checked_mul(DOC_RECORD_LEN)?;
        if records_len > docs.1 {
            return None;
        }
        let custom_hashes = docs.0 + records_len..docs_end;
        let denom = eligible_live.max(doc_count);
        let mut matched = 0usize;
        let mut tail_len = 0usize;
        let mut prev_path: Option<&str> = None;
        for id in 0..doc_count {
            let path = paths.get(bytes, id)?;
            if prev_path.is_some_and(|prev| prev >= path) || is_denied_secret_path(path) {
                return None;
            }
            prev_path = Some(path);
            let record = Self::parse_doc_record(bytes, docs.0, custom_hashes.clone(), id)?;
            if let Some(text) = record.sha256_ascii {
                if u32_at(bytes, docs.0 + id * DOC_RECORD_LEN).map(|off| off as usize) != Some(tail_len) {
                    return None;
                }
                tail_len += text.len();
            }
            if record.content_external && (!allow_external || record.content_off != 0 || record.content_len != 0) {
                return None;
            }
            if live_files
                .get(path)
                .and_then(Option::as_deref)
                .is_some_and(|hex| record.matches_sha256_hex(hex))
            {
                matched += 1;
            }
            let remaining = doc_count - 1 - id;
            if matched.saturating_add(remaining).saturating_mul(10) < denom.saturating_mul(7) {
                return None;
            }
        }
        if tail_len != custom_hashes.len() || matched.saturating_mul(10) < denom.saturating_mul(7) {
            return None;
        }
        let max_section_end = ranges.iter().map(|&(off, len)| off + len).max().unwrap_or(HEADER_LEN);
        let is_full = max_section_end.checked_add(DIGEST_LEN).is_some_and(|min_len| bytes.len() >= min_len);
        Some((matched, doc_count.saturating_sub(matched), is_full))
    }

    fn parse_header_directory(data: &[u8], max_end: Option<usize>) -> Option<(usize, SectionRanges)> {
        if data.len() < HEADER_LEN
            || data[..8] != *MAGIC
            || u32_at(data, 8)? != VERSION
            || u32_at(data, 16)? as usize != SECTIONS.len()
        {
            return None;
        }
        let doc_count = u32_at(data, 12)? as usize;
        if doc_count > MAX_ADDRESS {
            return None;
        }
        let mut ranges = [(0usize, 0usize); SECTIONS.len()];
        let mut seen = [false; SECTIONS.len()];
        for at in 0..SECTIONS.len() {
            let entry = HEADER_FIXED_LEN + at * DIR_ENTRY_LEN;
            let id = u32_at(data, entry)?;
            let slot = SECTIONS.iter().position(|&candidate| candidate == id)?;
            let (off, len) = (usize_at(data, entry + 4)?, usize_at(data, entry + 12)?);
            let end = off.checked_add(len)?;
            if seen[slot] || off < HEADER_LEN || off % SECTION_ALIGN != 0 || max_end.is_some_and(|limit| end > limit) {
                return None;
            }
            seen[slot] = true;
            ranges[slot] = (off, len);
        }
        let mut sorted = ranges;
        sorted.sort_unstable();
        if sorted.windows(2).any(|w| w[0].0 + w[0].1 > w[1].0) {
            return None;
        }
        Some((doc_count, ranges))
    }

    /// Always verify the seal and every trigram posting on a persisted shard.
    pub fn open(bytes: ShardBytes) -> Option<Self> {
        let data: &[u8] = AsRef::<[u8]>::as_ref(&*bytes);
        let body_len = data.len().checked_sub(DIGEST_LEN)?;
        let digest = &data[body_len..];
        if body_len < HEADER_LEN {
            return None;
        }
        let data = &data[..body_len];
        let (doc_count, ranges) = Self::parse_header_directory(data, Some(body_len))?;
        let [paths, docs, syms, content, terms, fields, graph, trigrams, edges, mentions] = ranges;
        let mentions = mentions::Directory::open(data, mentions, doc_count)?;
        let graph = ShardGraph::open(data, graph.0, graph.1, doc_count)?;
        if blocks::seal(data, [graph.payload(), mentions.frames.payload.clone()]) != digest { return None; }

        let paths_buf = paths.0.checked_add(doc_count.checked_add(1)?.checked_mul(4)?)?;
        let paths = Strings::open(data, doc_count, paths.0, paths_buf, (paths.0 + paths.1).checked_sub(paths_buf)?)?;
        let sym_count = u32_at(data, syms.0)? as usize;
        let sym_names_len = u32_at(data, syms.0 + 4)? as usize;
        let sym_records = syms.0 + 8;
        let sym_names = sym_records.checked_add(sym_count.checked_mul(SYM_RECORD_LEN)?)?;
        if syms.1 < 8 || sym_names.checked_add(sym_names_len)? != syms.0 + syms.1 {
            return None;
        }
        let terms = StringTable::open(data, terms.0, terms.1)?;
        let trigrams = ShardTrigrams::open(data, trigrams.0, trigrams.1, doc_count)?;
        let records_len = doc_count.checked_mul(DOC_RECORD_LEN)?;
        if records_len > docs.1 {
            return None;
        }
        let mut shard = Self {
            open_id: next_open_id()?,
            doc_count,
            paths,
            docs: docs.0,
            custom_hashes: docs.0 + records_len..docs.0 + docs.1,
            caches: Arc::default(),
            sym_count,
            sym_records,
            sym_names,
            sym_names_len,
            content: content.0,
            content_len: content.1,
            has_external_content: false,
            has_copies: false,
            min_lengths: [usize::MAX; FIELD_COUNT],
            external: None,
            terms,
            fields: Self::open_fields(data, fields, doc_count, terms.count())?,
            graph,
            trigrams,
            mentions,
            compiler_edges: Arc::new(CompilerEdgeStore::decode(slice_at(data, edges.0, edges.1)?).ok()?),
            bytes: bytes.clone(),
        };
        let mut tail_len = 0;
        (shard.check_symbols()
            && (1..doc_count as u32).all(|id| shard.path(id - 1) < shard.path(id))
            && (0..doc_count).all(|doc| shard.check_doc(doc, &mut tail_len))
            && tail_len == shard.custom_hashes.len())
        .then_some(shard)
    }

    /// Open newly written bytes with the same checks as a persisted shard.
    pub fn open_fresh(bytes: ShardBytes) -> Option<Self> {
        Self::open(bytes)
    }

    fn open_fields(data: &[u8], (start, len): (usize, usize), docs: usize, terms: usize) -> Option<[Field; FIELD_COUNT]> {
        let end = start + len;
        let mut fields = [Field::default(); FIELD_COUNT];
        if len < FIELD_HEADER_LEN * FIELD_COUNT {
            return None;
        }
        let mut next = start + FIELD_HEADER_LEN * FIELD_COUNT;
        for (at, field) in fields.iter_mut().enumerate() {
            let head = start + at * FIELD_HEADER_LEN;
            let entry_count = u32_at(data, head + 12)? as usize;
            let entries = start.checked_add(usize_at(data, head + 16)?)?;
            let postings = start.checked_add(usize_at(data, head + 24)?)?;
            let postings_len = usize_at(data, head + 32)?;
            if entries != next.next_multiple_of(SECTION_ALIGN) || entries > postings {
                return None;
            }
            next = postings.checked_add(postings_len)?;
            if next > end {
                return None;
            }
            field_dir::validate(&data[entries..postings], entry_count, &data[postings..next], docs, terms)?;
            let doc_count = u32_at(data, head + 8)?;
            if doc_count as usize > docs {
                return None;
            }
            *field = Field { total_tokens: u64_at(data, head)?, doc_count, entry_count, entries, postings, postings_len };
        }
        (next == end).then_some(fields)
    }

    fn data(&self) -> &[u8] {
        AsRef::<[u8]>::as_ref(&*self.bytes)
    }

    pub(crate) fn compiler_edges(&self) -> &CompilerEdgeStore {
        &self.compiler_edges
    }

    pub(crate) fn trigram_df(&self, trigram: u32) -> u32 {
        self.trigrams.df(self.data(), trigram)
    }

    /// Sorted base ids to search, including docs without a complete trigram index.
    pub(crate) fn trigram_candidates(&self, query: &TrigramQuery) -> Option<Vec<u32>> {
        self.trigrams.candidates(self.data(), self.doc_count, query)
    }

    pub(crate) fn trigram_entry_count(&self) -> usize {
        self.trigrams.entry_count
    }

    pub fn trigram_section_len(&self) -> usize {
        self.trigrams.len
    }

    pub(crate) fn trigram_unindexed_count(&self) -> usize {
        self.trigrams.unindexed_count
    }

    /// All search sections are ranges into the same shared mapping.
    pub(crate) fn mapping_identity(&self) -> (usize, usize) {
        (self.data().as_ptr() as usize, self.data().len())
    }

    /// Whether this opened shard is backed by the exact same `ShardBytes` allocation.
    pub fn backs_bytes(&self, bytes: &ShardBytes) -> bool {
        Arc::ptr_eq(&self.bytes, bytes)
    }

    #[cfg(test)]
    pub(crate) fn shares_buffers_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.bytes, &other.bytes)
            && Arc::ptr_eq(&self.compiler_edges, &other.compiler_edges)
            && Arc::ptr_eq(&self.caches, &other.caches)
    }

    /// Release decoded graph and mention frames across all clones on idle.
    /// Readers already borrowing a frame keep it alive until they finish.
    pub fn clear_decoded_caches(&self) {
        self.caches.clear_block_caches();
    }

    /// Bytes in lazily populated per-shard caches, excluding shared backing.
    pub fn owned_bytes(&self) -> usize {
        self.caches.heap_bytes() + self.external_cache_bytes()
    }

    #[cfg(test)]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.owned_bytes()
    }

    /// Every symbol record's name in range and on character boundaries, its kind known, its flag a bool.
    fn check_symbols(&self) -> bool {
        let data = self.data();
        let Some(names) = slice_at(data, self.sym_names, self.sym_names_len).and_then(|b| std::str::from_utf8(b).ok()) else {
            return false;
        };
        (0..self.sym_count).all(|at| {
            let Some(record) = slice_at(data, self.sym_records + at * SYM_RECORD_LEN, SYM_RECORD_LEN) else {
                return false;
            };
            let (off, len) = (u32_at(record, 0).unwrap_or(0) as usize, u32_at(record, 4).unwrap_or(0) as usize);
            let lines_fit = [12, 20].iter().all(|&at| usize_at(record, at).is_some());
            names.get(off..off.saturating_add(len)).is_some()
                && kind_from_code(record[8]).is_some()
                && record[9] <= 1
                && record[10..12] == [0, 0]
                && lines_fit
        })
    }

    /// The doc's record: known flags, its content inside [`SEC_CONTENT`] (UTF-8 where raw), its symbols in range,
    /// its custom hash text packed in record order, without gaps or overlaps.
    fn check_doc(&mut self, doc: usize, tail_len: &mut usize) -> bool {
        let Some(record) = self.doc(doc as u32) else {
            return false;
        };
        if let Some(text) = record.sha256_ascii {
            if u32_at(self.data(), self.docs + doc * DOC_RECORD_LEN).map(|off| off as usize) != Some(*tail_len) {
                return false;
            }
            *tail_len += text.len();
        }
        let copy = !record.class.is_handwritten();
        let lengths = record.field_lens;
        if record.sym_start.checked_add(record.sym_count).is_none_or(|end| end > self.sym_count) {
            return false;
        }
        if record.content_external {
            if record.content_off != 0 || record.content_len != 0 {
                return false;
            }
            self.min_lengths = std::array::from_fn(|i| self.min_lengths[i].min(lengths[i]));
            self.has_copies |= copy;
            self.has_external_content = true;
            return true;
        }
        let content = self.content.checked_add(record.content_off)
            .and_then(|off| slice_at(self.data(), off, record.content_len))
            .filter(|_| record.content_off.saturating_add(record.content_len) <= self.content_len);
        let valid = match content {
            None => false,
            Some(_) if record.content_deflated => true,
            Some(raw) => record.raw_len == raw.len() && std::str::from_utf8(raw).is_ok(),
        };
        self.min_lengths = std::array::from_fn(|i| self.min_lengths[i].min(lengths[i]));
        self.has_copies |= copy;
        valid
    }

    pub(crate) fn has_external_content(&self) -> bool {
        self.has_external_content
    }

    pub(crate) fn with_external_content(mut self, external: Option<Arc<ExternalContent>>) -> Self {
        self.external = external;
        self
    }

    pub(crate) fn external_cache_bytes(&self) -> usize {
        self.external.as_ref().map_or(0, |e| e.heap_bytes())
    }

    /// How many docs the shard holds; their base ids are `0..doc_count`, in path order.
    pub(crate) fn doc_count(&self) -> u32 {
        self.doc_count as u32
    }

    /// The path of base doc `doc`.
    pub(crate) fn path(&self, doc: u32) -> Option<&str> {
        self.paths.get(self.data(), doc as usize)
    }

    /// The base id of `path`, by binary search over the sorted paths.
    pub fn doc_id_by_path(&self, path: &str) -> Option<u32> {
        let (mut lo, mut hi) = (0usize, self.doc_count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.path(mid as u32)?.cmp(path) {
                std::cmp::Ordering::Equal => return Some(mid as u32),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// Base doc `doc`'s record; `None` for a malformed one, which open refuses.
    pub fn doc(&self, doc: u32) -> Option<ShardDoc<'_>> {
        if doc as usize >= self.doc_count {
            return None;
        }
        Self::parse_doc_record(self.data(), self.docs, self.custom_hashes.clone(), doc as usize)
    }

    fn parse_doc_record(
        data: &[u8],
        docs: usize,
        custom_hashes: std::ops::Range<usize>,
        doc: usize,
    ) -> Option<ShardDoc<'_>> {
        let record = slice_at(data, docs + doc * DOC_RECORD_LEN, DOC_RECORD_LEN)?;
        let mut at = 32;
        let mut next = |width: usize| {
            let value = if width == 8 { usize_at(record, at) } else { u32_at(record, at).map(|v| v as usize) };
            at += width;
            value
        };
        let (content_off, content_len, raw_len, total_lines) = (next(8)?, next(4)?, next(4)?, next(4)?);
        let field_lens = [next(4)?, next(4)?, next(4)?, next(4)?, next(4)?];
        let (sym_start, sym_count, flags) = (next(4)?, next(4)?, next(4)? as u32);
        let has_ascii = flags & FLAG_HAS_SHA256_ASCII != 0;
        let raw: [u8; 32] = record[..32].try_into().ok()?;
        let has_raw = flags & FLAG_HAS_SHA256 != 0;
        let content_external = flags & FLAG_CONTENT_EXTERNAL != 0;
        let content_deflated = flags & FLAG_CONTENT_DEFLATED != 0;
        if content_external && (content_deflated || !has_raw) {
            return None;
        }
        if flags & !KNOWN_FLAGS != 0 || (has_raw && has_ascii) {
            return None;
        }
        let sha256_ascii = if has_ascii {
            let off = u32_at(record, 0)? as usize;
            let len = u32_at(record, 4)? as usize;
            if len > MAX_CUSTOM_HASH_LEN || raw[8..] != [0; 24] {
                return None;
            }
            let text = slice_at(&data[custom_hashes], off, len)?;
            if text.contains(&0) {
                return None;
            }
            Some(std::str::from_utf8(text).ok()?)
        } else {
            if !has_raw && raw != [0; 32] {
                return None;
            }
            None
        };
        Some(ShardDoc {
            sha256: has_raw.then_some(raw),
            sha256_ascii,
            raw_len,
            total_lines,
            field_lens,
            is_test_file: flags & FLAG_IS_TEST_FILE != 0,
            body_truncated: flags & FLAG_BODY_TRUNCATED != 0,
            class: DocClass { generated: flags & FLAG_IS_GENERATED != 0, fixture: flags & FLAG_IS_FIXTURE != 0, ..DocClass::default() },
            content_deflated,
            content_external,
            content_off,
            content_len,
            sym_start,
            sym_count,
        })
    }

    /// Only callers that require a stable reference pay for a cache. Digest comparisons never do.
    pub fn sha256_text_borrowed(&self, id: u32) -> Option<&str> {
        let record = self.doc(id)?;
        let Some(raw) = record.sha256 else { return record.sha256_ascii };
        Some(self.caches.get_or_init(id, || ShardDoc::format_sha256(raw)))
    }

    #[cfg(test)]
    pub(crate) fn hash_cache_bytes(&self) -> usize {
        self.caches.text_bytes()
    }

    /// Base doc `doc`'s text: borrowed from the shard where it is raw, inflated where it is deflated.
    pub(crate) fn content(&self, doc: u32) -> Option<Cow<'_, str>> {
        let record = self.doc(doc)?;
        if record.content_external {
            return self.external.as_ref()?.get(self, doc).map(|text| Cow::Owned((*text).to_owned()));
        }
        let bytes = slice_at(self.data(), self.content + record.content_off, record.content_len)?;
        if record.content_deflated {
            inflate_bytes_bounded(bytes, record.raw_len).map(Cow::Owned)
        } else {
            std::str::from_utf8(bytes).ok().map(Cow::Borrowed)
        }
    }

    pub(crate) fn uncached_content(&self, id: u32) -> Option<Cow<'_, str>> {
        let record = self.doc(id)?;
        if !record.content_external { return self.content(id); }
        self.external.as_ref()?.read_direct(self.path(id)?, &record.sha256?).map(Cow::Owned)
    }

    pub(crate) fn content_arc(&self, doc: u32) -> Option<Arc<str>> {
        if self.doc(doc)?.content_external {
            return self.external.as_ref()?.get(self, doc);
        }
        self.content(doc).map(|text| Arc::from(text.as_ref()))
    }

    /// Base doc `doc`'s fallback symbols, and whether each is test code.
    pub(crate) fn fallback_symbols(&self, doc: u32) -> Option<(Vec<SymbolDef>, Vec<bool>)> {
        let record = self.doc(doc)?;
        let data = self.data();
        let names = std::str::from_utf8(slice_at(data, self.sym_names, self.sym_names_len)?).ok()?;
        let mut symbols = Vec::with_capacity(record.sym_count);
        let mut tests = Vec::with_capacity(record.sym_count);
        for at in record.sym_start..record.sym_start.checked_add(record.sym_count)? {
            let sym = slice_at(data, self.sym_records + at * SYM_RECORD_LEN, SYM_RECORD_LEN)?;
            let off = u32_at(sym, 0)? as usize;
            symbols.push(SymbolDef {
                name: names.get(off..off.checked_add(u32_at(sym, 4)? as usize)?)?.to_owned(),
                kind: kind_from_code(sym[8])?,
                start_line: usize_at(sym, 12)?,
                end_line: usize_at(sym, 20)?,
            });
            tests.push(sym[9] == 1);
        }
        Some((symbols, tests))
    }

    /// How many terms the shard holds; their ids are `0..term_count`.
    pub(crate) fn term_count(&self) -> u32 {
        self.terms.count() as u32
    }

    /// The term with id `id`.
    pub(crate) fn term(&self, id: u32) -> Option<Cow<'_, str>> {
        self.terms.get(self.data(), id)
    }

    /// The id of `term`, by restart search and one block scan.
    pub(crate) fn lookup_term(&self, term: &str) -> Option<u32> {
        self.terms.lookup(self.data(), term)
    }

    /// One-based graph IDs followed by the sorted mention-only names.
    pub(crate) fn mention_name(&self, id: u32) -> Option<Cow<'_, str>> {
        let key = id.checked_sub(1)?;
        if key < self.graph.pool.count() as u32 {
            self.graph.pool.get(self.data(), key)
        } else {
            self.mentions.names.get(self.data(), key - self.graph.pool.count() as u32)
        }
    }

    pub(crate) fn mention_id(&self, name: &str) -> Option<u32> {
        if let Some(key) = self.graph.pool.lookup(self.data(), name) {
            return key.checked_add(1);
        }
        self.mentions.names.lookup(self.data(), name)?
            .checked_add(self.graph.pool.count() as u32)?.checked_add(1)
    }

    pub(crate) fn mention_bloom_may_contain(&self, id: u32, ids: &[u32]) -> Option<bool> {
        self.mentions.may_contain(self.data(), id, ids)
    }

    pub(in crate::engine) fn mentions_cached<'a>(&self, id: u32, cache: &'a mut mentions::Cache) -> Option<&'a [u8]> {
        let doc = self.doc(id)?;
        let bytes = self.mentions.get(self.data(), id, self.open_id, &self.caches.mentions, cache)?;
        super::super::caller_check::facts::valid(
            bytes, doc.raw_len, doc.total_lines, self.mentions.names.count() + self.graph.pool.count(),
        ).then_some(bytes)
    }

    #[cfg(test)]
    pub(crate) fn mentions(&self, id: u32) -> Option<Vec<u8>> {
        self.mentions_cached(id, &mut Default::default()).map(<[u8]>::to_vec)
    }

    pub(crate) fn graph<'a>(&'a self, names: &'a TextSlots) -> GraphView<'a> {
        self.graph.view(self.data(), names, &self.caches, self.open_id)
    }

    /// Field `field`'s total tokens and the docs with any token in it.
    pub(crate) fn field_stats(&self, field: usize) -> Option<(u64, u32)> {
        self.fields.get(field).map(|f| (f.total_tokens, f.doc_count))
    }

    /// The `meta` of `term` in `field`, by binary search over its entries.
    fn meta(&self, field: usize, term: u32) -> Option<u64> {
        let f = self.fields.get(field)?;
        field_dir::lookup(&self.data()[f.entries..f.postings], f.entry_count, term)
    }

    /// How many docs hold `term` in `field`.
    pub(crate) fn doc_freq(&self, field: usize, term: u32) -> Option<u32> {
        let meta = self.meta(field, term)?;
        Some(if meta & META_INLINE != 0 { 1 } else { (meta & META_DF_MASK) as u32 })
    }

    /// Stream a validated posting without copying or materializing its pairs.
    pub(crate) fn postings(&self, field: usize, term: u32) -> Option<PostingCursor<'_>> {
        let meta = self.meta(field, term)?;
        let f = self.fields[field];
        Some(PostingCursor::new(slice_at(self.data(), f.postings, f.postings_len)?, meta, self.doc_count))
    }
}
