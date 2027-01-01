//! [`ImmutableShard`]: a `TSHCS001` shard read in place from its shared bytes, every range, table and text checked
//! once on open so no later read can run off its section or hand out text that is no UTF-8.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use crate::sha256::sha256_bytes;

use super::super::compiler_edges::CompilerEdgeStore;
use super::super::compress::inflate_bytes_bounded;
use super::super::doc_class::DocClass;
use super::super::ingest_guard::is_denied_secret_path;
use super::super::intern::TermInterner;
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

/// A `count, table_len, buf_len` header, `offsets: [u32; count + 1]`, an FNV-1a linear-probe table of `id + 1`
/// (`0` empty) and the UTF-8 strings: [`SEC_TERMS`], and the symbol pool of [`SEC_GRAPH`].
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct StringTable {
    strings: Strings,
    table: usize,
    table_len: usize,
}

impl StringTable {
    /// The table filling exactly `len` bytes at `start`, its offsets, strings and every slot checked, and every
    /// string found where it lies.
    pub(super) fn open(data: &[u8], start: usize, len: usize) -> Option<Self> {
        if len < 12 {
            return None;
        }
        let (count, table_len, buf_len) = (u32_at(data, start)? as usize, u32_at(data, start + 4)? as usize, u32_at(data, start + 8)? as usize);
        let offsets = start + 12;
        let table = offsets.checked_add(count.checked_add(1)?.checked_mul(4)?)?;
        let buf = table.checked_add(table_len.checked_mul(4)?)?;
        if !table_len.is_power_of_two() || count >= table_len || buf.checked_add(buf_len)? != start.checked_add(len)? {
            return None;
        }
        let out = Self { strings: Strings::open(data, count, offsets, buf, buf_len)?, table, table_len };
        let (mut filled, mut fits) = (0usize, true);
        for slot in (0..table_len).filter_map(|at| u32_at(data, table + at * 4)) {
            filled += usize::from(slot != 0);
            fits &= slot as usize <= count;
        }
        let found = (0..count).all(|id| out.get(data, id as u32).and_then(|s| out.lookup(data, s)) == Some(id as u32));
        (fits && filled == count && found).then_some(out)
    }

    /// How many strings it holds; their ids are `0..count`.
    pub(super) fn count(&self) -> usize {
        self.strings.count
    }

    /// The string with id `id`.
    pub(super) fn get<'a>(&self, data: &'a [u8], id: u32) -> Option<&'a str> {
        self.strings.get(data, id as usize)
    }

    /// The id of `text`, by one FNV-1a probe of the table.
    pub(super) fn lookup(&self, data: &[u8], text: &str) -> Option<u32> {
        let mut slot = home_slot(TermInterner::fnv1a_hash(text), self.table_len);
        for _ in 0..self.table_len {
            let id = u32_at(data, self.table + slot * 4)?.checked_sub(1)?;
            if self.get(data, id)? == text {
                return Some(id);
            }
            slot = (slot + 1) & (self.table_len - 1);
        }
        None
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

type HashTexts = OnceLock<Box<[OnceLock<Box<str>>]>>;
type SectionRanges = [(usize, usize, bool); SECTIONS.len()];

/// The searchable sections always use section-relative offsets, whether mapped or inflated.
#[derive(Clone)]
enum SectionBuf {
    Mapped { off: usize, len: usize },
    Owned(Arc<[u8]>),
}

impl SectionBuf {
    fn open(data: &[u8], (off, len, deflated): (usize, usize, bool)) -> Option<Self> {
        if !deflated {
            return Some(Self::Mapped { off, len });
        }
        let section = slice_at(data, off, len)?;
        let raw_len = usize_at(section, 0)?;
        if !(1..=MAX_SECTION_RAW_BYTES).contains(&raw_len) {
            return None;
        }
        let out = miniz_oxide::inflate::decompress_to_vec_with_limit(&section[8..], raw_len).ok()?;
        (out.len() == raw_len).then(|| Self::Owned(Arc::from(out)))
    }

    fn as_slice<'a>(&'a self, data: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Mapped { off, len } => &data[*off..*off + *len],
            Self::Owned(bytes) => bytes,
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Mapped { len, .. } => *len,
            Self::Owned(bytes) => bytes.len(),
        }
    }

    /// Retained inflated bytes; a mapped section borrows the shard's own bytes and adds none.
    fn owned_bytes(&self) -> usize {
        match self {
            Self::Mapped { .. } => 0,
            Self::Owned(bytes) => bytes.len(),
        }
    }

    /// Stable allocation address when this section owns an `Arc` buffer, `None` when mapped.
    fn identity_ptr(&self) -> Option<usize> {
        match self {
            Self::Mapped { .. } => None,
            Self::Owned(bytes) => Some(Arc::as_ptr(bytes).cast::<u8>() as usize),
        }
    }
}

/// A deflated section verified at open time whose temporary inflated buffer is dropped immediately,
/// retaining zero extra heap bytes until the first read materializes and shares it across clones.
#[derive(Clone)]
enum LazySectionBuf {
    Mapped { off: usize, len: usize },
    Deflated {
        off: usize,
        len: usize,
        raw_len: usize,
        inflated: Arc<OnceLock<Option<Arc<[u8]>>>>,
    },
}

impl LazySectionBuf {
    fn open_and_validate<T>(
        data: &[u8],
        (off, len, deflated): (usize, usize, bool),
        validate: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Option<(Self, T)> {
        if !deflated {
            let parsed = validate(slice_at(data, off, len)?)?;
            return Some((Self::Mapped { off, len }, parsed));
        }
        let section = slice_at(data, off, len)?;
        let raw_len = usize_at(section, 0)?;
        if !(1..=MAX_SECTION_RAW_BYTES).contains(&raw_len) {
            return None;
        }
        let out = miniz_oxide::inflate::decompress_to_vec_with_limit(&section[8..], raw_len).ok()?;
        if out.len() != raw_len {
            return None;
        }
        let parsed = validate(&out)?;
        // Drop `out` right after open-time validation so the shard retains 0 inflated bytes until first read.
        Some((
            Self::Deflated { off, len, raw_len, inflated: Arc::new(OnceLock::new()) },
            parsed,
        ))
    }

    fn as_slice<'a>(&'a self, data: &'a [u8]) -> Option<&'a [u8]> {
        match self {
            Self::Mapped { off, len } => slice_at(data, *off, *len),
            Self::Deflated { off, len, raw_len, inflated } => inflated
                .get_or_init(|| {
                    let section = slice_at(data, *off, *len)?;
                    let out = miniz_oxide::inflate::decompress_to_vec_with_limit(
                        section.get(8..)?,
                        *raw_len,
                    )
                    .ok()?;
                    (out.len() == *raw_len).then(|| Arc::from(out))
                })
                .as_deref(),
        }
    }

    /// Retained inflated bytes; `0` until a deflated section is materialized by a read.
    fn owned_bytes(&self) -> usize {
        match self {
            Self::Mapped { .. } => 0,
            Self::Deflated { inflated, .. } => {
                inflated.get().and_then(Option::as_deref).map_or(0, <[u8]>::len)
            }
        }
    }

    /// Stable shared `OnceLock` address when deflated (constant across clones and before/after
    /// lazy materialization), `None` when mapped.
    fn identity_ptr(&self) -> Option<usize> {
        match self {
            Self::Mapped { .. } => None,
            Self::Deflated { inflated, .. } => Some(Arc::as_ptr(inflated) as usize),
        }
    }
}

/// A shard opened over its bytes, every section's place checked and kept.
#[derive(Clone)]
pub struct ImmutableShard {
    bytes: ShardBytes,
    doc_count: usize,
    paths: Strings,
    docs: usize,
    custom_hashes: std::ops::Range<usize>,
    hash_texts: Arc<HashTexts>,
    sym_count: usize,
    sym_records: usize,
    sym_names: usize,
    sym_names_len: usize,
    content: usize,
    content_len: usize,
    has_external_content: bool,
    external: Option<Arc<ExternalContent>>,
    terms_buf: SectionBuf,
    fields_buf: SectionBuf,
    graph_buf: SectionBuf,
    trigrams_buf: LazySectionBuf,
    terms: StringTable,
    fields: [Field; FIELD_COUNT],
    graph: ShardGraph,
    trigrams: ShardTrigrams,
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
    /// total size `file_len` without reading or inflating search sections. Returns `None` if `header` fails magic,
    /// version, section count, alignment, deflate, non-overlap, or `file_len` bounds checks.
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
        let max_section_end = ranges.iter().map(|&(off, len, _)| off + len).max().unwrap_or(HEADER_LEN);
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
        let mut ranges = [(0usize, 0usize, false); SECTIONS.len()];
        let mut seen = [false; SECTIONS.len()];
        for at in 0..SECTIONS.len() {
            let entry = HEADER_FIXED_LEN + at * DIR_ENTRY_LEN;
            let entry_id = u32_at(data, entry)?;
            let raw_id = entry_id & !SEC_FLAG_DEFLATED;
            let is_deflated = entry_id & SEC_FLAG_DEFLATED != 0;
            if is_deflated && !can_deflate(raw_id) {
                return None;
            }
            let slot = SECTIONS.iter().position(|&id| id == raw_id)?;
            let (off, len) = (usize_at(data, entry + 4)?, usize_at(data, entry + 12)?);
            let end = off.checked_add(len)?;
            if seen[slot] || off < HEADER_LEN || off % SECTION_ALIGN != 0 || max_end.is_some_and(|limit| end > limit) {
                return None;
            }
            seen[slot] = true;
            ranges[slot] = (off, len, is_deflated);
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
        if body_len < HEADER_LEN || sha256_bytes(&data[..body_len])[..] != data[body_len..] {
            return None;
        }
        Self::open_sections(bytes, ShardTrigrams::open)
    }

    /// Only for bytes just produced by our writer, never for a cache or disk lookup.
    pub fn open_fresh(bytes: ShardBytes) -> Option<Self> {
        Self::open_sections(bytes, ShardTrigrams::open_trusted)
    }

    fn open_sections(
        bytes: ShardBytes,
        open_trigrams: fn(&[u8], usize, usize, usize) -> Option<ShardTrigrams>,
    ) -> Option<Self> {
        let data: &[u8] = AsRef::<[u8]>::as_ref(&*bytes);
        let body_len = data.len().checked_sub(DIGEST_LEN)?;
        if body_len < HEADER_LEN {
            return None;
        }
        let data = &data[..body_len];
        let (doc_count, ranges) = Self::parse_header_directory(data, Some(body_len))?;
        let [paths, docs, syms, content, terms, fields, graph, trigrams, edges] = ranges;

        let paths_buf = paths.0.checked_add(doc_count.checked_add(1)?.checked_mul(4)?)?;
        let paths = Strings::open(data, doc_count, paths.0, paths_buf, (paths.0 + paths.1).checked_sub(paths_buf)?)?;
        let sym_count = u32_at(data, syms.0)? as usize;
        let sym_names_len = u32_at(data, syms.0 + 4)? as usize;
        let sym_records = syms.0 + 8;
        let sym_names = sym_records.checked_add(sym_count.checked_mul(SYM_RECORD_LEN)?)?;
        if syms.1 < 8 || sym_names.checked_add(sym_names_len)? != syms.0 + syms.1 {
            return None;
        }
        let terms_buf = SectionBuf::open(data, terms)?;
        let terms = StringTable::open(terms_buf.as_slice(data), 0, terms_buf.len())?;
        let fields_buf = SectionBuf::open(data, fields)?;
        let graph_buf = SectionBuf::open(data, graph)?;
        let (trigrams_buf, trigrams) = LazySectionBuf::open_and_validate(data, trigrams, |slice| {
            open_trigrams(slice, 0, slice.len(), doc_count)
        })?;
        let records_len = doc_count.checked_mul(DOC_RECORD_LEN)?;
        if records_len > docs.1 {
            return None;
        }
        let mut shard = Self {
            doc_count,
            paths,
            docs: docs.0,
            custom_hashes: docs.0 + records_len..docs.0 + docs.1,
            hash_texts: Arc::default(),
            sym_count,
            sym_records,
            sym_names,
            sym_names_len,
            content: content.0,
            content_len: content.1,
            has_external_content: false,
            external: None,
            terms,
            fields: Self::open_fields(fields_buf.as_slice(data), (0, fields_buf.len()), doc_count, terms.count())?,
            graph: ShardGraph::open(graph_buf.as_slice(data), 0, graph_buf.len(), doc_count)?,
            trigrams,
            terms_buf,
            fields_buf,
            graph_buf,
            trigrams_buf,
            compiler_edges: Arc::new(CompilerEdgeStore::decode(slice_at(data, edges.0, edges.1)?).ok()?),
            bytes: bytes.clone(),
        };
        let mut tail_len = 0;
        (shard.check_symbols()
            && (0..doc_count).all(|doc| shard.check_doc(doc, &mut tail_len))
            && tail_len == shard.custom_hashes.len())
        .then_some(shard)
    }

    /// Each field's header, its entries ascending by a term the shard holds, and each `meta` in range.
    fn open_fields(data: &[u8], (start, len): (usize, usize), docs: usize, terms: usize) -> Option<[Field; FIELD_COUNT]> {
        let end = start + len;
        let mut fields = [Field::default(); FIELD_COUNT];
        if len < FIELD_HEADER_LEN * FIELD_COUNT {
            return None;
        }
        for (at, field) in fields.iter_mut().enumerate() {
            let head = start + at * FIELD_HEADER_LEN;
            let entry_count = u32_at(data, head + 12)? as usize;
            let entries = start.checked_add(usize_at(data, head + 16)?)?;
            let postings = start.checked_add(usize_at(data, head + 24)?)?;
            let postings_len = usize_at(data, head + 32)?;
            let entries_end = entries.checked_add(entry_count.checked_mul(ENTRY_LEN)?)?;
            let floor = start + FIELD_HEADER_LEN * FIELD_COUNT;
            if entries < floor || postings < floor || entries_end > end || postings.checked_add(postings_len)? > end {
                return None;
            }
            let mut prev: Option<u32> = None;
            for entry in 0..entry_count {
                let term = u32_at(data, entries + entry * ENTRY_LEN)?;
                let meta = u64_at(data, entries + entry * ENTRY_LEN + 4)?;
                let high = ((meta >> 32) & META_HIGH_MASK) as usize;
                let low = (meta & 0xFFFF_FFFF) as usize;
                let in_range = if meta & META_INLINE != 0 { high < docs } else { high < postings_len && (2..=docs).contains(&low) };
                if term as usize >= terms || prev.is_some_and(|prev| prev >= term) || !in_range {
                    return None;
                }
                prev = Some(term);
            }
            *field = Field { total_tokens: u64_at(data, head)?, doc_count: u32_at(data, head + 8)?, entry_count, entries, postings, postings_len };
        }
        Some(fields)
    }

    fn data(&self) -> &[u8] {
        AsRef::<[u8]>::as_ref(&*self.bytes)
    }

    pub(crate) fn compiler_edges(&self) -> &CompilerEdgeStore {
        &self.compiler_edges
    }

    pub(crate) fn trigram_df(&self, trigram: u32) -> u32 {
        let Some(bytes) = self.trigrams_buf.as_slice(self.data()) else {
            return 0;
        };
        self.trigrams.df(bytes, trigram)
    }

    /// Sorted base ids to search, including docs without a complete trigram index.
    pub(crate) fn trigram_candidates(&self, query: &TrigramQuery) -> Option<Vec<u32>> {
        let bytes = self.trigrams_buf.as_slice(self.data())?;
        self.trigrams.candidates(bytes, self.doc_count, query)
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

    /// Identity key and total byte count (raw shard bytes plus owned inflated sections).
    ///
    /// Clones of the same opened shard share every `Arc`-backed section buffer and produce the
    /// same identity so budget trackers count them once; independent opens of compressed bytes
    /// allocate distinct section buffers and produce distinct identities so duplicated inflation
    /// is never hidden behind the raw `ShardBytes` pointer.
    pub(crate) fn mapping_identity(&self) -> (usize, usize) {
        let data = self.data();
        let owned = self
            .terms_buf
            .owned_bytes()
            .saturating_add(self.fields_buf.owned_bytes())
            .saturating_add(self.graph_buf.owned_bytes())
            .saturating_add(self.trigrams_buf.owned_bytes());
        let ptrs = [
            self.terms_buf.identity_ptr(),
            self.fields_buf.identity_ptr(),
            self.graph_buf.identity_ptr(),
            self.trigrams_buf.identity_ptr(),
        ];
        let id = if ptrs.iter().all(Option::is_none) {
            data.as_ptr() as usize
        } else {
            let mut h = 0xcbf2_9ce4_8422_2325_u64;
            let mut mix = |v: usize| {
                for b in (v as u64).to_le_bytes() {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
            };
            mix(data.as_ptr() as usize);
            for p in ptrs {
                mix(p.unwrap_or(0));
            }
            h as usize
        };
        (id, data.len().saturating_add(owned))
    }

    /// Whether this opened shard is backed by the exact same `ShardBytes` allocation.
    pub fn backs_bytes(&self, bytes: &ShardBytes) -> bool {
        Arc::ptr_eq(&self.bytes, bytes)
    }

    #[cfg(test)]
    pub(crate) fn shares_buffers_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.hash_texts, &other.hash_texts)
            && Arc::ptr_eq(&self.compiler_edges, &other.compiler_edges)
            && self.terms_buf.identity_ptr() == other.terms_buf.identity_ptr()
            && self.fields_buf.identity_ptr() == other.fields_buf.identity_ptr()
            && self.graph_buf.identity_ptr() == other.graph_buf.identity_ptr()
            && self.trigrams_buf.identity_ptr() == other.trigrams_buf.identity_ptr()
    }

    /// Retained heap bytes owned by this shard: inflated section buffers (lazy trigrams count
    /// only once materialized), formatted hash strings, and cached external file content.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.terms_buf
            .owned_bytes()
            .saturating_add(self.fields_buf.owned_bytes())
            .saturating_add(self.graph_buf.owned_bytes())
            .saturating_add(self.trigrams_buf.owned_bytes())
            .saturating_add(self.hash_cache_bytes())
            .saturating_add(self.external_cache_bytes())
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
        if record.sym_start.checked_add(record.sym_count).is_none_or(|end| end > self.sym_count) {
            return false;
        }
        if record.content_external {
            if record.content_off != 0 || record.content_len != 0 {
                return false;
            }
            self.has_external_content = true;
            return true;
        }
        let content = self.content.checked_add(record.content_off)
            .and_then(|off| slice_at(self.data(), off, record.content_len))
            .filter(|_| record.content_off.saturating_add(record.content_len) <= self.content_len);
        match content {
            None => false,
            Some(_) if record.content_deflated => true,
            Some(raw) => record.raw_len == raw.len() && std::str::from_utf8(raw).is_ok(),
        }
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
            class: DocClass { generated: flags & FLAG_IS_GENERATED != 0, fixture: flags & FLAG_IS_FIXTURE != 0 },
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
        if record.sha256.is_none() {
            return record.sha256_ascii;
        }
        let cache = self.hash_texts.get_or_init(|| (0..self.doc_count).map(|_| OnceLock::new()).collect());
        let cell = &cache[id as usize];
        if let Some(text) = cell.get() {
            return Some(text);
        }
        let text = record.sha256_text()?;
        Some(cell.get_or_init(|| text.into_owned().into_boxed_str()))
    }

    pub(crate) fn hash_cache_bytes(&self) -> usize {
        self.hash_texts.get().map_or(0, |cache| {
            std::mem::size_of_val(&**cache) + cache.iter().filter_map(OnceLock::get).map(|s| s.len()).sum::<usize>()
        })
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
    pub(crate) fn term(&self, id: u32) -> Option<&str> {
        self.terms.get(self.terms_buf.as_slice(self.data()), id)
    }

    /// The id of `term`, by one FNV-1a probe of the term table.
    pub(crate) fn lookup_term(&self, term: &str) -> Option<u32> {
        self.terms.lookup(self.terms_buf.as_slice(self.data()), term)
    }

    /// The call graph the shard holds, read in place.
    pub(crate) fn graph(&self) -> GraphView<'_> {
        self.graph.view(self.graph_buf.as_slice(self.data()))
    }

    /// Field `field`'s total tokens and the docs with any token in it.
    pub(crate) fn field_stats(&self, field: usize) -> Option<(u64, u32)> {
        self.fields.get(field).map(|f| (f.total_tokens, f.doc_count))
    }

    /// The `meta` of `term` in `field`, by binary search over its entries.
    fn meta(&self, field: usize, term: u32) -> Option<u64> {
        let f = self.fields.get(field)?;
        let data = self.fields_buf.as_slice(self.data());
        let (mut lo, mut hi) = (0usize, f.entry_count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = f.entries + mid * ENTRY_LEN;
            match u32_at(data, at)?.cmp(&term) {
                std::cmp::Ordering::Equal => return u64_at(data, at + 4),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// How many docs hold `term` in `field`.
    pub(crate) fn doc_freq(&self, field: usize, term: u32) -> Option<u32> {
        let meta = self.meta(field, term)?;
        Some(if meta & META_INLINE != 0 { 1 } else { (meta & 0xFFFF_FFFF) as u32 })
    }

    /// The `(base doc, tf)` postings of `term` in `field`, ascending by doc; `None` where it has none or they are
    /// malformed.
    pub(crate) fn postings(&self, field: usize, term: u32) -> Option<Vec<(u32, u32)>> {
        let meta = self.meta(field, term)?;
        let high = ((meta >> 32) & META_HIGH_MASK) as u32;
        let low = (meta & 0xFFFF_FFFF) as u32;
        if meta & META_INLINE != 0 {
            return Some(vec![(high, low)]);
        }
        let f = self.fields[field];
        let bytes = slice_at(self.fields_buf.as_slice(self.data()), f.postings, f.postings_len)?;
        let mut pos = high as usize;
        let mut out = Vec::with_capacity(low as usize);
        let mut prev = 0u32;
        for i in 0..low {
            let delta = read_varint(bytes, &mut pos)?;
            let tf = read_varint(bytes, &mut pos)?;
            let doc = if i == 0 { delta } else { prev.checked_add(delta).filter(|_| delta > 0)? };
            if doc as usize >= self.doc_count {
                return None;
            }
            out.push((doc, tf));
            prev = doc;
        }
        Some(out)
    }
}
