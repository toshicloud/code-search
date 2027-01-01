//! [`ShardGraph`]: hot graph records are validated in place on open. Cold frames are
//! authenticated on demand and retained in bounded per-shard caches.
//!
//! Records decode to the call graph's own compact types; their ids name strings in the shard's symbol pool
//! ([`GraphView::sym_str`]), not a live [`super::super::graph::SymPool`], and a [`GlobalRefSite::file_id`] is a
//! base doc id.

use super::super::ast::last_segment;
use super::super::graph::{
    CompactImport, CompactRef, CompactSymbol, GlobalRefSite, REF_LINE_BITS, REF_LINE_MASK, SymId,
};
use super::front::StringTable;
use super::scratch::TextSlots;
use super::*;

/// [`SEC_GRAPH`]'s parts, each `(offset, len)` absolute, and the symbol pool.
#[derive(Clone, Debug)]
pub(crate) struct ShardGraph {
    pub(super) pool: StringTable,
    doc_count: usize,
    end: usize,
    refs: graph_blocks::Stream,
    sites: graph_blocks::Stream,
    parts: [(usize, usize); GRAPH_PARTS],
}

/// A [`ShardGraph`] over its shard's bytes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct GraphView<'a> {
    graph: &'a ShardGraph,
    open_id: u64,
    names: &'a TextSlots,
    blocks: &'a TextSlots,
    data: &'a [u8],
}

/// A bounded decoder: no varint may borrow bytes from the next doc or name.
#[derive(Default)]
struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Decoder<'_> {
    fn word(&mut self) -> Option<u32> {
        read_varint(self.bytes, &mut self.pos)
    }

    fn tag(&mut self) -> Option<u64> {
        read_varint_u64(self.bytes, &mut self.pos)
    }

    fn optional_id(&mut self, present: bool) -> Option<Option<SymId>> {
        if present { Some(Some(SymId::new(self.word()?)?)) } else { Some(None) }
    }
}

struct Records<'a> {
    count: u32,
    skips: &'a [u8],
    slot: usize,
    names: Recent<SymId, 3>,
    receivers: Recent<SymId, 2>,
    payload: Decoder<'a>,
    line: u32,
    enclosing: u32,
}

impl<'a> Records<'a> {
    fn open(bytes: &'a [u8]) -> Option<Self> {
        let mut pos = 0;
        let count = if bytes.is_empty() { 0 } else {
            let count = read_varint(bytes, &mut pos)?;
            if count == 0 {
                return None;
            }
            count
        };
        let n = count.saturating_sub(1) as usize / GRAPH_SKIP_STRIDE;
        let (skips, payload) = bytes[pos..].split_at_checked(n.checked_mul(4)?)?;
        Some(Self { count, skips, slot: 0, names: Recent::default(), receivers: Recent::default(), payload: Decoder { bytes: payload, pos: 0 }, line: 0, enclosing: NO_ENCLOSING })
    }

    fn checkpoint(&self, block: usize) -> Option<usize> {
        Some(u32_at(self.skips, (block - 1).checked_mul(4)?)? as usize)
    }

    fn get<T>(mut self, idx: u32, decode: fn(&mut Self) -> Option<T>) -> Option<T> {
        if idx >= self.count {
            return None;
        }
        let block = idx as usize / GRAPH_SKIP_STRIDE;
        if block > 0 {
            self.payload.pos = self.checkpoint(block)?;
        }
        for _ in 0..idx as usize % GRAPH_SKIP_STRIDE {
            decode(&mut self)?;
        }
        decode(&mut self)
    }

    fn symbol(&mut self) -> Option<CompactSymbol> {
        let r = &mut self.payload;
        let tag = r.tag()?;
        let name = SymId::new(u32::try_from(tag >> 1).ok()?)?;
        let meta = *r.bytes.get(r.pos)?;
        r.pos += 1;
        let start_line = r.word()?;
        let end = i64::from(start_line).checked_add(zigzag_decode(r.tag()?))?;
        Some(CompactSymbol {
            name,
            kind: kind_from_code(meta & 0x7f)?,
            is_test: meta >> 7 != 0,
            start_line,
            end_line: u32::try_from(end).ok()?,
            container: r.optional_id(tag & 1 != 0)?,
        })
    }

    fn import(&mut self) -> Option<CompactImport> {
        let r = &mut self.payload;
        let tag = r.tag()?;
        let local_name = SymId::new(u32::try_from(tag >> 2).ok()?)?;
        Some(CompactImport {
            local_name,
            imported_name: if tag & 2 != 0 { local_name } else { SymId::new(r.word()?)? },
            module_path: SymId::new(r.word()?)?,
            line: r.word()?,
            is_reexport: tag & 1 != 0,
        })
    }

    fn reference(&mut self) -> Option<CompactRef> {
        let r = &mut self.payload;
        let tag = *r.bytes.get(r.pos)?;
        r.pos += 1;
        if self.slot == GRAPH_SKIP_STRIDE {
            self.slot = 0;
            self.line = 0;
            self.enclosing = NO_ENCLOSING;
            self.names = Recent::default();
            self.receivers = Recent::default();
        }
        self.slot += 1;
        let target_name = match (tag >> 3) & 3 {
            0 => self.names.insert(SymId::new(r.word()?)?),
            code => self.names.recall(code)?,
        };
        let receiver = match (tag >> 5) & 3 {
            0 => None,
            1 => Some(self.receivers.insert(SymId::new(r.word()?)?)),
            code => Some(self.receivers.recall(code - 1)?),
        };
        if tag & 128 == 0 {
            let delta = r.word().filter(|&v| v != 0)?;
            if delta & 1 != 0 {
                let enclosing = r.word()?.wrapping_sub(1);
                if enclosing == self.enclosing { return None; }
                self.enclosing = enclosing;
            }
            let line = i64::from(self.line) + zigzag_decode(u64::from(delta >> 1));
            self.line = u32::try_from(line).ok()?;
            if self.line > REF_LINE_MASK { return None; }
        }
        Some(CompactRef {
            target_name, receiver, enclosing_idx: self.enclosing,
            line_and_flags: self.line | (u32::from(tag & 7) << REF_LINE_BITS),
        })
    }
}

impl ShardGraph {
    /// The graph filling `section_len` bytes at `section_off` of `data` for `doc_count` docs, or `None` where any
    /// part, offset, id, index, flag or padding is out of place.
    pub(crate) fn open(data: &[u8], section_off: usize, section_len: usize, doc_count: usize) -> Option<Self> {
        let end = section_off.checked_add(section_len)?;
        if section_len < GRAPH_HEADER_LEN || end > data.len() {
            return None;
        }
        let mut parts = [(0usize, 0usize); GRAPH_PARTS];
        let mut next = section_off + GRAPH_HEADER_LEN;
        for (at, part) in parts.iter_mut().enumerate() {
            let off = section_off.checked_add(usize_at(data, section_off + at * 16)?)?;
            let len = usize_at(data, section_off + at * 16 + 8)?;
            if at == GP_REF_FRAMES && next != end {
                let aligned = next.checked_next_multiple_of(GRAPH_PAGE)?;
                if off != aligned || data.get(next..aligned)?.iter().any(|&b| b != 0) { return None; }
                next = aligned;
            }
            if off != next || off.checked_add(len)? > end {
                return None;
            }
            next = off + len;
            *part = (off, len);
        }
        if parts[GP_REF_FRAMES].1 + parts[GP_SITE_FRAMES].1 != 0 {
            if next.checked_next_multiple_of(GRAPH_PAGE)? != end {
                return None;
            }
        } else if next != end {
            return None;
        }
        let pool = StringTable::open(data, parts[GP_POOL].0, parts[GP_POOL].1)?;
        let range = |i: usize| parts[i].0..parts[i].0 + parts[i].1;
        let refs = graph_blocks::Stream::open(data, parts[GP_REF_OFFSETS + 1], range(GP_REF_FRAMES), graph_blocks::DOCS, doc_count)?;
        let sites = graph_blocks::Stream::open(data, parts[GP_REFS_INDEX + 1], range(GP_SITE_FRAMES), graph_blocks::GROUPS,
            parts[GP_REFS_INDEX].1 / GRAPH_INDEX_LEN)?;
        let graph = Self { pool, doc_count, parts, refs, sites, end };
        let scratch = TextSlots::default();
        graph.view(data, &scratch, &scratch, 0).check().then_some(graph)
    }

    pub(super) fn payload(&self) -> std::ops::Range<usize> {
        self.refs.frames.payload.start..self.end
    }

    // Padding shares the final cold page. Check it with the last frame,
    // never from the open path or while sealing the hot ranges.
    fn check_padding(&self, data: &[u8]) -> Option<()> {
        data.get(self.sites.frames.payload.end..self.end)?.iter().all(|&b| b == 0).then_some(())
    }

    /// The graph read over `data`, the bytes it was opened on.
    pub(crate) fn view<'a>(&'a self, data: &'a [u8], names: &'a TextSlots, blocks: &'a TextSlots, open_id: u64) -> GraphView<'a> {
        GraphView { graph: self, data, names, blocks, open_id }
    }
}

/// Sites include their own resolved ids. Neither decoding nor validation visits a ref record.
#[derive(Default)]
struct Rows<'a> {
    cursor: Decoder<'a>,
    prev: Option<(u32, u32)>,
    index: usize,
    packed: Option<PackedRows<'a>>,
}

struct PackedRows<'a> {
    skips: &'a [u8],
    count: usize,
    at: usize,
    recent: Recent<(Option<SymId>, Option<SymId>), 4>,
}

impl Iterator for Rows<'_> {
    type Item = GlobalRefSite;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(rows) = &mut self.packed {
            let restart = rows.at.is_multiple_of(ROW_STRIDE);
            if rows.at == rows.count || (restart && rows.at != 0
                && u32_at(rows.skips, (rows.at / ROW_STRIDE - 1) * 4)? as usize != self.cursor.pos) {
                return None;
            }
            let tag = self.cursor.tag()?;
            let gap = u32::try_from(tag >> 4).ok()?;
            let delta = if tag & 8 == 0 { 0 } else { self.cursor.word().filter(|&d| d != 0)? };
            if restart { rows.recent = Recent::default(); }
            let ids = match (tag & 7) as u8 {
                0 => (None, None),
                1..=3 => rows.recent.insert((self.cursor.optional_id(tag & 2 != 0)?, self.cursor.optional_id(tag & 1 != 0)?)),
                code => rows.recent.recall(code - 3)?,
            };
            let pair = match self.prev {
                Some((d, i)) if !restart && delta == 0 => (d, i.checked_add(1)?.checked_add(gap)?),
                Some((d, _)) if !restart => (d.checked_add(delta)?, gap),
                _ => (delta, gap),
            };
            if self.prev.is_some_and(|p| p >= pair) { return None; }
            self.prev = Some(pair);
            rows.at += 1;
            return Some(GlobalRefSite { file_id: pair.0, ref_idx: pair.1, receiver: ids.0, import_module_path: ids.1 });
        }
        let delta = self.cursor.word()?;
        let (value, receiver, import_module_path) = if self.index == GP_REFS_INDEX {
            let tag = self.cursor.tag()?;
            (u32::try_from(tag >> 2).ok()?, self.cursor.optional_id(tag & 2 != 0)?, self.cursor.optional_id(tag & 1 != 0)?)
        } else {
            (self.cursor.word()?, None, None)
        };
        let (file_id, ref_idx) = match self.prev {
            Some((doc, idx)) if delta == 0 => (doc, idx.checked_add(1)?.checked_add(value)?),
            Some((doc, _)) => (doc.checked_add(delta)?, value),
            None => (delta, value),
        };
        self.prev = Some((file_id, ref_idx));
        Some(GlobalRefSite { file_id, ref_idx, receiver, import_module_path })
    }
}

impl<'a> GraphView<'a> {
    /// Check hot records and all indexes. No frame is accessed here.
    fn check(&self) -> bool {
        self.check_files().is_some()
            && [GP_DEFS_INDEX, GP_REFS_INDEX, GP_REEXPORTS_INDEX].into_iter().all(|index| self.check_by_name(index).is_some())
    }

    fn part(&self, at: usize) -> (usize, usize) {
        self.graph.parts[at]
    }

    /// An id in the pool.
    fn is_sym(&self, raw: u32) -> bool {
        (1..=self.graph.pool.count()).contains(&(raw as usize))
    }

    fn check_files(&self) -> Option<()> {
        let docs = self.graph.doc_count;
        let (bits, bits_len) = self.part(GP_HAS_GRAPH);
        if bits_len != docs.div_ceil(8) || (!docs.is_multiple_of(8) && self.data[bits + bits_len - 1] >> (docs % 8) != 0) {
            return None;
        }
        let (start, len) = self.part(GP_REF_OFFSETS);
        if len != docs.checked_mul(8)?.checked_add(4)? || u32_at(self.data, start)? != 0
            || u32_at(self.data, start + docs * 4)? as usize != self.graph.refs.raw_len {
            return None;
        }
        let mut block_start = 0;
        for doc in 0..docs as u32 {
            let (lo, hi) = self.range(GP_REF_OFFSETS, doc)?;
            if (doc as usize).is_multiple_of(graph_blocks::DOCS) { block_start = lo; }
            if hi.checked_sub(block_start)? as usize > blocks::MAX_BLOCK { return None; }
            let count = self.file_ref_count(doc);
            if count > hi.checked_sub(lo)? || (count == 0) != (lo == hi) || (count != 0 && !self.has_file_graph(doc)) {
                return None;
            }
        }
        for offsets in [GP_SYM_OFFSETS, GP_IMP_OFFSETS] {
            let (start, len) = self.part(offsets);
            if len != docs.checked_add(1)?.checked_mul(4)? || u32_at(self.data, start)? != 0
                || u32_at(self.data, start + docs * 4)? as usize != self.part(offsets + 1).1 {
                return None;
            }
            for doc in 0..docs as u32 {
                let mut records = self.records(offsets, doc)?;
                if records.count > 0 && !self.has_file_graph(doc) {
                    return None;
                }
                self.check_records(&mut records, offsets, 0)?;
            }
        }
        Some(())
    }

    fn check_records(&self, r: &mut Records<'_>, offsets: usize, symbols: u32) -> Option<()> {
        let valid = |id: SymId| self.is_sym(id.get());
        for idx in 0..r.count as usize {
            if idx != 0 && idx.is_multiple_of(GRAPH_SKIP_STRIDE)
                && r.checkpoint(idx / GRAPH_SKIP_STRIDE)? != r.payload.pos {
                return None;
            }
            let ok = match offsets {
                GP_SYM_OFFSETS => {
                    let s = r.symbol()?;
                    valid(s.name) && s.container.is_none_or(valid)
                }
                GP_IMP_OFFSETS => {
                    let i = r.import()?;
                    valid(i.local_name) && valid(i.imported_name) && valid(i.module_path)
                }
                _ => {
                    let site = r.reference()?;
                    valid(site.target_name) && site.receiver.is_none_or(valid)
                        && (site.enclosing_idx == NO_ENCLOSING || site.enclosing_idx < symbols)
                }
            };
            ok.then_some(())?;
        }
        (r.payload.pos == r.payload.bytes.len()).then_some(())
    }

    fn rows_len(&self, index: usize) -> usize {
        if index == GP_REFS_INDEX { self.graph.sites.raw_len } else { self.part(index + 1).1 }
    }

    /// A by-name index strictly ascending by id, its groups non-empty and covering the rows back to back, and
    /// every hot row naming a doc with a graph, an index inside that doc's records and ids in the pool, ordered
    /// strictly by `(doc, idx)` within its group. Definitions name their symbol exactly; a reference site may
    /// be indexed under the resolved name of an aliased import, which differs from its `target_name`; a
    /// re-export is indexed under `last_segment(imported_name)` (or its local/imported name) and must be one.
    fn check_by_name(&self, index: usize) -> Option<()> {
        let (start, len) = self.part(index);
        let rows_len = self.rows_len(index);
        if !len.is_multiple_of(GRAPH_INDEX_LEN) || (len == 0 && rows_len != 0) {
            return None;
        }
        let mut prev = 0;
        let mut block_start = 0;
        for at in 0..len / GRAPH_INDEX_LEN {
            let entry = start + at * GRAPH_INDEX_LEN;
            let sym = u32_at(self.data, entry)?;
            if sym <= prev || !self.is_sym(sym) || (at == 0 && u32_at(self.data, entry + 4)? != 0) {
                return None;
            }
            prev = sym;
            if index == GP_REFS_INDEX {
                let span = self.group_range(index, at)?;
                if at.is_multiple_of(graph_blocks::GROUPS) { block_start = span.start; }
                if span.end - block_start > blocks::MAX_BLOCK { return None; }
                continue;
            }
            let mut rows = self.group(index, at)?;
            while rows.cursor.pos < rows.cursor.bytes.len() {
                let row = rows.next()?;
                let (doc, idx) = (row.file_id, row.ref_idx);
                let records = match index {
                    GP_DEFS_INDEX => self.file_sym_count(doc),
                    _ => self.file_imp_count(doc),
                };
                if !self.has_file_graph(doc) || idx >= records
                    || [row.receiver, row.import_module_path].into_iter().flatten().any(|id| !self.is_sym(id.get())) {
                    return None;
                }
                match index {
                    GP_DEFS_INDEX => {
                        if self.file_sym(doc, idx)?.name.get() != sym {
                            return None;
                        }
                    }
                    GP_REEXPORTS_INDEX => {
                        let imp = self.file_imp(doc, idx)?;
                        if !imp.is_reexport {
                            return None;
                        }
                        let sym_name = self.sym_str(sym)?;
                        let imported = self.sym_str(imp.imported_name.get())?;
                        if sym_name != last_segment(imported)
                            && imp.local_name.get() != sym
                            && imp.imported_name.get() != sym
                        {
                            return None;
                        }
                    }
                    _ => unreachable!(),
                }
            }
            if rows.packed.is_some_and(|r| r.at != r.count) { return None; }
        }
        Some(())
    }

    /// `doc`'s `[lo, hi)` in the records an offsets part indexes.
    fn range(&self, offsets: usize, doc: u32) -> Option<(u32, u32)> {
        if doc as usize >= self.graph.doc_count {
            return None;
        }
        let at = self.part(offsets).0 + doc as usize * 4;
        Some((u32_at(self.data, at)?, u32_at(self.data, at + 4)?))
    }

    fn records(&self, offsets: usize, doc: u32) -> Option<Records<'a>> {
        let (lo, hi) = self.range(offsets, doc)?;
        let (start, len) = self.part(offsets + 1);
        let bytes = self.data[start..start + len].get(lo as usize..hi as usize)?;
        Records::open(bytes)
    }

    fn count(&self, offsets: usize, doc: u32) -> u32 {
        self.records(offsets, doc).map_or(0, |r| r.count)
    }

    /// How many strings the pool holds; their ids are `1..=sym_count`.
    pub(crate) fn sym_count(&self) -> u32 {
        self.graph.pool.count() as u32
    }

    /// The string `id` names; `None` for `0` or an id past the pool.
    pub(crate) fn sym_str(&self, id: u32) -> Option<&'a str> {
        let key = id.checked_sub(1)?;
        if !self.is_sym(id) {
            return None;
        }
        Some(self.names.get_or_init(key, || {
            self.graph.pool.get(self.data, key).expect("validated graph name").into_owned()
        }))
    }

    /// The id of `text`, by restart search in the pool.
    pub(crate) fn lookup_sym(&self, text: &str) -> Option<u32> {
        self.graph.pool.lookup(self.data, text).map(|id| id + 1)
    }

    /// Whether base doc `doc` has a graph entry, an empty one too.
    pub(crate) fn has_file_graph(&self, doc: u32) -> bool {
        let doc = doc as usize;
        doc < self.graph.doc_count
            && self.data.get(self.part(GP_HAS_GRAPH).0 + doc / 8).is_some_and(|byte| byte >> (doc % 8) & 1 == 1)
    }

    pub(crate) fn file_sym_count(&self, doc: u32) -> u32 {
        self.count(GP_SYM_OFFSETS, doc)
    }

    pub(crate) fn file_imp_count(&self, doc: u32) -> u32 {
        self.count(GP_IMP_OFFSETS, doc)
    }

    pub(crate) fn file_ref_count(&self, doc: u32) -> u32 {
        if doc as usize >= self.graph.doc_count { return 0; }
        let counts = self.part(GP_REF_OFFSETS).0 + (self.graph.doc_count + 1) * 4;
        u32_at(self.data, counts + doc as usize * 4).unwrap_or_default()
    }

    pub(crate) fn file_sym(&self, doc: u32, idx: u32) -> Option<CompactSymbol> {
        self.records(GP_SYM_OFFSETS, doc)?.get(idx, Records::symbol)
    }

    pub(crate) fn file_imp(&self, doc: u32, idx: u32) -> Option<CompactImport> {
        self.records(GP_IMP_OFFSETS, doc)?.get(idx, Records::import)
    }

    pub(crate) fn file_ref(&self, doc: u32, idx: u32) -> Option<CompactRef> {
        let (raw, range) = self.ref_data(doc)?;
        Records::open(raw.get(range)?)?.get(idx, Records::reference)
    }

    pub(crate) fn file_syms(&self, doc: u32) -> impl Iterator<Item = CompactSymbol> + 'a {
        let mut records = self.records(GP_SYM_OFFSETS, doc);
        std::iter::from_fn(move || records.as_mut()?.symbol())
    }

    pub(crate) fn file_imps(&self, doc: u32) -> impl Iterator<Item = CompactImport> + 'a {
        let mut records = self.records(GP_IMP_OFFSETS, doc);
        std::iter::from_fn(move || records.as_mut()?.import())
    }

    fn ref_data(&self, doc: u32) -> Option<(std::sync::Arc<Vec<u8>>, std::ops::Range<usize>)> {
        let (lo, hi) = self.range(GP_REF_OFFSETS, doc)?;
        let block = doc as usize / graph_blocks::DOCS;
        let first = block * graph_blocks::DOCS;
        let base = self.range(GP_REF_OFFSETS, first as u32)?.0;
        let raw = self.blocks.refs.get(self.open_id, block, || {
            if first + graph_blocks::DOCS >= self.graph.doc_count && self.graph.sites.frames.payload.is_empty() {
                self.graph.check_padding(self.data)?;
            }
            let raw = self.graph.refs.frames.decode(self.data, block)?;
            let mut end = 0;
            for i in first..(first + graph_blocks::DOCS).min(self.graph.doc_count) {
                let id = i as u32;
                let (_, high) = self.range(GP_REF_OFFSETS, id)?;
                let start = end;
                end = (high - base) as usize;
                let mut records = Records::open(raw.get(start..end)?)?;
                if records.count != self.file_ref_count(id) { return None; }
                self.check_records(&mut records, GP_REF_OFFSETS, self.file_sym_count(id))?;
            }
            (end == raw.len()).then_some(raw)
        })?;
        Some((raw, (lo - base) as usize..(hi - base) as usize))
    }

    pub(crate) fn file_refs(&self, doc: u32) -> impl Iterator<Item = CompactRef> + use<'a> {
        let refs = self.ref_data(doc).and_then(|(raw, range)| {
            let mut records = Records::open(raw.get(range)?)?;
            let mut refs = Vec::with_capacity(records.count as usize);
            for _ in 0..records.count {
                refs.push(records.reference()?);
            }
            Some(refs)
        });
        refs.unwrap_or_default().into_iter()
    }

    fn group_range(&self, index: usize, at: usize) -> Option<std::ops::Range<usize>> {
        let (start, len) = self.part(index);
        let rows_len = self.rows_len(index);
        let entry = start + at * GRAPH_INDEX_LEN;
        let from = u32_at(self.data, entry + 4)? as usize;
        let end = if entry + GRAPH_INDEX_LEN == start + len {
            rows_len
        } else {
            u32_at(self.data, entry + GRAPH_INDEX_LEN + 4)? as usize
        };
        (from < end && end <= rows_len).then_some(from..end)
    }

    fn group(&self, index: usize, at: usize) -> Option<Rows<'a>> {
        let (rows, len) = self.part(index + 1);
        let bytes = self.data[rows..rows + len].get(self.group_range(index, at)?)?;
        Self::parse_group(index, bytes)
    }

    fn parse_group(index: usize, bytes: &[u8]) -> Option<Rows<'_>> {
        let (bytes, packed) = if index == GP_REFS_INDEX && bytes.starts_with(&[0x80, 0]) {
            let mut pos = 2;
            let count = read_varint(bytes, &mut pos)? as usize;
            if count < 5 { return None; }
            let (skips, payload) = bytes[pos..].split_at_checked((count - 1) / ROW_STRIDE * 4)?;
            (payload, Some(PackedRows { skips, count, at: 0, recent: Recent::default() }))
        } else {
            (bytes, None)
        };
        Some(Rows { index, cursor: Decoder { bytes, pos: 0 }, prev: None, packed })
    }

    fn sites(&self, at: usize) -> Option<Vec<GlobalRefSite>> {
        let block = at / graph_blocks::GROUPS;
        let first = block * graph_blocks::GROUPS;
        let last = (first + graph_blocks::GROUPS).min(self.part(GP_REFS_INDEX).1 / GRAPH_INDEX_LEN);
        let base = self.group_range(GP_REFS_INDEX, first)?.start;
        let raw = self.blocks.sites.get(self.open_id, block, || {
            if last == self.part(GP_REFS_INDEX).1 / GRAPH_INDEX_LEN {
                self.graph.check_padding(self.data)?;
            }
            let raw = self.graph.sites.frames.decode(self.data, block)?;
            let end = self.group_range(GP_REFS_INDEX, last - 1)?.end;
            (raw.len() == end - base).then_some(raw)
        })?;
        let span = self.group_range(GP_REFS_INDEX, at)?;
        let mut rows = Self::parse_group(GP_REFS_INDEX, raw.get(span.start - base..span.end - base)?)?;
        let mut sites = Vec::new();
        while rows.cursor.pos < rows.cursor.bytes.len() {
            let row = rows.next()?;
            if row.ref_idx >= self.file_ref_count(row.file_id)
                || [row.receiver, row.import_module_path].into_iter().flatten().any(|id| !self.is_sym(id.get())) {
                return None;
            }
            sites.push(row);
        }
        if rows.packed.is_some_and(|r| r.at != r.count) { return None; }
        Some(sites)
    }

    /// The rows indexed under `sym` in a by-name part, by binary search over its index.
    fn find_group(&self, index: usize, sym: u32) -> Option<usize> {
        let (start, len) = self.part(index);
        let (mut lo, mut hi) = (0usize, len / GRAPH_INDEX_LEN);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match u32_at(self.data, start + mid * GRAPH_INDEX_LEN).map(|id| id.cmp(&sym)) {
                Some(std::cmp::Ordering::Less) => lo = mid + 1,
                Some(std::cmp::Ordering::Greater) => hi = mid,
                Some(std::cmp::Ordering::Equal) => return Some(mid),
                None => break,
            }
        }
        None
    }

    fn rows(&self, index: usize, sym: u32) -> Rows<'a> {
        self.find_group(index, sym).and_then(|at| self.group(index, at)).unwrap_or_default()
    }

    /// The definitions named by pool id `sym`: `(base doc, index into its symbols)`, ascending.
    pub(crate) fn defs_by_name(&self, sym: u32) -> impl Iterator<Item = (u32, u32)> + 'a {
        self.rows(GP_DEFS_INDEX, sym).map(|row| (row.file_id, row.ref_idx))
    }

    /// The reference sites indexed under pool id `sym`, each naming its base doc and index into its refs.
    pub(crate) fn refs_by_name(&self, sym: u32) -> impl Iterator<Item = GlobalRefSite> + 'a {
        self.find_group(GP_REFS_INDEX, sym).and_then(|at| self.sites(at)).unwrap_or_default().into_iter()
    }

    /// The re-exports of pool id `sym`: `(base doc, index into its imports)`, ascending.
    pub(crate) fn reexports_by_name(&self, sym: u32) -> impl Iterator<Item = (u32, u32)> + 'a {
        self.rows(GP_REEXPORTS_INDEX, sym).map(|row| (row.file_id, row.ref_idx))
    }
}
