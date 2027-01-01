//! [`graph_section`]: a call graph's per-file records and by-name indexes laid out as one [`SEC_GRAPH`] body.
//!
//! Every name, container, receiver and module path is interned once into the section's own symbol pool, laid out
//! as [`SEC_TERMS`] is and named by a 1-based id (`0` is none), so the writer takes strings and can be fed a base
//! shard's graph and a live [`super::super::graph::CallGraph`] alike. Each part, every integer little-endian:
//!
//! - The pool: front-coded UTF-8 names with one restart offset per 16 strings.
//! - `has_graph: [u8; ceil(doc_count / 8)]`: bit `doc % 8` of byte `doc / 8` set where the doc has a graph entry,
//!   an AST file with nothing in it too; a doc without one holds no records.
//! - Per symbols, imports and refs: byte offsets by doc, then non-empty lists with a count, skip table and
//!   varint records. Ref blocks restart independently and use short backreferences to repeated target ids.
//! - Per definitions, reference sites and re-exports: an index of (symbol id, byte start) strictly ascending
//!   by id, then groups of delta-coded (doc, index) pairs. Sites carry their own optional receiver and module.

use std::collections::HashMap;

use super::super::graph::{REF_LINE_BITS, REF_LINE_MASK, ShardFileRefs, ShardSites};
use super::super::symbols::SymbolKind;
use super::front::terms_section;
use super::write::to_u32;
use super::*;

/// A definition with its strings, before interning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GraphSymbolInput<'a> {
    pub(crate) name: &'a str,
    pub(crate) kind: SymbolKind,
    pub(crate) is_test: bool,
    pub(crate) start_line: u32,
    pub(crate) end_line: u32,
    pub(crate) container: Option<&'a str>,
}

/// An import with its strings, before interning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GraphImportInput<'a> {
    pub(crate) local_name: &'a str,
    pub(crate) imported_name: &'a str,
    pub(crate) module_path: &'a str,
    pub(crate) line: u32,
    pub(crate) is_reexport: bool,
}

/// A reference site with its strings, before interning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GraphRefInput<'a> {
    pub(crate) target_name: &'a str,
    pub(crate) receiver: Option<&'a str>,
    /// The innermost enclosing symbol, an index into the same file's symbols.
    pub(crate) enclosing_idx: Option<u32>,
    /// Bit 31 `is_call`, bit 30 `is_in_test`, bit 29 `is_implements`, bits `0..29` the line, as the call graph
    /// packs them.
    pub(crate) line_and_flags: u32,
}

/// What one doc, named by its live doc id, contributes to the graph; present even where every list is empty.
#[derive(Default)]
pub(crate) struct ShardGraphFileInput<'a> {
    pub(crate) doc_id: u32,
    pub(crate) symbols: Vec<GraphSymbolInput<'a>>,
    pub(crate) imports: Vec<GraphImportInput<'a>>,
    pub(crate) compact: Option<ShardFileRefs<'a>>,
    #[cfg(test)]
    pub(crate) refs: Vec<GraphRefInput<'a>>,
}

/// A definition indexed under `name`: the doc's live id and the index into its symbols.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GraphDefInput<'a> {
    pub(crate) name: &'a str,
    pub(crate) doc_id: u32,
    pub(crate) sym_idx: u32,
}

/// A reference site indexed under `name`, with the receiver and module the call graph resolved for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GraphRefSiteInput<'a> {
    pub(crate) name: &'a str,
    pub(crate) doc_id: u32,
    pub(crate) ref_idx: u32,
    pub(crate) receiver: Option<&'a str>,
    pub(crate) import_module_path: Option<&'a str>,
}

/// A re-export indexed under the `name` it re-exports: the doc's live id and the index into its imports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GraphReexportInput<'a> {
    pub(crate) name: &'a str,
    pub(crate) doc_id: u32,
    pub(crate) imp_idx: u32,
}

/// The whole graph a shard holds: the files that have one, in any order, and the three by-name indexes.
#[derive(Default)]
pub(crate) struct ShardGraphInput<'a> {
    pub(crate) files: Vec<ShardGraphFileInput<'a>>,
    pub(crate) defs: Vec<GraphDefInput<'a>>,
    pub(crate) sites: Option<ShardSites<'a>>,
    #[cfg(test)]
    pub(crate) refs: Vec<GraphRefSiteInput<'a>>,
    pub(crate) reexports: Vec<GraphReexportInput<'a>>,
}

impl<'a> ShardGraphFileInput<'a> {
    fn ref_count(&self) -> usize {
        #[cfg(test)]
        if self.compact.is_none() {
            return self.refs.len();
        }
        self.compact.map_or(0, ShardFileRefs::len)
    }

    fn references(&self) -> impl Iterator<Item = GraphRefInput<'a>> {
        let refs = self.compact.into_iter().flat_map(ShardFileRefs::iter);
        #[cfg(test)]
        let refs = refs.chain(self.refs.iter().copied());
        refs
    }
}

impl<'a> ShardGraphInput<'a> {
    fn visit_sites(&self, mut emit: impl FnMut(GraphRefSiteInput<'a>) -> Result<(), &'static str>) -> Result<(), &'static str> {
        if let Some(sites) = &self.sites {
            sites.visit(&mut emit)?;
        }
        #[cfg(test)]
        self.refs.iter().copied().try_for_each(emit)?;
        Ok(())
    }
}

/// The section's strings by 1-based id, each stored once.
struct Pool<'a> {
    ids: HashMap<&'a str, u32>,
    site_count: usize,
    strings: Vec<&'a str>,
}

impl<'a> Pool<'a> {
    /// Collect every distinct string before assigning ids, including aliases found only in the indexes.
    fn collect(graph: &ShardGraphInput<'a>) -> Result<Self, &'static str> {
        let mut ids = HashMap::new();
        let mut add = |name| { ids.insert(name, 0); };
        for file in &graph.files {
            for s in &file.symbols {
                add(s.name);
                s.container.into_iter().for_each(&mut add);
            }
            for i in &file.imports {
                add(i.local_name);
                add(i.imported_name);
                add(i.module_path);
            }
            for r in file.references() {
                add(r.target_name);
                r.receiver.into_iter().for_each(&mut add);
            }
        }
        for d in &graph.defs {
            add(d.name);
        }
        let mut site_count = 0;
        graph.visit_sites(|site| {
            site_count += 1;
            add(site.name);
            site.receiver.into_iter().chain(site.import_module_path).for_each(&mut add);
            Ok(())
        })?;
        for export in &graph.reexports {
            add(export.name);
        }
        let mut strings: Vec<_> = ids.keys().copied().collect();
        strings.sort_unstable();
        for (idx, &text) in strings.iter().enumerate() {
            ids.insert(text, to_u32(idx + 1, "too many graph strings")?);
        }
        Ok(Self { ids, strings, site_count })
    }

    fn id(&self, text: &str) -> Result<u32, &'static str> {
        self.ids.get(text).copied().ok_or("missing graph string")
    }

    fn opt(&self, text: Option<&str>) -> Result<u32, &'static str> {
        text.map_or(Ok(0), |text| self.id(text))
    }
}

fn put(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// One by-name row before sorting: the name's id, the base doc, the index, and up to two more ids.
pub(super) type Row = (u32, u32, u32, [u32; 2]);

/// Reserve space after the count and backfill the checkpoints as records are written.
struct Skips {
    next: usize,
    payload: usize,
}

impl Skips {
    fn begin(out: &mut Vec<u8>, count: usize) -> Result<Self, &'static str> {
        if count > 0 {
            push_varint(out, to_u32(count, "too many graph records")?);
        }
        let next = out.len();
        let size = (count.saturating_sub(1) / GRAPH_SKIP_STRIDE) * 4;
        out.resize(next + size, 0);
        Ok(Self { next, payload: out.len() })
    }

    fn record(&mut self, out: &mut [u8], idx: usize) -> Result<(), &'static str> {
        if idx != 0 && idx.is_multiple_of(GRAPH_SKIP_STRIDE) {
            let offset = to_u32(out.len() - self.payload, "graph records past u32")?;
            out[self.next..self.next + 4].copy_from_slice(&offset.to_le_bytes());
            self.next += 4;
        }
        Ok(())
    }
}

pub(super) fn write_symbols(
    out: &mut Vec<u8>, count: usize, symbols: impl Iterator<Item = Result<[u32; 5], &'static str>>,
) -> Result<(), &'static str> {
    let mut skips = Skips::begin(out, count)?;
    for (idx, symbol) in symbols.enumerate() {
        skips.record(out, idx)?;
        let [name, container, flags, start, end] = symbol?;
        push_varint_u64(out, (u64::from(name) << 1) | u64::from(container != 0));
        out.push(flags as u8);
        push_varint(out, start);
        push_varint_u64(out, zigzag_encode(i64::from(end) - i64::from(start)));
        if container != 0 {
            push_varint(out, container);
        }
    }
    Ok(())
}

pub(super) fn write_imports(
    out: &mut Vec<u8>, count: usize, imports: impl Iterator<Item = Result<[u32; 5], &'static str>>,
) -> Result<(), &'static str> {
    let mut skips = Skips::begin(out, count)?;
    for (idx, import) in imports.enumerate() {
        skips.record(out, idx)?;
        let [local, imported, module, line, reexport] = import?;
        let same = local == imported;
        push_varint_u64(out, (u64::from(local) << 2) | (u64::from(same) << 1) | u64::from(reexport));
        if !same {
            push_varint(out, imported);
        }
        push_varint(out, module);
        push_varint(out, line);
    }
    Ok(())
}

pub(super) fn write_refs(
    out: &mut Vec<u8>, symbols: usize, count: usize,
    refs: impl Iterator<Item = Result<[u32; 4], &'static str>>,
) -> Result<(), &'static str> {
    let mut skips = Skips::begin(out, count)?;
    let mut names = Recent::<u32, 3>::default();
    let mut receivers = Recent::<u32, 2>::default();
    let (mut prev_line, mut prev_enc) = (0, NO_ENCLOSING);
    for (idx, r) in refs.enumerate() {
        let [target, receiver, enclosing, line_and_flags] = r?;
        skips.record(out, idx)?;
        let slot = idx % GRAPH_SKIP_STRIDE;
        if slot == 0 {
            names = Recent::default();
            receivers = Recent::default();
            (prev_line, prev_enc) = (0, NO_ENCLOSING);
        }
        if enclosing != NO_ENCLOSING && enclosing as usize >= symbols {
            return Err("enclosing symbol past its file");
        }
        let line = line_and_flags & REF_LINE_MASK;
        let name = names.encode(target);
        let recv = if receiver == 0 { 0 } else { receivers.encode(receiver) + 1 };
        // One byte: kind/test, target slot, receiver mode, unchanged position.
        let same = line == prev_line && enclosing == prev_enc;
        out.push((line_and_flags >> REF_LINE_BITS) as u8 | name << 3 | recv << 5 | u8::from(same) << 7);
        if name == 0 { push_varint(out, target); }
        if recv == 1 { push_varint(out, receiver); }
        if !same {
            let delta = zigzag_encode(i64::from(line) - i64::from(prev_line));
            push_varint_u64(out, (delta << 1) | u64::from(enclosing != prev_enc));
            if enclosing != prev_enc { push_varint(out, enclosing.wrapping_add(1)); }
        }
        (prev_line, prev_enc) = (line, enclosing);
    }
    Ok(())
}

/// [`SEC_GRAPH`] over `doc_count` docs, each live doc id ranked by `base_of`, or why `graph` can't be one (a doc
/// the shard lacks or given twice, an index past its file, an entry naming a doc with no graph).
pub(super) fn graph_section<'a>(
    graph: &ShardGraphInput<'a>,
    base_of: &HashMap<u32, u32>,
    doc_count: usize,
) -> Result<(write::Section, Vec<&'a str>), &'static str> {
    let mut by_base: Vec<Option<&ShardGraphFileInput<'_>>> = vec![None; doc_count];
    for file in &graph.files {
        let base = *base_of.get(&file.doc_id).ok_or("graph names no doc")? as usize;
        if by_base.get_mut(base).ok_or("graph names no doc")?.replace(file).is_some() {
            return Err("duplicate graph file");
        }
    }
    let pool = Pool::collect(graph)?;
    let mut has_graph = vec![0u8; doc_count.div_ceil(8)];
    let [mut sym_offsets, mut imp_offsets, mut ref_offsets] = [0u32.to_le_bytes().to_vec(), 0u32.to_le_bytes().to_vec(), 0u32.to_le_bytes().to_vec()];
    let mut ref_counts = Vec::with_capacity(doc_count * 4);
    let (mut syms, mut imps, mut refs) = (Vec::new(), Vec::new(), Vec::new());
    for (base, file) in by_base.iter().enumerate() {
        if let Some(file) = file {
            has_graph[base / 8] |= 1 << (base % 8);
            write_symbols(&mut syms, file.symbols.len(), file.symbols.iter().map(|s| Ok([
                pool.id(s.name)?, pool.opt(s.container)?, symbol_flags(s.kind, s.is_test), s.start_line, s.end_line,
            ])))?;
            write_imports(&mut imps, file.imports.len(), file.imports.iter().map(|i| Ok([
                pool.id(i.local_name)?, pool.id(i.imported_name)?, pool.id(i.module_path)?, i.line, i.is_reexport.into(),
            ])))?;
            write_refs(&mut refs, file.symbols.len(), file.ref_count(), file.references().map(|r| Ok([
                pool.id(r.target_name)?, pool.opt(r.receiver)?, r.enclosing_idx.unwrap_or(NO_ENCLOSING), r.line_and_flags,
            ])))?;
        }
        put(&mut sym_offsets, to_u32(syms.len(), "too many graph symbols")?);
        put(&mut imp_offsets, to_u32(imps.len(), "too many graph imports")?);
        put(&mut ref_counts, to_u32(file.map_or(0, |f| f.ref_count()), "too many references")?);
        put(&mut ref_offsets, to_u32(refs.len(), "too many graph refs")?);
    }

    let file_of = |doc_id: u32| -> Result<(u32, &ShardGraphFileInput<'_>), &'static str> {
        let base = *base_of.get(&doc_id).ok_or("graph names no doc")?;
        let file = by_base[base as usize].ok_or("by-name entry names a doc with no graph")?;
        Ok((base, file))
    };
    let mut defs = Vec::with_capacity(graph.defs.len());
    for d in &graph.defs {
        let (base, file) = file_of(d.doc_id)?;
        if d.sym_idx as usize >= file.symbols.len() {
            return Err("definition past its file");
        }
        defs.push((pool.id(d.name)?, base, d.sym_idx, [0; 2]));
    }
    let mut sites = Vec::with_capacity(pool.site_count);
    graph.visit_sites(|r| {
        let (base, file) = file_of(r.doc_id)?;
        if r.ref_idx as usize >= file.ref_count() {
            return Err("reference site past its file");
        }
        sites.push((pool.id(r.name)?, base, r.ref_idx, [pool.opt(r.receiver)?, pool.opt(r.import_module_path)?]));
        Ok(())
    })?;
    let mut reexports = Vec::with_capacity(graph.reexports.len());
    for r in &graph.reexports {
        let (base, file) = file_of(r.doc_id)?;
        if r.imp_idx as usize >= file.imports.len() {
            return Err("re-export past its file");
        }
        reexports.push((pool.id(r.name)?, base, r.imp_idx, [0; 2]));
    }
    let pair = |out: &mut Vec<u8>, idx, _| push_varint(out, idx);
    let (defs_index, defs) = by_name(defs, pair, |_, _| Ok(false))?;
    let (sites_index, sites) = by_name(sites, write_site, packed_sites)?;
    let (reexports_index, reexports) = by_name(reexports, pair, |_, _| Ok(false))?;

    let mut ref_frames = Vec::new();
    let mut site_frames = Vec::new();
    let refs = graph_blocks::encode(&ref_offsets, graph_blocks::DOCS, refs.len(), refs.as_slice(), &mut ref_frames)
        .map_err(|_| "invalid graph refs")?;
    let sites = graph_blocks::encode(&sites_index, graph_blocks::GROUPS, sites.len(), sites.as_slice(), &mut site_frames)
        .map_err(|_| "invalid graph sites")?;
    ref_offsets.extend(ref_counts);
    let parts: [Vec<u8>; GRAPH_PARTS] = [
        terms_section(&pool.strings)?,
        has_graph,
        sym_offsets,
        syms,
        imp_offsets,
        imps,
        ref_offsets,
        refs,
        defs_index,
        defs,
        sites_index,
        sites,
        reexports_index,
        reexports,
        ref_frames,
        site_frames,
    ];
    let parts = parts.into_iter().map(write::Part::Bytes).collect();
    Ok((graph_blocks::section(Vec::new(), parts), pool.strings))
}

pub(super) fn symbol_flags(kind: SymbolKind, is_test: bool) -> u32 {
    u32::from((kind_code(kind) & 0x7f) | (u8::from(is_test) << 7))
}

pub(super) fn write_site(out: &mut Vec<u8>, idx: u32, [receiver, module]: [u32; 2]) {
    let tag = (u64::from(idx) << 2) | (u64::from(receiver != 0) << 1) | u64::from(module != 0);
    push_varint_u64(out, tag);
    for id in [receiver, module] {
        if id != 0 {
            push_varint(out, id);
        }
    }
}

// Noncanonical zero cannot prefix a short list. Each block restarts absolutely;
// common same-doc gaps and repeated receiver/module pairs take a single byte.
fn packed_sites(out: &mut Vec<u8>, group: &[Row]) -> Result<bool, &'static str> {
    if group.len() < 5 { return Ok(false); }
    out.extend_from_slice(&[0x80, 0]);
    push_varint(out, to_u32(group.len(), "too many sites")?);
    let mut skip = out.len();
    let payload = skip + (group.len() - 1) / ROW_STRIDE * 4;
    out.resize(payload, 0);
    for (n, block) in group.chunks(ROW_STRIDE).enumerate() {
        if n != 0 {
            let at = to_u32(out.len() - payload, "site block past u32")?;
            out[skip..skip + 4].copy_from_slice(&at.to_le_bytes());
            skip += 4;
        }
        packed_block(out, block);
    }
    Ok(true)
}

pub(super) fn packed_block(out: &mut Vec<u8>, block: &[Row]) {
    let mut prev = None;
    let mut recent = Recent::<[u32; 2], 4>::default();
    for &(_, doc, idx, ids) in block {
        let (delta, gap) = match prev {
            Some((d, i)) if d == doc => (0, idx - i - 1),
            Some((d, _)) => (doc - d, idx),
            None => (doc, idx),
        };
        let code = if ids == [0, 0] { 0 } else { recent.encode(ids) };
        let flags = if code == 0 {
            (u64::from(ids[0] != 0) << 1) | u64::from(ids[1] != 0)
        } else { 3 + u64::from(code) };
        push_varint_u64(out, (u64::from(gap) << 4) | (u64::from(delta != 0) << 3) | flags);
        if delta != 0 { push_varint(out, delta); }
        if code == 0 {
            for id in ids.into_iter().filter(|&id| id != 0) { push_varint(out, id); }
        }
        prev = Some((doc, idx));
    }
}

/// Each name starts a fresh delta stream. In a single doc, encode the gap after the previous index.
fn by_name(
    mut rows: Vec<Row>,
    write_idx: fn(&mut Vec<u8>, u32, [u32; 2]),
    pack: impl Fn(&mut Vec<u8>, &[Row]) -> Result<bool, &'static str>,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    rows.sort_unstable(); // Break ties on the optional ids before deduplicating.
    rows.dedup_by_key(|row| (row.0, row.1, row.2));
    let mut index = Vec::new();
    let mut data = Vec::with_capacity(rows.len() * 2);
    for group in rows.chunk_by(|a, b| a.0 == b.0) {
        put(&mut index, group[0].0);
        put(&mut index, to_u32(data.len(), "too many by-name rows")?);
        if pack(&mut data, group)? {
            continue;
        }
        short_rows(&mut data, group, write_idx, &mut None);
    }
    Ok((index, data))
}

pub(super) fn short_rows(
    out: &mut Vec<u8>, rows: &[Row], write_idx: fn(&mut Vec<u8>, u32, [u32; 2]), prev: &mut Option<(u32, u32)>,
) {
    for &(_, doc, idx, ids) in rows {
        let (delta, value) = match *prev {
            Some((d, i)) if d == doc => (0, idx - i - 1),
            Some((d, _)) => (doc - d, idx),
            None => (doc, idx),
        };
        push_varint(out, delta);
        write_idx(out, value, ids);
        *prev = Some((doc, idx));
    }
}
