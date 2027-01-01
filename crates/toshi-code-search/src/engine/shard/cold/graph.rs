//! Only the compact string pool spans documents. Replay numeric records once
//! after assigning lexical ids; reuse the posting budget for the inverse index.
use std::io::{self, BufReader, Read, Write};

use super::super::write::{Part, Section};
use super::super::{
    ROW_STRIDE, front, graph_blocks, graph_write as wire, push_varint,
};
use super::runs::{Encoder, Merge, Row, Runs, Spill, varint, word};
use crate::engine::graph::{SymId, SymPool};
use crate::engine::ast_arena::CompactAstAnalysis;
use crate::shard_store::IndexShardStore;

pub(super) struct GraphSpill {
    pool: SymPool,
    records: Spill,
    budget: usize,
}

fn narrow(n: usize) -> io::Result<u32> {
    n.try_into().map_err(io::Error::other)
}

fn words(out: &mut impl Write, values: impl IntoIterator<Item = u32>) -> io::Result<()> {
    for value in values {
        varint(out, value)?;
    }
    Ok(())
}

impl GraphSpill {
    pub fn new(store: &dyn IndexShardStore, budget: usize) -> io::Result<Self> {
        Ok(Self {
            pool: SymPool::default(),
            records: Spill::new(store)?,
            budget,
        })
    }

    pub fn push(&mut self, analysis: Option<&CompactAstAnalysis>, path: &str) -> io::Result<()> {
        let out = &mut self.records.out;
        let Some(file) = analysis.filter(|file| !file.is_empty()) else {
            return varint(out, 0);
        };
        let pool = &mut self.pool;
        let opt = |s: Option<SymId>| s.map_or(0, SymId::get);
        varint(out, narrow(file.symbols.len() + 1)?)?;
        for symbol in &file.symbols {
            let s = pool.compact_arena_symbol(file, symbol);
            words(out, [
                s.name.get(), opt(s.container), wire::symbol_flags(s.kind, s.is_test),
                s.start_line, s.end_line,
            ])?;
        }
        varint(out, narrow(file.imports.len())?)?;
        for import in &file.imports {
            let i = pool.compact_arena_import(file, import);
            words(out, [
                i.local_name.get(), i.imported_name.get(), i.module_path.get(),
                i.line, i.is_reexport.into(),
            ])?;
        }
        varint(out, narrow(file.refs.len())?)?;
        for site in &file.refs {
            let r = pool.compact_arena_ref(file, site);
            words(out, [
                r.target_name.get(), opt(r.receiver), r.enclosing_idx.wrapping_add(1), r.line_and_flags,
            ])?;
        }
        // The inverse index is sorted on replay. Emit sites directly, including
        // alias keys, instead of building three temporary maps per document.
        pool.visit_arena_sites(path, file, |name, idx, receiver, module| {
            words(out, [name.get(), idx, opt(receiver), opt(module)])
        })?;
        varint(out, 0)?;
        for (idx, import) in file.imports.iter().enumerate().filter(|(_, i)| i.is_reexport) {
            if let Some(key) = pool.reexport_key(file.str(import.imported_name)) {
                words(out, [key.get(), narrow(idx)?])?;
            }
        }
        varint(out, 0)
    }

    pub(super) fn name_order(&self) -> Vec<u32> {
        let mut ids = (1..=self.pool.count() as u32).collect::<Vec<_>>();
        ids.sort_unstable_by_key(|&id| self.name(id));
        ids
    }

    pub(super) fn name(&self, id: u32) -> &str {
        self.pool.resolve_u32(id).expect("graph string")
    }

    pub fn encode(self, store: &dyn IndexShardStore, docs: usize, order: Vec<u32>) -> io::Result<Section> {
        let (offsets, dictionary, ids) = dictionary(store, self.pool, order)?;
        let mut input = BufReader::new(self.records.finish(store)?);
        let mut ref_counts = Vec::with_capacity(docs * 4);
        let mut present = vec![0u8; docs.div_ceil(8)];
        let mut files = [
            Stream::new(store)?,
            Stream::new(store)?,
            Stream::new(store)?,
        ];
        let mut rows = Runs::<Named>::new(self.budget);
        let mut buf = Vec::new();
        let mut symbols = Vec::new();
        let mut imports = Vec::new();
        let mut refs = Vec::new();
        for doc in 0..docs {
            let count = word(&mut input)?;
            for stream in &mut files {
                stream.offset()?;
            }
            if count == 0 {
                ref_counts.extend_from_slice(&0u32.to_le_bytes());
                continue;
            }
            present[doc / 8] |= 1 << (doc % 8);
            let doc = doc as u32;
            symbols.clear();
            for idx in 0..count - 1 {
                let [name, container, flags, start, end] = read(&mut input)?;
                let name = ids[name as usize];
                symbols.push([name, ids[container as usize], flags, start, end]);
                rows.push(store, Named(DEFS, (name, doc, idx, [0; 2])))?;
            }
            imports.clear();
            for _ in 0..word(&mut input)? {
                let [local, imported, module, line, flag] = read(&mut input)?;
                imports.push([
                    ids[local as usize],
                    ids[imported as usize],
                    ids[module as usize],
                    line,
                    flag,
                ]);
            }
            refs.clear();
            for _ in 0..word(&mut input)? {
                let [target, receiver, enclosing, flags] = read(&mut input)?;
                refs.push([
                    ids[target as usize],
                    ids[receiver as usize],
                    enclosing.wrapping_sub(1),
                    flags,
                ]);
            }
            buf.clear();
            wire::write_symbols(&mut buf, symbols.len(), symbols.iter().copied().map(Ok))
                .map_err(io::Error::other)?;
            files[0].data.append(&buf)?;
            buf.clear();
            wire::write_imports(&mut buf, imports.len(), imports.iter().copied().map(Ok))
                .map_err(io::Error::other)?;
            files[1].data.append(&buf)?;
            buf.clear();
            wire::write_refs(
                &mut buf,
                symbols.len(),
                refs.len(),
                refs.iter().copied().map(Ok),
            )
            .map_err(io::Error::other)?;
            files[2].data.append(&buf)?;
            ref_counts.extend_from_slice(&narrow(refs.len())?.to_le_bytes());

            loop {
                let name = word(&mut input)?;
                if name == 0 {
                    break;
                }
                let name = ids[name as usize];
                let [idx, recv, module] = read(&mut input)?;
                rows.push(store, Named(SITES, (name, doc, idx, [ids[recv as usize], ids[module as usize]])))?;
            }
            loop {
                let name = word(&mut input)?;
                if name == 0 {
                    break;
                }
                rows.push(
                    store,
                    Named(
                        EXPORTS,
                        (ids[name as usize], doc, word(&mut input)?, [0; 2]),
                    ),
                )?;
            }
        }
        drop(ids);
        rows.flush(store)?;
        let mut parts = vec![dictionary, Part::Bytes(present)];
        let [symbols, imports, mut refs] = files;
        for mut file in [symbols, imports] {
            file.offset()?;
            file.finish(store, &mut parts)?;
        }
        refs.offset()?;
        let ref_frames = refs.compress(store, &mut parts, graph_blocks::DOCS, ref_counts)?;
        let mut merge = rows.merge(store)?;
        by_name(store, &mut merge, DEFS)?.finish(store, &mut parts)?;
        let sites = by_name(store, &mut merge, SITES)?;
        let site_frames = sites.compress(store, &mut parts, graph_blocks::GROUPS, Vec::new())?;
        by_name(store, &mut merge, EXPORTS)?.finish(store, &mut parts)?;
        parts.extend([ref_frames, site_frames]);
        Ok(graph_blocks::section(offsets, parts))
    }
}

fn read<const N: usize>(input: &mut impl Read) -> io::Result<[u32; N]> {
    let mut values = [0; N];
    for value in &mut values {
        *value = word(input)?;
    }
    Ok(values)
}

fn dictionary(store: &dyn IndexShardStore, pool: SymPool, order: Vec<u32>) -> io::Result<(Vec<u8>, Part, Vec<u32>)> {
    let count = narrow(pool.count())?;
    let text = |id| pool.resolve_u32(id).expect("graph string");
    let mut ids = vec![0; pool.count() + 1];
    let mut data = Spill::new(store)?;
    let mut buf = Vec::new();
    let mut prev = "";
    let base = 4 + 4 * order.len().div_ceil(front::RESTART);
    let mut offsets = count.to_le_bytes().to_vec();
    for (i, id) in order.into_iter().enumerate() {
        ids[id as usize] = (i + 1) as u32;
        if i.is_multiple_of(front::RESTART) {
            offsets.extend_from_slice(&narrow(base + data.len)?.to_le_bytes());
        }
        buf.clear();
        let name = text(id);
        front::append_term(&mut buf, i, prev, name).map_err(io::Error::other)?;
        data.append(&buf)?;
        prev = name;
    }
    Ok((offsets, data.part(store)?, ids))
}

struct Stream {
    index: Spill,
    data: Spill,
}

impl Stream {
    fn new(store: &dyn IndexShardStore) -> io::Result<Self> {
        Ok(Self {
            index: Spill::new(store)?,
            data: Spill::new(store)?,
        })
    }

    fn offset(&mut self) -> io::Result<()> {
        self.index.append(&narrow(self.data.len)?.to_le_bytes())
    }

    fn compress(self, store: &dyn IndexShardStore, parts: &mut Vec<Part>, stride: usize, counts: Vec<u8>) -> io::Result<Part> {
        let mut index = Vec::with_capacity(self.index.len + counts.len());
        self.index.finish(store)?.read_to_end(&mut index)?;
        let mut frames = Spill::new(store)?;
        let len = self.data.len;
        let raw = self.data.finish(store)?;
        let directory = graph_blocks::encode(&index, stride, len, raw, &mut frames)?;
        index.extend(counts);
        parts.extend([Part::Bytes(index), Part::Bytes(directory)]);
        frames.part(store)
    }

    fn finish(self, store: &dyn IndexShardStore, parts: &mut Vec<Part>) -> io::Result<()> {
        parts.push(self.index.part(store)?);
        parts.push(self.data.part(store)?);
        Ok(())
    }
}

const DEFS: u8 = 0;
const SITES: u8 = 1;
const EXPORTS: u8 = 2;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Named(u8, wire::Row);

impl Row for Named {
    type Head = Self;

    fn sort(rows: &mut [Self], _: &SymPool) {
        rows.sort_unstable();
    }

    fn encode(self, _: &SymPool, writer: &mut Encoder<'_>) -> io::Result<()> {
        Self::reencode(&self, writer)
    }

    fn reencode(
        &Self(kind, (name, doc, idx, [recv, module])): &Self,
        writer: &mut Encoder<'_>,
    ) -> io::Result<()> {
        words(writer.out, [kind.into(), name, doc, idx, recv, module])
    }

    fn decode(head: &mut Self, _: &mut u32, input: &mut impl Read) -> io::Result<()> {
        let [kind, name, doc, idx, recv, module] = read(input)?;
        *head = Self(kind as u8, (name, doc, idx, [recv, module]));
        Ok(())
    }
}

fn by_name(store: &dyn IndexShardStore, merge: &mut Merge<Named>, kind: u8) -> io::Result<Stream> {
    let mut stream = Stream::new(store)?;
    let mut block = Vec::with_capacity(ROW_STRIDE);
    let mut buf = Vec::new();
    while let Some(&Named(_, (name, ..))) = merge.peek().filter(|row| row.0 == kind) {
        stream.index.append(&name.to_le_bytes())?;
        stream.offset()?;
        let mut prev = None;
        let mut seen = None;
        let mut count = 0;
        let mut overflow = None;
        block.clear();
        while let Some(&Named(_, row)) = merge.peek().filter(|r| (r.0, r.1.0) == (kind, name)) {
            merge.advance()?;
            if seen == Some((row.1, row.2)) {
                continue;
            }
            seen = Some((row.1, row.2));
            if block.len() == ROW_STRIDE {
                buf.clear();
                if kind == SITES {
                    // A hot name may span the entire corpus. Stage its skip
                    // offsets and payload separately, never all its rows.
                    let stages = match &mut overflow {
                        Some(s) => s,
                        None => overflow.insert(Stream::new(store)?),
                    };
                    wire::packed_block(&mut buf, &block);
                    stages.data.append(&buf)?;
                    stages.offset()?;
                } else {
                    wire::short_rows(&mut buf, &block, |out, i, _| push_varint(out, i), &mut prev);
                    stream.data.append(&buf)?;
                }
                block.clear();
            }
            block.push(row);
            count += 1;
        }
        buf.clear();
        if kind != SITES {
            wire::short_rows(&mut buf, &block, |out, i, _| push_varint(out, i), &mut prev);
        } else if count < 5 {
            wire::short_rows(&mut buf, &block, wire::write_site, &mut prev);
        } else {
            buf.extend_from_slice(&[0x80, 0]);
            push_varint(&mut buf, narrow(count)?);
            if let Some(stages) = overflow {
                stream.data.append(&buf)?;
                stream.data.extend(store, stages.index)?;
                stream.data.extend(store, stages.data)?;
                buf.clear();
            }
            wire::packed_block(&mut buf, &block);
        }
        stream.data.append(&buf)?;
    }
    Ok(stream)
}
