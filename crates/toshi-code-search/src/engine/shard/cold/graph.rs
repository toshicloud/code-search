//! Only the compact string pool spans documents. Replay numeric records once
//! after assigning lexical ids; reuse the posting budget for the inverse index.
use std::io::{self, BufReader, Read, Write};

use super::super::write::{Part, Section};
use super::super::{
    GRAPH_HEADER_LEN, GRAPH_PARTS, ROW_STRIDE, front, graph_write as wire, push_varint,
};
use super::runs::{Encoder, Merge, Row, Runs, Spill, varint, word};
use crate::engine::graph::{CallGraph, SymId, SymPool};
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

    pub fn push(&mut self, local: &CallGraph, path: &str) -> io::Result<()> {
        let out = &mut self.records.out;
        let Some(file) = local.file_entry(path) else {
            return varint(out, 0);
        };
        // Map each local string just once, including resolved alias/module
        // spellings which may occur only in the inverse index.
        let mut ids = Vec::with_capacity(local.pool().count() + 1);
        ids.push(0);
        for id in 1..=narrow(local.pool().count())? {
            let text = local.pool().resolve_u32(id).expect("local pool id");
            ids.push(self.pool.intern(text).get());
        }
        let id = |s: SymId| ids[s.get() as usize];
        let opt = |s: Option<SymId>| s.map_or(0, id);
        varint(out, narrow(file.symbols.len() + 1)?)?;
        for s in &file.symbols {
            words(
                out,
                [
                    id(s.name),
                    opt(s.container),
                    wire::symbol_flags(s.kind, s.is_test),
                    s.start_line,
                    s.end_line,
                ],
            )?;
        }
        varint(out, narrow(file.imports.len())?)?;
        for i in &file.imports {
            words(
                out,
                [
                    id(i.local_name),
                    id(i.imported_name),
                    id(i.module_path),
                    i.line,
                    i.is_reexport.into(),
                ],
            )?;
        }
        varint(out, narrow(file.refs.len())?)?;
        for r in &file.refs {
            words(
                out,
                [
                    id(r.target_name),
                    opt(r.receiver),
                    r.enclosing_idx.wrapping_add(1),
                    r.line_and_flags,
                ],
            )?;
        }
        for (name, sites) in local.refs_by_name_iter() {
            words(out, [id(name), narrow(sites.len())?])?;
            for site in sites {
                words(
                    out,
                    [
                        site.ref_idx,
                        opt(site.receiver),
                        opt(site.import_module_path),
                    ],
                )?;
            }
        }
        varint(out, 0)?;
        for (name, exports) in local.reexports_by_name_iter() {
            for &(_, imp) in exports {
                words(out, [id(name), imp])?;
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

            loop {
                let name = word(&mut input)?;
                if name == 0 {
                    break;
                }
                let name = ids[name as usize];
                for _ in 0..word(&mut input)? {
                    let [idx, recv, module] = read(&mut input)?;
                    rows.push(
                        store,
                        Named(
                            SITES,
                            (name, doc, idx, [ids[recv as usize], ids[module as usize]]),
                        ),
                    )?;
                }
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
        for mut file in files {
            file.offset()?;
            file.finish(store, &mut parts)?;
        }
        let mut merge = rows.merge(store)?;
        for kind in [DEFS, SITES, EXPORTS] {
            by_name(store, &mut merge, kind)?.finish(store, &mut parts)?;
        }
        debug_assert_eq!(parts.len(), GRAPH_PARTS);
        let mut header = Vec::with_capacity(GRAPH_HEADER_LEN);
        let mut offset = GRAPH_HEADER_LEN as u64;
        for (i, part) in parts.iter().enumerate() {
            let mut len = match part {
                Part::Bytes(bytes) => bytes.len(),
                Part::Scratch(_, len) => *len,
            } as u64;
            if i == 0 {
                len += offsets.len() as u64;
            }
            header.extend_from_slice(&offset.to_le_bytes());
            header.extend_from_slice(&len.to_le_bytes());
            offset += len;
        }
        let mut section = Section::from(header);
        section.push(Part::Bytes(offsets));
        for part in parts {
            section.push(part);
        }
        Ok(section)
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
