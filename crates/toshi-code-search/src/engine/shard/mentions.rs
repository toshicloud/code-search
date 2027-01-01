//! v15 caller records. Only the directory and front-coded dictionary are hot.
//! The seal includes SHA-256 commitments to the blocks, checked on demand.
use super::scratch::{BlockSlot, Frame};
use super::*;
use crate::engine::caller_check::facts;
use std::io::{self, Write};
use std::ops::Range;
use std::sync::Arc;

const DOCS: usize = 16;
const HEADER: usize = 48;

pub(super) struct Encoder {
    directory: Vec<u8>,
    raw: Vec<u8>,
    docs: usize,
    count: usize,
    frames: blocks::Encoder,
}

impl Encoder {
    pub(super) fn new(count: usize) -> Self {
        let blocks = count.div_ceil(DOCS);
        let offsets = HEADER + count * 8;
        let payload = offsets + (blocks + 1) * 4 + blocks * DIGEST_LEN;
        let mut directory = vec![0; offsets];
        directory[..4].copy_from_slice(&(DOCS as u32).to_le_bytes());
        directory[4..8].copy_from_slice(&(blocks as u32).to_le_bytes());
        for (i, off) in [HEADER, offsets, payload].into_iter().enumerate() {
            directory[8 + 8 * i..16 + 8 * i].copy_from_slice(&(off as u64).to_le_bytes());
        }
        Self {
            directory,
            raw: Vec::new(),
            docs: 0,
            count,
            frames: blocks::Encoder::default(),
        }
    }

    /// Queue a completed block, flushing bounded batches in order.
    pub(super) fn push(
        &mut self,
        bytes: &[u8],
        bloom: u64,
        out: &mut impl Write,
    ) -> io::Result<()> {
        let at = HEADER + self.docs * 8;
        self.directory[at..at + 8].copy_from_slice(&bloom.to_le_bytes());
        self.docs += 1;
        push_varint(
            &mut self.raw,
            write::to_u32(bytes.len(), "oversized mention record").map_err(io::Error::other)?,
        );
        if bytes.len() > blocks::MAX_BLOCK.saturating_sub(self.raw.len()) {
            return Err(io::Error::other("oversized mention block"));
        }
        self.raw.extend_from_slice(bytes);
        if self.docs != self.count && !self.docs.is_multiple_of(DOCS) {
            return Ok(());
        }
        self.frames.push(std::mem::take(&mut self.raw), out)
    }

    pub(super) fn finish<W: Write>(
        mut self,
        mut out: W,
        table: Vec<u8>,
        body: impl FnOnce(W) -> io::Result<write::Part>,
    ) -> io::Result<write::Section> {
        let size = self.frames.finish(&mut out, &mut self.directory)?;
        let table_at = (self.directory.len() + size) as u64;
        self.directory[32..40].copy_from_slice(&table_at.to_le_bytes());
        self.directory[40..48].copy_from_slice(&(table.len() as u64).to_le_bytes());
        let mut section = write::Section::from(self.directory);
        section.push_cold(body(out)?);
        section.push(write::Part::Bytes(table));
        Ok(section)
    }
}

#[derive(Clone)]
pub(super) struct Directory {
    bloom: usize,
    pub(super) frames: blocks::Directory,
    pub(super) names: front::StringTable,
    count: usize,
}

impl Directory {
    pub(super) fn open(data: &[u8], (start, len): (usize, usize), count: usize) -> Option<Self> {
        let bytes = slice_at(data, start, len)?;
        let blocks = count.div_ceil(DOCS);
        let offsets = HEADER.checked_add(count.checked_mul(8)?)?;
        let hashes = offsets.checked_add((blocks + 1).checked_mul(4)?)?;
        let payload = hashes.checked_add(blocks.checked_mul(DIGEST_LEN)?)?;
        let table = usize_at(bytes, 32)?;
        let table_len = usize_at(bytes, 40)?;
        if u32_at(bytes, 0)? as usize != DOCS
            || u32_at(bytes, 4)? as usize != blocks
            || usize_at(bytes, 8)? != HEADER
            || usize_at(bytes, 16)? != offsets
            || usize_at(bytes, 24)? != payload
            || payload > table
            || table.checked_add(table_len)? != len
            || u32_at(bytes, offsets)? != 0
        {
            return None;
        }
        Some(Self {
            bloom: start + HEADER,
            frames: blocks::Directory::open(
                data,
                start + offsets,
                blocks,
                start + payload..start + table,
            )?,
            count,
            names: front::StringTable::open(data, start + table, table_len)?,
        })
    }

    pub(super) fn may_contain(&self, data: &[u8], doc: u32, ids: &[u32]) -> Option<bool> {
        if doc as usize >= self.count {
            return None;
        }
        let bloom = u64_at(data, self.bloom + doc as usize * 8)?;
        // None requests the text path; a saturated clean filter must still be decoded.
        (bloom != 0).then(|| {
            bloom == u64::MAX
                || ids.iter().any(|&id| {
                    let mask = facts::bloom_mask(id);
                    bloom & mask == mask
                })
        })
    }

    fn decode(&self, data: &[u8], block: usize) -> Option<Block> {
        let raw = self.frames.decode(data, block)?;
        let mut spans = Vec::new();
        let mut pos = 0;
        for _ in 0..DOCS.min(self.count - block * DOCS) {
            let len = read_varint(&raw, &mut pos)? as usize;
            let end = pos.checked_add(len)?;
            if end > raw.len() {
                return None;
            }
            spans.push(pos..end);
            pos = end;
        }
        (pos == raw.len()).then_some(Block { raw, spans })
    }

    pub(super) fn get<'a>(
        &self,
        data: &[u8],
        id: u32,
        shard: u64,
        blocks: &BlockSlot<Block>,
        cache: &'a mut Cache,
    ) -> Option<&'a [u8]> {
        let doc = id as usize;
        if doc >= self.count {
            return None;
        }
        let number = doc / DOCS;
        cache.0 = blocks.get(shard, number, || self.decode(data, number));
        let block = cache.0.as_ref()?;
        block.raw.get(block.spans.get(doc % DOCS)?.clone())
    }
}

#[derive(Debug, Default)]
pub(super) struct Block {
    raw: Vec<u8>,
    spans: Vec<Range<usize>>,
}

impl Frame for Block {
    fn bytes(&self) -> usize {
        self.raw.capacity() + self.spans.capacity() * size_of::<Range<usize>>()
    }
}

/// Pin the current borrow even if another reader evicts or clears the frame.
#[derive(Default)]
pub(in crate::engine) struct Cache(Option<Arc<Block>>);

#[cfg(test)]
impl Cache {
    pub(in crate::engine) fn probed(&self) -> bool {
        self.0.is_some()
    }
}
