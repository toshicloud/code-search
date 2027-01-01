//! v15 caller records. Only the directory and front-coded dictionary are hot.
//! The seal includes SHA-256 commitments to the blocks, checked on demand.
use super::*;
use crate::engine::caller_check::facts;
use crate::sha256::sha256_bytes;
use miniz_oxide::{deflate::compress_to_vec, inflate::decompress_to_vec_with_limit};
use std::ops::Range;

const DOCS: usize = 16;
const HEADER: usize = 48;
const MAX_BLOCK: usize = 32 * 1024 * 1024;

pub(super) struct Encoder {
    directory: Vec<u8>,
    raw: Vec<u8>,
    docs: usize,
    count: usize,
    size: u32,
}

impl Encoder {
    pub(super) fn new(count: usize) -> Self {
        let blocks = count.div_ceil(DOCS);
        let offsets = HEADER + count * 8;
        let payload = offsets + (blocks + 1) * 4 + blocks * DIGEST_LEN;
        let mut directory = vec![0; payload];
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
            size: 0,
        }
    }

    /// Return a completed block to stream into memory or a scratch file.
    pub(super) fn push(&mut self, bytes: &[u8], bloom: u64) -> Result<Option<Vec<u8>>, &'static str> {
        let at = HEADER + self.docs * 8;
        self.directory[at..at + 8].copy_from_slice(&bloom.to_le_bytes());
        let block = self.docs / DOCS;
        self.docs += 1;
        push_varint(
            &mut self.raw,
            write::to_u32(bytes.len(), "oversized mention record")?,
        );
        self.raw.extend_from_slice(bytes);
        if self.docs != self.count && !self.docs.is_multiple_of(DOCS) {
            return Ok(None);
        }
        let mut frame = vec![0];
        if self.raw.len() > MAX_BLOCK {
            return Err("oversized mention block");
        }
        if self.raw.len() > DOCS {
            let compressed = compress_to_vec(&self.raw, 1);
            if compressed.len() < self.raw.len() {
                frame[0] = 1;
                push_varint(&mut frame, self.raw.len() as u32);
                frame.extend_from_slice(&compressed);
            }
        }
        if frame[0] == 0 {
            frame.extend_from_slice(&self.raw);
        }
        self.raw.clear();
        self.size = self
            .size
            .checked_add(write::to_u32(frame.len(), "oversized block")?)
            .ok_or("mentions past u32")?;
        let offsets = HEADER + self.count * 8;
        let end = offsets + (block + 1) * 4;
        self.directory[end..end + 4].copy_from_slice(&self.size.to_le_bytes());
        let hash = offsets + (self.count.div_ceil(DOCS) + 1) * 4 + block * DIGEST_LEN;
        self.directory[hash..hash + DIGEST_LEN].copy_from_slice(&sha256_bytes(&frame));
        Ok(Some(frame))
    }

    pub(super) fn finish(mut self, body: write::Part, table: Vec<u8>) -> write::Section {
        let table_at = self.directory.len() as u64 + u64::from(self.size);
        self.directory[32..40].copy_from_slice(&table_at.to_le_bytes());
        self.directory[40..48].copy_from_slice(&(table.len() as u64).to_le_bytes());
        let mut section = write::Section::from(self.directory);
        section.push(body);
        section.push(write::Part::Bytes(table));
        section
    }
}

#[derive(Clone)]
pub(super) struct Directory {
    bloom: usize,
    offsets: usize,
    hashes: usize,
    pub(super) payload: Range<usize>,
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
        let mut last = 0;
        for i in 1..=blocks {
            let next = u32_at(bytes, offsets + i * 4)? as usize;
            if next <= last || next > table - payload {
                return None;
            }
            last = next;
        }
        if last != table - payload {
            return None;
        }
        Some(Self {
            bloom: start + HEADER,
            offsets: start + offsets,
            hashes: start + hashes,
            payload: start + payload..start + table,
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
        let at = self.offsets + block * 4;
        let start = u32_at(data, at)? as usize;
        let end = u32_at(data, at + 4)? as usize;
        let frame = data.get(self.payload.clone())?.get(start..end)?;
        let digest = slice_at(data, self.hashes + block * DIGEST_LEN, DIGEST_LEN)?;
        if sha256_bytes(frame) != digest {
            return None;
        }
        let (&flag, body) = frame.split_first()?;
        let raw = match flag {
            0 if body.len() <= MAX_BLOCK => body.to_vec(),
            1 => {
                let mut pos = 0;
                let len = read_varint(body, &mut pos)? as usize;
                if len == 0 || len > MAX_BLOCK {
                    return None;
                }
                let raw = decompress_to_vec_with_limit(body.get(pos..)?, len).ok()?;
                if raw.len() != len {
                    return None;
                }
                raw
            }
            _ => return None,
        };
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

    pub(super) fn get<'a>(&self, data: &[u8], id: u32, cache: &'a mut Cache) -> Option<&'a [u8]> {
        let doc = id as usize;
        if doc >= self.count {
            return None;
        }
        let block = doc / DOCS;
        if cache.number != Some(block) {
            cache.value = self.decode(data, block);
            cache.number = Some(block);
        }
        let block = cache.value.as_ref()?;
        block.raw.get(block.spans.get(doc % DOCS)?.clone())
    }
}

struct Block {
    raw: Vec<u8>,
    spans: Vec<Range<usize>>,
}

/// Single-shard scratch, owned by a census or reseal worker, never the shard.
#[derive(Default)]
pub(in crate::engine) struct Cache {
    number: Option<usize>,
    value: Option<Block>,
}

#[cfg(test)]
impl Cache {
    pub(in crate::engine) fn probed(&self) -> bool {
        self.number.is_some()
    }
}

pub(super) fn seal(data: &[u8], payload: Range<usize>) -> [u8; DIGEST_LEN] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(&data[..payload.start]);
    hash.update(&data[payload.end..]);
    hash.finalize().into()
}
