//! Safe scalar BP128 block-packed integer compression for posting lists with `df >= 128`.
//!
//! Layout for a posting list with `df >= 128` (`num_blocks = df / 128`, `rem = df % 128`):
//! - Skip table: `num_blocks` entries of `(last_doc: u32 LE, block_end_off: u32 LE)`, where
//!   `block_end_off` is relative to the start of the packed blocks region immediately after the skip table.
//! - Packed blocks: `num_blocks` full 128-element blocks.
//!   - Doc-only block (`SEC_TRIGRAMS`): `doc_width: u8` (`<= 32`), then `16 * doc_width` packed bytes.
//!   - Field `(doc, tf)` block (`SEC_FIELDS`): `doc_width: u8`, `16 * doc_width` packed bytes,
//!     `tf_width: u8`, `16 * tf_width` packed bytes, then the block's maximum TF (LEB128).
//! - Tail: `rem` entries encoded as LEB128 varints (doc gaps as `doc - prev - 1`, and raw `tf` for fields).
//!
//! Doc gap convention: the very first doc ID of the whole list is stored as `doc`; every subsequent doc ID
//! is strictly greater than `prev`, so we store `doc - prev - 1` (0 for consecutive docs).

use super::{read_varint, u32_at, push_varint};

/// Number of integers in each BP128 bitpacked block.
pub(super) const BP128_BLOCK_SIZE: usize = 128;
/// Bytes per skip table entry: `(last_doc: u32 LE, block_end_off: u32 LE)`.
const SKIP_ENTRY_LEN: usize = 8;

/// Minimum bit width (`0..=32`) required to represent every element of `values`.
#[inline]
pub(super) fn bit_width(values: &[u32; BP128_BLOCK_SIZE]) -> u8 {
    let mut or_all = 0u32;
    for &v in values {
        or_all |= v;
    }
    (32 - or_all.leading_zeros()) as u8
}

/// Exact packed byte length of a 128-integer block at `width` bits per integer (`128 * width / 8`).
#[inline]
pub(super) const fn packed_bytes(width: u8) -> usize {
    (width as usize) * 16
}

/// Pack 128 `u32` values using `width` bits per value (`width <= 32`) with pure safe scalar arithmetic.
pub(super) fn pack_128(values: &[u32; BP128_BLOCK_SIZE], width: u8, out: &mut Vec<u8>) {
    debug_assert!(width <= 32);
    if width == 0 {
        return;
    }
    if width == 32 {
        out.reserve(512);
        for &v in values {
            out.extend_from_slice(&v.to_le_bytes());
        }
        return;
    }
    let w = u32::from(width);
    let mask = (1u64 << w) - 1;
    out.reserve(packed_bytes(width));
    let mut acc = 0u64;
    let mut bits = 0u32;
    for &v in values {
        acc |= (u64::from(v) & mask) << bits;
        bits += w;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    debug_assert_eq!(bits, 0);
}

/// Unpack 128 `u32` values of `width` bits per value (`width <= 32`) into `out`, returning bytes consumed.
pub(super) fn unpack_128(bytes: &[u8], width: u8, out: &mut [u32; BP128_BLOCK_SIZE]) -> Option<usize> {
    if width > 32 {
        return None;
    }
    let need = packed_bytes(width);
    let src = bytes.get(..need)?;
    if width == 0 {
        out.fill(0);
        return Some(0);
    }
    if width == 32 {
        for (dst, &chunk) in out.iter_mut().zip(src.as_chunks::<4>().0) {
            *dst = u32::from_le_bytes(chunk);
        }
        return Some(need);
    }
    let w = u32::from(width);
    let mask = (1u64 << w) - 1;
    let mut acc = 0u64;
    let mut bits = 0u32;
    let mut idx = 0usize;
    for dst in out.iter_mut() {
        while bits < w {
            acc |= u64::from(*src.get(idx)?) << bits;
            idx += 1;
            bits += 8;
        }
        *dst = (acc & mask) as u32;
        acc >>= w;
        bits -= w;
    }
    Some(need)
}

/// Encode a strictly ascending list of `docs` (`docs.len() >= 128`) as BP128 blocks + skip table + varint tail.
pub(super) fn encode_doc_list(docs: &[u32], out: &mut Vec<u8>) -> Result<(), &'static str> {
    if docs.len() < BP128_BLOCK_SIZE {
        return Err("bp128 doc list shorter than 128");
    }
    let num_blocks = docs.len() / BP128_BLOCK_SIZE;
    let skip_start = out.len();
    out.resize(skip_start + num_blocks * SKIP_ENTRY_LEN, 0);
    let blocks_start = out.len();

    let mut gaps = [0u32; BP128_BLOCK_SIZE];
    let mut prev: Option<u32> = None;
    for b in 0..num_blocks {
        let block = &docs[b * BP128_BLOCK_SIZE..(b + 1) * BP128_BLOCK_SIZE];
        for (dst, &doc) in gaps.iter_mut().zip(block) {
            *dst = match prev {
                None => doc,
                Some(p) => doc.checked_sub(p).and_then(|d| d.checked_sub(1)).ok_or("non-ascending doc id")?,
            };
            prev = Some(doc);
        }
        let width = bit_width(&gaps);
        out.push(width);
        pack_128(&gaps, width, out);
        let end_off = u32::try_from(out.len() - blocks_start).map_err(|_| "bp128 block offset past u32")?;
        let last_doc = block[BP128_BLOCK_SIZE - 1];
        let at = skip_start + b * SKIP_ENTRY_LEN;
        out[at..at + 4].copy_from_slice(&last_doc.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&end_off.to_le_bytes());
    }
    for &doc in &docs[num_blocks * BP128_BLOCK_SIZE..] {
        let gap = match prev {
            None => doc,
            Some(p) => doc.checked_sub(p).and_then(|d| d.checked_sub(1)).ok_or("non-ascending doc id")?,
        };
        push_varint(out, gap);
        prev = Some(doc);
    }
    Ok(())
}

/// Encode a strictly ascending list of `(doc_id, tf)` pairs (`pairs.len() >= 128`) as BP128 blocks + skip table + varint tail.
pub(super) fn encode_field_list(pairs: &[(u32, u32)], out: &mut Vec<u8>) -> Result<(), &'static str> {
    if pairs.len() < BP128_BLOCK_SIZE {
        return Err("bp128 field list shorter than 128");
    }
    let num_blocks = pairs.len() / BP128_BLOCK_SIZE;
    let skip_start = out.len();
    out.resize(skip_start + num_blocks * SKIP_ENTRY_LEN, 0);
    let blocks_start = out.len();

    let mut gaps = [0u32; BP128_BLOCK_SIZE];
    let mut tfs = [0u32; BP128_BLOCK_SIZE];
    let mut prev: Option<u32> = None;
    for b in 0..num_blocks {
        let block = &pairs[b * BP128_BLOCK_SIZE..(b + 1) * BP128_BLOCK_SIZE];
        for ((g, t), &(doc, tf)) in gaps.iter_mut().zip(tfs.iter_mut()).zip(block) {
            *g = match prev {
                None => doc,
                Some(p) => doc.checked_sub(p).and_then(|d| d.checked_sub(1)).ok_or("non-ascending doc id")?,
            };
            *t = tf;
            prev = Some(doc);
        }
        let doc_width = bit_width(&gaps);
        let tf_width = bit_width(&tfs);
        out.push(doc_width);
        pack_128(&gaps, doc_width, out);
        out.push(tf_width);
        pack_128(&tfs, tf_width, out);
        // Store an actual maximum (including zero), never a sentinel.
        push_varint(out, *tfs.iter().max().expect("full block"));
        let end_off = u32::try_from(out.len() - blocks_start).map_err(|_| "bp128 block offset past u32")?;
        let last_doc = block[BP128_BLOCK_SIZE - 1].0;
        let at = skip_start + b * SKIP_ENTRY_LEN;
        out[at..at + 4].copy_from_slice(&last_doc.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&end_off.to_le_bytes());
    }
    for &(doc, tf) in &pairs[num_blocks * BP128_BLOCK_SIZE..] {
        let gap = match prev {
            None => doc,
            Some(p) => doc.checked_sub(p).and_then(|d| d.checked_sub(1)).ok_or("non-ascending doc id")?,
        };
        push_varint(out, gap);
        push_varint(out, tf);
        prev = Some(doc);
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct SkipTable {
    skip_off: usize,
    blocks_off: usize,
    num_blocks: usize,
    total_tail: usize,
}

impl SkipTable {
    fn open(bytes: &[u8], off: usize, df: u32) -> Option<Self> {
        let df_usize = df as usize;
        if df_usize < BP128_BLOCK_SIZE {
            return None;
        }
        let num_blocks = df_usize / BP128_BLOCK_SIZE;
        let skip_len = num_blocks.checked_mul(SKIP_ENTRY_LEN)?;
        let blocks_off = off.checked_add(skip_len)?;
        if blocks_off > bytes.len() {
            return None;
        }
        Some(Self {
            skip_off: off,
            blocks_off,
            num_blocks,
            total_tail: df_usize % BP128_BLOCK_SIZE,
        })
    }

    #[inline]
    fn entry(&self, bytes: &[u8], block: usize) -> Option<(u32, usize)> {
        let at = self.skip_off.checked_add(block.checked_mul(SKIP_ENTRY_LEN)?)?;
        let last_doc = u32_at(bytes, at)?;
        let end_off = u32_at(bytes, at + 4)? as usize;
        Some((last_doc, end_off))
    }

    #[inline]
    fn block_start(&self, bytes: &[u8], block: usize) -> Option<usize> {
        if block == 0 {
            Some(self.blocks_off)
        } else {
            let (_, prev_end) = self.entry(bytes, block - 1)?;
            self.blocks_off.checked_add(prev_end)
        }
    }

    #[inline]
    fn tail_start(&self, bytes: &[u8]) -> Option<usize> {
        let (_, last_end) = self.entry(bytes, self.num_blocks - 1)?;
        self.blocks_off.checked_add(last_end)
    }

    /// Binary search the first full block whose `last_doc >= target`, returning `num_blocks` if all are `< target`.
    fn first_block_ge(&self, bytes: &[u8], start_block: usize, target: u32) -> Option<usize> {
        let (mut lo, mut hi) = (start_block, self.num_blocks);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (last_doc, _) = self.entry(bytes, mid)?;
            if last_doc < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Some(lo)
    }
}

/// Zero-allocation streaming cursor over a BP128-encoded doc list (`SEC_TRIGRAMS`).
#[derive(Clone, Debug)]
pub(super) struct Bp128DocCursor<'a> {
    bytes: &'a [u8],
    table: SkipTable,
    pos: usize,
    next_block: usize,
    buf: [u32; BP128_BLOCK_SIZE],
    buf_idx: usize,
    buf_len: usize,
    remaining: u32,
    prev: Option<u32>,
}

impl<'a> Bp128DocCursor<'a> {
    pub(super) fn new(bytes: &'a [u8], off: usize, df: u32) -> Option<Self> {
        let table = SkipTable::open(bytes, off, df)?;
        let pos = table.blocks_off;
        Some(Self {
            bytes,
            table,
            pos,
            next_block: 0,
            buf: [0; BP128_BLOCK_SIZE],
            buf_idx: 0,
            buf_len: 0,
            remaining: df,
            prev: None,
        })
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn pos(&self) -> usize {
        self.pos
    }

    fn load_next_block(&mut self) -> Option<()> {
        if self.next_block >= self.table.num_blocks {
            return None;
        }
        let width = *self.bytes.get(self.pos)?;
        let consumed = unpack_128(self.bytes.get(self.pos + 1..)?, width, &mut self.buf)?;
        self.pos = self.pos.checked_add(1)?.checked_add(consumed)?;
        self.next_block += 1;
        self.buf_idx = 0;
        self.buf_len = BP128_BLOCK_SIZE;
        Some(())
    }

    /// Yield the next decoded doc ID, returning `None` on exhaustion or malformed encoding.
    pub(super) fn next_doc(&mut self) -> Option<u32> {
        if self.remaining == 0 {
            return None;
        }
        let gap = if self.buf_idx < self.buf_len {
            let g = self.buf[self.buf_idx];
            self.buf_idx += 1;
            g
        } else if self.next_block < self.table.num_blocks {
            self.load_next_block()?;
            let g = self.buf[0];
            self.buf_idx = 1;
            g
        } else {
            read_varint(self.bytes, &mut self.pos)?
        };
        let doc = decode_gap(self.prev, gap)?;
        self.prev = Some(doc);
        self.remaining -= 1;
        Some(doc)
    }

    /// Advance to the first doc ID `>= target`, skipping full BP128 blocks via the skip table.
    #[allow(dead_code)]
    pub(super) fn skip_to(&mut self, target: u32) -> Option<u32> {
        if self.remaining == 0 {
            return None;
        }
        // Check buffered items first if we already have an unpacked block.
        if self.buf_idx < self.buf_len {
            let cur_block = self.next_block.saturating_sub(1);
            let (last_doc, _) = self.table.entry(self.bytes, cur_block)?;
            if last_doc >= target {
                while let Some(doc) = self.next_doc() {
                    if doc >= target {
                        return Some(doc);
                    }
                }
                return None;
            }
            // Discard rest of current block.
            let skipped = (self.buf_len - self.buf_idx) as u32;
            self.remaining = self.remaining.checked_sub(skipped)?;
            self.buf_idx = self.buf_len;
            self.prev = Some(last_doc);
        }
        if self.next_block < self.table.num_blocks {
            let target_block = self.table.first_block_ge(self.bytes, self.next_block, target)?;
            if target_block > self.next_block {
                let (prev_last, prev_end) = self.table.entry(self.bytes, target_block - 1)?;
                let skip_items = ((target_block - self.next_block) * BP128_BLOCK_SIZE) as u32;
                self.remaining = self.remaining.checked_sub(skip_items)?;
                self.pos = self.table.blocks_off.checked_add(prev_end)?;
                self.prev = Some(prev_last);
                self.next_block = target_block;
            }
        }
        while let Some(doc) = self.next_doc() {
            if doc >= target {
                return Some(doc);
            }
        }
        None
    }

    /// Validate every skip entry, block length, bitwidth, and ascending `< docs` invariant; return end offset.
    pub(super) fn validate(bytes: &'a [u8], off: usize, df: u32, docs: usize) -> Option<usize> {
        let mut cursor = Self::new(bytes, off, df)?;
        let mut prev_end = 0usize;
        let mut prev_last: Option<u32> = None;
        for b in 0..cursor.table.num_blocks {
            let (expected_last, end_off) = cursor.table.entry(bytes, b)?;
            let expected_start = cursor.table.block_start(bytes, b)?;
            if cursor.pos != expected_start || end_off <= prev_end {
                return None;
            }
            let width = *bytes.get(cursor.pos)?;
            if width > 32 {
                return None;
            }
            let expected_block_len = 1usize.checked_add(packed_bytes(width))?;
            if end_off - prev_end != expected_block_len {
                return None;
            }
            let mut last_doc = 0u32;
            for _ in 0..BP128_BLOCK_SIZE {
                let doc = cursor.next_doc()?;
                if doc as usize >= docs {
                    return None;
                }
                last_doc = doc;
            }
            if last_doc != expected_last
                || prev_last.is_some_and(|p| p >= last_doc)
                || cursor.pos != cursor.table.blocks_off.checked_add(end_off)?
            {
                return None;
            }
            prev_end = end_off;
            prev_last = Some(last_doc);
        }
        if cursor.pos != cursor.table.tail_start(bytes)? {
            return None;
        }
        for _ in 0..cursor.table.total_tail {
            let doc = cursor.next_doc()?;
            if doc as usize >= docs {
                return None;
            }
        }
        (cursor.remaining == 0).then_some(cursor.pos)
    }
}

/// Zero-allocation streaming cursor over a BP128-encoded `(doc, tf)` list (`SEC_FIELDS`).
#[derive(Clone, Debug)]
pub(super) struct Bp128FieldCursor<'a> {
    bytes: &'a [u8],
    table: SkipTable,
    pos: usize,
    next_block: usize,
    doc_buf: [u32; BP128_BLOCK_SIZE],
    tf_buf: [u32; BP128_BLOCK_SIZE],
    buf_idx: usize,
    buf_len: usize,
    remaining: u32,
    prev: Option<u32>,
}

impl<'a> Bp128FieldCursor<'a> {
    pub(super) fn new(bytes: &'a [u8], off: usize, df: u32) -> Option<Self> {
        let table = SkipTable::open(bytes, off, df)?;
        let pos = table.blocks_off;
        Some(Self {
            bytes,
            table,
            pos,
            next_block: 0,
            doc_buf: [0; BP128_BLOCK_SIZE],
            tf_buf: [0; BP128_BLOCK_SIZE],
            buf_idx: 0,
            buf_len: 0,
            remaining: df,
            prev: None,
        })
    }

    #[inline]
    pub(super) fn remaining(&self) -> u32 {
        self.remaining
    }

    #[inline]
    pub(super) fn pos(&self) -> usize {
        self.pos
    }

    fn load_next_block(&mut self) -> Option<()> {
        if self.next_block >= self.table.num_blocks {
            return None;
        }
        let doc_width = *self.bytes.get(self.pos)?;
        let doc_bytes = unpack_128(self.bytes.get(self.pos + 1..)?, doc_width, &mut self.doc_buf)?;
        let tf_at = self.pos.checked_add(1)?.checked_add(doc_bytes)?;
        let tf_width = *self.bytes.get(tf_at)?;
        let tf_bytes = unpack_128(self.bytes.get(tf_at + 1..)?, tf_width, &mut self.tf_buf)?;
        self.pos = tf_at.checked_add(1)?.checked_add(tf_bytes)?;
        read_varint(self.bytes, &mut self.pos)?;
        self.next_block += 1;
        self.buf_idx = 0;
        self.buf_len = BP128_BLOCK_SIZE;
        Some(())
    }

    /// Last doc and maximum frequency of the next complete or partially consumed block.
    pub(super) fn block_bound(&self) -> Option<(u32, u32)> {
        let block = self.next_block - usize::from(self.buf_idx < self.buf_len);
        if block >= self.table.num_blocks { return None; }
        let (last, _) = self.table.entry(self.bytes, block)?;
        let at = self.table.block_start(self.bytes, block)?;
        let tf_at = at.checked_add(1 + packed_bytes(*self.bytes.get(at)?))?;
        let mut pos = tf_at.checked_add(1 + packed_bytes(*self.bytes.get(tf_at)?))?;
        Some((last, read_varint(self.bytes, &mut pos)?))
    }

    pub(super) fn next_pair(&mut self) -> Option<(u32, u32)> {
        if self.remaining == 0 {
            return None;
        }
        let (gap, tf) = if self.buf_idx < self.buf_len {
            let pair = (self.doc_buf[self.buf_idx], self.tf_buf[self.buf_idx]);
            self.buf_idx += 1;
            pair
        } else if self.next_block < self.table.num_blocks {
            self.load_next_block()?;
            let pair = (self.doc_buf[0], self.tf_buf[0]);
            self.buf_idx = 1;
            pair
        } else {
            let gap = read_varint(self.bytes, &mut self.pos)?;
            let tf = read_varint(self.bytes, &mut self.pos)?;
            (gap, tf)
        };
        let doc = decode_gap(self.prev, gap)?;
        self.prev = Some(doc);
        self.remaining -= 1;
        Some((doc, tf))
    }

    /// Advance to the first `(doc_id, tf)` with `doc_id >= target`, skipping full BP128 blocks via the skip table.
    #[allow(dead_code)]
    pub(super) fn skip_to(&mut self, target: u32) -> Option<(u32, u32)> {
        if self.remaining == 0 {
            return None;
        }
        if self.buf_idx < self.buf_len {
            let cur_block = self.next_block.saturating_sub(1);
            let (last_doc, _) = self.table.entry(self.bytes, cur_block)?;
            if last_doc >= target {
                while let Some(pair) = self.next_pair() {
                    if pair.0 >= target {
                        return Some(pair);
                    }
                }
                return None;
            }
            let skipped = (self.buf_len - self.buf_idx) as u32;
            self.remaining = self.remaining.checked_sub(skipped)?;
            self.buf_idx = self.buf_len;
            self.prev = Some(last_doc);
        }
        if self.next_block < self.table.num_blocks {
            let target_block = self.table.first_block_ge(self.bytes, self.next_block, target)?;
            if target_block > self.next_block {
                let (prev_last, prev_end) = self.table.entry(self.bytes, target_block - 1)?;
                let skip_items = ((target_block - self.next_block) * BP128_BLOCK_SIZE) as u32;
                self.remaining = self.remaining.checked_sub(skip_items)?;
                self.pos = self.table.blocks_off.checked_add(prev_end)?;
                self.prev = Some(prev_last);
                self.next_block = target_block;
            }
        }
        while let Some(pair) = self.next_pair() {
            if pair.0 >= target {
                return Some(pair);
            }
        }
        None
    }

    /// Validate every skip entry, block length, bitwidth, and ascending `< docs` invariant; return end offset.
    pub(super) fn validate(bytes: &'a [u8], off: usize, df: u32, docs: usize) -> Option<usize> {
        let mut cursor = Self::new(bytes, off, df)?;
        let mut prev_end = 0usize;
        let mut prev_last: Option<u32> = None;
        for b in 0..cursor.table.num_blocks {
            let (expected_last, end_off) = cursor.table.entry(bytes, b)?;
            let expected_start = cursor.table.block_start(bytes, b)?;
            if cursor.pos != expected_start || end_off <= prev_end {
                return None;
            }
            let doc_width = *bytes.get(cursor.pos)?;
            if doc_width > 32 {
                return None;
            }
            let tf_at = cursor.pos.checked_add(1)?.checked_add(packed_bytes(doc_width))?;
            let tf_width = *bytes.get(tf_at)?;
            if tf_width > 32 {
                return None;
            }
            let mut end = tf_at.checked_add(1 + packed_bytes(tf_width))?;
            let bound = read_varint(bytes, &mut end)?;
            if end != cursor.table.blocks_off.checked_add(end_off)? { return None; }
            let mut last_doc = 0u32;
            let mut max_tf = 0;
            for _ in 0..BP128_BLOCK_SIZE {
                let (doc, tf) = cursor.next_pair()?;
                max_tf = max_tf.max(tf);
                if doc as usize >= docs {
                    return None;
                }
                last_doc = doc;
            }
            if max_tf != bound || last_doc != expected_last
                || prev_last.is_some_and(|p| p >= last_doc)
                || cursor.pos != cursor.table.blocks_off.checked_add(end_off)?
            {
                return None;
            }
            prev_end = end_off;
            prev_last = Some(last_doc);
        }
        if cursor.pos != cursor.table.tail_start(bytes)? {
            return None;
        }
        for _ in 0..cursor.table.total_tail {
            let (doc, _) = cursor.next_pair()?;
            if doc as usize >= docs {
                return None;
            }
        }
        (cursor.remaining == 0).then_some(cursor.pos)
    }
}

#[inline]
fn decode_gap(prev: Option<u32>, gap: u32) -> Option<u32> {
    match prev {
        None => Some(gap),
        Some(p) => p.checked_add(gap)?.checked_add(1),
    }
}

#[cfg(test)]
#[path = "bp128_tests.rs"]
mod tests;
