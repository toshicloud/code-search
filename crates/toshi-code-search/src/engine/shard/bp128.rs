//! One (last doc, relative end) skip entry per 1..=128 lanes. A tagged
//! width selects PEF rather than packed gaps. Field blocks append packed
//! TFs and a varint Block-Max bound.
use super::{pef, push_varint, read_varint, u32_at};

pub(super) const MIN_DF: usize = 16;
pub(super) const BP128_BLOCK_SIZE: usize = 128;
const SKIP_ENTRY_LEN: usize = 8;

fn bit_width(values: &[u32]) -> u8 {
    (32 - values.iter().fold(0u32, |acc, v| acc | v).leading_zeros()) as u8
}

pub(super) fn packed_len(count: usize, width: u8) -> usize {
    (count * width as usize).div_ceil(8)
}

pub(super) fn pack(values: impl Iterator<Item = u32>, width: u8, out: &mut Vec<u8>) {
    if width == 0 {
        return;
    }
    let mask = (1u64 << width) - 1;
    let (mut acc, mut bits) = (0u64, 0);
    for v in values {
        acc |= (u64::from(v) & mask) << bits;
        bits += width;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push(acc as u8);
    }
}

#[inline]
pub(super) fn lane(data: &[u8], width: u8, i: usize) -> Option<u32> {
    if width == 0 {
        return Some(0);
    }
    if width > 32 {
        return None;
    }
    let bit = i * width as usize;
    let src = data.get(bit / 8..)?;
    let word = if let Some((chunk, _)) = src.split_first_chunk::<8>() {
        u64::from_le_bytes(*chunk)
    } else {
        if src.len() * 8 < bit % 8 + width as usize {
            return None;
        }
        let mut chunk = [0; 8];
        chunk[..src.len()].copy_from_slice(src);
        u64::from_le_bytes(chunk)
    };
    Some(((word >> (bit % 8)) & ((1u64 << width) - 1)) as u32)
}

fn encode<const FIELD: bool>(
    df: usize,
    at: impl Fn(usize) -> (u32, u32),
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    if df < MIN_DF {
        return Err("short block list");
    }
    let skip = out.len();
    let blocks = df.div_ceil(BP128_BLOCK_SIZE);
    out.resize(skip + blocks * SKIP_ENTRY_LEN, 0);
    let start = out.len();
    let mut next = Some(0);
    let mut docs = [0; BP128_BLOCK_SIZE];
    let mut gaps = [0; BP128_BLOCK_SIZE];
    let mut tfs = [0; BP128_BLOCK_SIZE];
    for b in 0..blocks {
        let first = b * BP128_BLOCK_SIZE;
        let count = (df - first).min(BP128_BLOCK_SIZE);
        let base = next.ok_or("doc overflow")?;
        for i in 0..count {
            let (doc, tf) = at(first + i);
            docs[i] = doc;
            gaps[i] = doc
                .checked_sub(next.ok_or("doc overflow")?)
                .ok_or("non-ascending doc id")?;
            next = doc.checked_add(1);
            tfs[i] = tf;
        }
        let last = docs[count - 1];
        let width = bit_width(&gaps[..count]);
        let partition = pef::Partition::new(base, last, count).ok_or("invalid partition")?;
        if partition.len() < packed_len(count, width) {
            partition.encode(&docs[..count], out);
        } else {
            out.push(width);
            pack(gaps[..count].iter().copied(), width, out);
        }
        if FIELD {
            let tf = &tfs[..count];
            let width = bit_width(tf);
            out.push(width);
            pack(tf.iter().copied(), width, out);
            push_varint(out, *tf.iter().max().expect("nonempty block"));
        }
        let end = u32::try_from(out.len() - start).map_err(|_| "block offset past u32")?;
        let pos = skip + b * SKIP_ENTRY_LEN;
        out[pos..pos + 4].copy_from_slice(&last.to_le_bytes());
        out[pos + 4..pos + 8].copy_from_slice(&end.to_le_bytes());
    }
    Ok(())
}

pub(super) fn encode_doc_list(docs: &[u32], out: &mut Vec<u8>) -> Result<(), &'static str> {
    encode::<false>(docs.len(), |i| (docs[i], 1), out)
}

pub(super) fn encode_field_list(
    pairs: &[(u32, u32)],
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    encode::<true>(pairs.len(), |i| pairs[i], out)
}

pub(super) type Bp128DocCursor<'a> = Cursor<'a, false>;
pub(super) type Bp128FieldCursor<'a> = Cursor<'a, true>;

#[derive(Clone, Debug)]
pub(super) struct Cursor<'a, const FIELD: bool> {
    bytes: &'a [u8],
    skip: usize,
    start: usize,
    pos: usize,
    df: u32,
    consumed: u32,
    prev: u32,
    base: u32,
    doc_len: u16,
    unary: pef::Unary,
}

impl<'a, const FIELD: bool> Cursor<'a, FIELD> {
    pub(super) fn new(bytes: &'a [u8], off: usize, df: u32) -> Option<Self> {
        if (df as usize) < MIN_DF {
            return None;
        }
        let start = off.checked_add((df as usize).div_ceil(BP128_BLOCK_SIZE) * SKIP_ENTRY_LEN)?;
        bytes.get(..start)?;
        Some(Self {
            bytes,
            skip: off,
            start,
            pos: start,
            df,
            consumed: 0,
            prev: 0,
            base: 0,
            doc_len: 0,
            unary: Default::default(),
        })
    }

    pub(super) fn remaining(&self) -> u32 {
        self.df - self.consumed
    }
    #[cfg(test)]
    fn pos(&self) -> usize {
        self.pos
    }
    fn block(&self) -> usize {
        self.consumed as usize / BP128_BLOCK_SIZE
    }
    fn count(&self) -> usize {
        (self.df as usize - self.block() * BP128_BLOCK_SIZE).min(BP128_BLOCK_SIZE)
    }

    fn entry(&self, b: usize) -> Option<(u32, usize)> {
        let at = self.skip + b * SKIP_ENTRY_LEN;
        Some((
            u32_at(self.bytes, at)?,
            self.start
                .checked_add(u32_at(self.bytes, at + 4)? as usize)?,
        ))
    }

    fn partition(&self) -> Option<pef::Partition> {
        let base = if self.block() == 0 {
            0
        } else {
            self.entry(self.block() - 1)?.0.checked_add(1)?
        };
        pef::Partition::new(base, self.entry(self.block())?.0, self.count())
    }

    fn docs_len(&self) -> Option<usize> {
        let width = *self.bytes.get(self.pos)?;
        if width <= 32 {
            Some(packed_len(self.count(), width))
        } else {
            let p = self.partition()?;
            (width == pef::TAG | p.width).then_some(p.len())
        }
    }

    fn bound(&self, tf_at: usize) -> Option<(u32, usize)> {
        let width = *self.bytes.get(tf_at)?;
        if width > 32 {
            return None;
        }
        let mut end = tf_at + 1 + packed_len(self.count(), width);
        let max = read_varint(self.bytes, &mut end)?;
        Some((max, end))
    }

    pub(super) fn block_bound(&self) -> Option<(u32, u32)> {
        if self.remaining() == 0 {
            return None;
        }
        let tf_at = self.pos + 1 + self.docs_len()?;
        Some((self.entry(self.block())?.0, self.bound(tf_at)?.0))
    }

    pub(super) fn next_pair(&mut self) -> Option<(u32, u32)> {
        if self.remaining() == 0 {
            return None;
        }
        let i = self.consumed as usize % BP128_BLOCK_SIZE;
        let count = self.count();
        let width = *self.bytes.get(self.pos)?;
        if i == 0 {
            self.unary = Default::default();
            self.base = if self.consumed == 0 {
                0
            } else {
                self.prev.checked_add(1)?
            };
            self.doc_len = self.docs_len()? as u16;
        }
        let data = self.bytes.get(self.pos + 1..)?;
        let doc = if width & pef::TAG != 0 {
            self.unary
                .next(data, self.base, width & !pef::TAG, count, i)?
        } else {
            let start = if i == 0 {
                self.base
            } else {
                self.prev.checked_add(1)?
            };
            start.checked_add(lane(data, width, i)?)?
        };
        let tf_at = self.pos + 1 + self.doc_len as usize;
        let tf = if FIELD {
            lane(self.bytes.get(tf_at + 1..)?, *self.bytes.get(tf_at)?, i)?
        } else {
            1
        };
        if i + 1 == count {
            self.pos = if FIELD { self.bound(tf_at)?.1 } else { tf_at };
        }
        self.prev = doc;
        self.consumed += 1;
        Some((doc, tf))
    }

    fn seek(&mut self, target: u32) -> Option<(u32, u32)> {
        let (mut lo, mut hi) = (self.block(), (self.df as usize).div_ceil(BP128_BLOCK_SIZE));
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.entry(mid)?.0 < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo > self.block() {
            (self.prev, self.pos) = self.entry(lo - 1)?;
            self.consumed = (lo * BP128_BLOCK_SIZE).min(self.df as usize) as u32;
        }
        std::iter::from_fn(|| self.next_pair()).find(|pair| pair.0 >= target)
    }

    pub(super) fn validate(bytes: &'a [u8], off: usize, df: u32, docs: usize) -> Option<usize> {
        let mut c = Self::new(bytes, off, df)?;
        while c.remaining() != 0 {
            let (last, end) = c.entry(c.block())?;
            if end <= c.pos || end > bytes.len() || last as usize >= docs {
                return None;
            }
            let n = c.count();
            let data = bytes.get(c.pos + 1..end)?;
            let doc_len = c.docs_len()?;
            if bytes[c.pos] & pef::TAG != 0 {
                c.partition()?.validate(data, n)?;
            } else {
                check_packed(data, n, bytes[c.pos])?;
            }
            let bound = if FIELD {
                let at = c.pos + 1 + doc_len;
                check_packed(bytes.get(at + 1..end)?, n, *bytes.get(at)?)?;
                c.bound(at)?.0
            } else {
                1
            };
            let mut max = 0;
            for _ in 0..n {
                let prev = c.prev;
                let (doc, tf) = c.next_pair()?;
                if (c.consumed > 1 && doc <= prev) || doc > last || tf == 0 {
                    return None;
                }
                max = max.max(tf);
            }
            if c.prev != last || c.pos != end || max != bound {
                return None;
            }
        }
        Some(c.pos)
    }
}

fn check_packed(data: &[u8], n: usize, width: u8) -> Option<()> {
    if width > 32 {
        return None;
    }
    let src = data.get(..packed_len(n, width))?;
    let used = n * width as usize % 8;
    if used != 0 && src.last()? >> used != 0 {
        return None;
    }
    Some(())
}

impl Cursor<'_, false> {
    pub(super) fn next_doc(&mut self) -> Option<u32> {
        Some(self.next_pair()?.0)
    }
    pub(super) fn skip_to(&mut self, target: u32) -> Option<u32> {
        Some(self.seek(target)?.0)
    }
}

impl Cursor<'_, true> {
    pub(super) fn skip_to(&mut self, target: u32) -> Option<(u32, u32)> {
        self.seek(target)
    }
}

#[cfg(test)]
#[path = "bp128_tests.rs"]
mod tests;
