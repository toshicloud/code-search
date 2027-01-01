//! Field directories: an eight-byte split per 32 keys, followed by independently
//! decodable blocks. Posting offsets are relative to the field's posting stream.
use super::*;

const STEP: usize = 32;

#[derive(Default)]
pub(super) struct Encoder {
    pub splits: Vec<u8>,
    prev: u32,
    count: usize,
    bytes: usize,
    posting: usize,
}

impl Encoder {
    pub fn push(&mut self, out: &mut Vec<u8>, term: u32, meta: u64, len: usize) -> Result<(), &'static str> {
        let start = out.len();
        if self.count.is_multiple_of(STEP) {
            self.splits.extend_from_slice(&term.to_le_bytes());
            let off = write::to_u32(self.bytes, "field directory past u32")?;
            self.splits.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&(self.posting as u64).to_le_bytes());
            out.push(0);
        } else {
            push_varint(out, term - self.prev - 1);
        }
        // Low two bits: vbyte, BP128, bitmap or singleton. A singleton
        // stores tf in the high bits instead of the implied df of one.
        if meta & META_INLINE != 0 {
            push_varint_u64(out, (u64::from(meta as u32) << 2) | 3);
            push_varint(out, ((meta >> 32) & META_HIGH_MASK) as u32);
        } else {
            push_varint(out, (meta as u32).rotate_left(2));
            push_varint(out, write::to_u32(len, "field posting past u32")?);
        }
        self.prev = term;
        self.count += 1;
        self.bytes += out.len() - start;
        self.posting += len;
        Ok(())
    }
}

struct Block<'a> {
    bytes: &'a [u8],
    pos: usize,
    term: u32,
    posting: usize,
}

impl<'a> Block<'a> {
    fn open(dir: &'a [u8], count: usize, idx: usize) -> Option<(usize, Self)> {
        let off = u32_at(dir, idx * 8 + 4)? as usize;
        let bytes = dir.get(count.div_ceil(STEP) * 8 + off..)?;
        Some((off, Self {
            bytes, pos: 8, term: u32_at(dir, idx * 8)?, posting: usize_at(bytes, 0)?,
        }))
    }

    fn word(&mut self) -> Option<u64> {
        let start = self.pos;
        let value = read_varint_u64(self.bytes, &mut self.pos)?;
        (self.pos == start + 1 || self.bytes[self.pos - 1] != 0).then_some(value)
    }

    fn next(&mut self) -> Option<u64> {
        let first = self.pos == 8;
        let gap = u32::try_from(self.word()?).ok()?;
        if !first {
            self.term = self.term.checked_add(1)?.checked_add(gap)?;
        } else if gap != 0 {
            return None;
        }
        let tag = self.word()?;
        let n = u32::try_from(self.word()?).ok()?;
        if tag & 3 == 3 {
            if n as usize > MAX_ADDRESS || tag >> 2 > u64::from(u32::MAX) {
                return None;
            }
            return Some(META_INLINE | (u64::from(n) << 32) | (tag >> 2));
        }
        if n == 0 || self.posting > MAX_ADDRESS { return None; }
        let low = u32::try_from(tag).ok()?.rotate_right(2);
        let meta = ((self.posting as u64) << 32) | u64::from(low);
        self.posting = self.posting.checked_add(n as usize)?;
        Some(meta)
    }
}

pub(super) fn validate(dir: &[u8], count: usize, postings: &[u8], docs: usize, terms: usize) -> Option<()> {
    let (mut next, mut offset, mut prev) = (0, 0, None);
    for idx in 0..count.div_ceil(STEP) {
        let (off, mut block) = Block::open(dir, count, idx)?;
        if off != next || block.posting != offset { return None; }
        for _ in 0..STEP.min(count - idx * STEP) {
            let meta = block.next()?;
            if block.term as usize >= terms || prev.is_some_and(|p| p >= block.term) {
                return None;
            }
            prev = Some(block.term);
            offset = postings::PostingCursor::validate_in(postings, meta, docs, offset)?;
            if block.posting != offset { return None; }
        }
        next += block.pos;
    }
    (offset == postings.len() && count.div_ceil(STEP) * 8 + next == dir.len()).then_some(())
}

pub(super) fn lookup(dir: &[u8], count: usize, term: u32) -> Option<u64> {
    let (mut lo, mut hi) = (0, count.div_ceil(STEP));
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if u32_at(dir, mid * 8)? <= term { lo = mid + 1; } else { hi = mid; }
    }
    let idx = lo.checked_sub(1)?;
    let (_, mut block) = Block::open(dir, count, idx)?;
    for _ in 0..STEP.min(count - idx * STEP) {
        let meta = block.next()?;
        match block.term.cmp(&term) {
            std::cmp::Ordering::Equal => return Some(meta),
            std::cmp::Ordering::Greater => break,
            std::cmp::Ordering::Less => {}
        }
    }
    None
}