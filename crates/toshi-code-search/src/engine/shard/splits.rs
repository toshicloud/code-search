//! Every 512th full key, then flat entries. Uppercase already distinguishes
//! exact-case keys, so their 25th bit is redundant. Most shards need only
//! 15 bits of df, two codec bits and 31 bits of offset/inline id.
use super::*;

pub(super) const STEP: usize = 512;

#[derive(Clone, Copy)]
pub(super) struct Directory {
    count: usize,
    width: usize,
    splits: usize,
}

impl Directory {
    pub(super) fn new(count: usize, docs: usize) -> Self {
        let splits = if count < STEP {
            0
        } else {
            count.div_ceil(STEP)
        };
        let width = if splits == 0 {
            ENTRY_LEN
        } else if docs < 1 << 15 {
            9
        } else {
            11
        };
        Self {
            count,
            width,
            splits,
        }
    }
    pub(super) fn len(self) -> usize {
        self.splits * 4 + self.count * self.width
    }
    fn at(self, i: usize) -> usize {
        self.splits * 4 + i * self.width
    }
    pub(super) fn put(self, data: &mut [u8], i: usize, key: u32, meta: u64) {
        if self.split_at(i) {
            let off = i / STEP * 4;
            data[off..off + 4].copy_from_slice(&key.to_le_bytes());
        }
        let at = self.at(i);
        let bytes = self.packed(key, meta);
        data[at..at + self.width].copy_from_slice(&bytes[..self.width]);
    }

    pub(super) fn split_at(self, i: usize) -> bool {
        self.splits != 0 && i.is_multiple_of(STEP)
    }

    pub(super) fn width(self) -> usize { self.width }

    pub(super) fn packed(self, key: u32, meta: u64) -> [u8; ENTRY_LEN] {
        let mut data = [0; ENTRY_LEN];
        let n = if self.splits == 0 { 4 } else { 3 };
        data[..n].copy_from_slice(&key.to_le_bytes()[..n]);
        let value = if self.width == 9 {
            let codec = if meta & META_INLINE != 0 {
                3
            } else {
                (meta >> 30) & 3
            };
            ((meta >> 32) & META_HIGH_MASK) << 17 | codec << 15 | (meta & META_DF_MASK)
        } else {
            meta
        };
        data[n..self.width].copy_from_slice(&value.to_le_bytes()[..self.width - n]);
        data
    }
    fn key(self, data: &[u8], i: usize) -> Option<u32> {
        let raw = u32_at(data, self.at(i))?;
        if self.splits == 0 {
            return Some(raw);
        }
        let [a, b, c, _] = raw.to_le_bytes();
        Some(trigram::pack_exact_trigram(c, b, a).unwrap_or(raw & 0x00ff_ffff))
    }
    pub(super) fn entry(self, data: &[u8], i: usize) -> Option<(u32, u64)> {
        let key = self.key(data, i)?;
        if self.splits != 0 && i.is_multiple_of(STEP) && u32_at(data, i / STEP * 4)? != key {
            return None;
        }
        let end = self.at(i) + self.width;
        let meta = if self.width == 9 {
            let word = u64_at(data, end - 8)? >> 16;
            let flag = match word >> 15 & 3 {
                3 if word & 0x7fff == 1 => META_INLINE,
                3 => FLAG_OMITTED_ALL,
                codec => codec << 30,
            };
            (word >> 17) << 32 | flag | (word & 0x7fff)
        } else {
            u64_at(data, end - 8)?
        };
        Some((key, meta))
    }
    pub(super) fn lookup(self, data: &[u8], key: u32) -> Option<u64> {
        let (mut lo, mut hi) = (0, self.splits);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if u32_at(data, mid * 4)? <= key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo = lo.saturating_sub(1) * STEP;
        hi = (lo + STEP).min(self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.key(data, mid)?.cmp(&key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(self.entry(data, mid)?.1),
            }
        }
        None
    }
}
