//! One Elias-Fano partition. The skip header supplies both endpoints.
use super::bp128::{lane, pack, packed_len};

pub(super) const TAG: u8 = 0x80;

#[derive(Clone, Copy)]
pub(super) struct Partition {
    pub width: u8,
    base: u32,
    low_len: usize,
    high_len: usize,
}

impl Partition {
    pub fn new(base: u32, last: u32, count: usize) -> Option<Self> {
        if !(1..=128).contains(&count) {
            return None;
        }
        let universe = u64::from(last.checked_sub(base)?) + 1;
        let width = (universe / count as u64).checked_ilog2()?.min(32) as u8;
        let low_len = packed_len(count, width);
        let high_len = (count + (universe >> width) as usize + 1).div_ceil(8);
        Some(Self {
            width,
            base,
            low_len,
            high_len,
        })
    }

    pub fn len(self) -> usize {
        self.low_len + self.high_len
    }

    pub fn encode(self, docs: &[u32], out: &mut Vec<u8>) {
        out.push(TAG | self.width);
        pack(docs.iter().map(|d| d - self.base), self.width, out);
        let start = out.len();
        out.resize(start + self.high_len, 0);
        for (i, &doc) in docs.iter().enumerate() {
            let bit = i + (u64::from(doc - self.base) >> self.width) as usize;
            out[start + bit / 8] |= 1 << (bit % 8);
        }
    }

    pub fn validate(self, data: &[u8], count: usize) -> Option<()> {
        let (low, high) = data.get(..self.len())?.split_at(self.low_len);
        let used = count * self.width as usize % 8;
        if used != 0 && low.last()? >> used != 0 {
            return None;
        }
        // The cursor also requires the last set bit to decode to the skip
        // maximum, ruling out set sentinel or padding bits.
        (high.iter().map(|b| b.count_ones() as usize).sum::<usize>() == count).then_some(())
    }
}

/// Offset of the next possible set bit (at most 3 * 128 + 1 per block).
#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Unary(u16);

impl Unary {
    pub fn next(
        &mut self,
        data: &[u8],
        base: u32,
        width: u8,
        count: usize,
        i: usize,
    ) -> Option<u32> {
        let high = data.get(packed_len(count, width)..)?;
        let mut bit = self.0 as usize;
        loop {
            let byte = *high.get(bit / 8)? & (u8::MAX << (bit % 8));
            bit -= bit % 8;
            if byte != 0 {
                bit += byte.trailing_zeros() as usize;
                break;
            }
            bit += 8;
        }
        self.0 = bit as u16 + 1;
        let low = lane(data, width, i)?;
        let relative = ((bit.checked_sub(i)? as u64) << width) | u64::from(low);
        base.checked_add(u32::try_from(relative).ok()?)
    }
}

#[cfg(test)]
#[path = "pef_tests.rs"]
mod tests;
