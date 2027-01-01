//! Zero-allocation cursor over an inline pair, a VByte stream, or a BP128 field posting stream.
use super::bp128::{BP128_BLOCK_SIZE, Bp128FieldCursor};
use super::{FLAG_BITSET, FLAG_BP128, META_DF_MASK, META_HIGH_MASK, META_INLINE, read_varint};

#[derive(Clone, Debug, Default)]
#[allow(clippy::large_enum_variant, reason = "zero-allocation stack BP128 decode buffers")]
enum PostingMode<'a> {
    Inline(Option<(u32, u32)>),
    VByte {
        bytes: &'a [u8],
        pos: usize,
        prev: Option<u32>,
    },
    Bp128(Bp128FieldCursor<'a>),
    #[default]
    Invalid,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct PostingCursor<'a> {
    mode: PostingMode<'a>,
    remaining: u32,
}

impl<'a> PostingCursor<'a> {
    pub(super) fn new(bytes: &'a [u8], meta: u64) -> Self {
        let high = ((meta >> 32) & META_HIGH_MASK) as u32;
        if meta & META_INLINE != 0 {
            let low = meta as u32;
            return Self { mode: PostingMode::Inline(Some((high, low))), remaining: 1 };
        }
        if meta & FLAG_BITSET != 0 {
            return Self::default();
        }
        let df = (meta & META_DF_MASK) as u32;
        if meta & FLAG_BP128 != 0 {
            return match Bp128FieldCursor::new(bytes, high as usize, df) {
                Some(cursor) => Self { mode: PostingMode::Bp128(cursor), remaining: df },
                None => Self::default(),
            };
        }
        Self {
            mode: PostingMode::VByte { bytes, pos: high as usize, prev: None },
            remaining: df,
        }
    }

    pub(super) fn validate_in(bytes: &'a [u8], meta: u64, docs: usize, offset: usize) -> Option<usize> {
        if meta & META_INLINE != 0 {
            let doc = ((meta >> 32) & META_HIGH_MASK) as u32;
            return ((doc as usize) < docs).then_some(offset);
        }
        if meta & FLAG_BITSET != 0 {
            return None;
        }
        let high = ((meta >> 32) & META_HIGH_MASK) as usize;
        let df = (meta & META_DF_MASK) as u32;
        if high != offset {
            return None;
        }
        if meta & FLAG_BP128 != 0 {
            if !(BP128_BLOCK_SIZE..=docs).contains(&(df as usize)) {
                return None;
            }
            return Bp128FieldCursor::validate(bytes, offset, df, docs);
        }
        if !(2..BP128_BLOCK_SIZE.min(docs.saturating_add(1))).contains(&(df as usize)) {
            return None;
        }
        let mut cursor = Self::new(bytes, meta);
        while cursor.remaining > 0 {
            if cursor.next()?.0 as usize >= docs {
                return None;
            }
        }
        let PostingMode::VByte { pos, .. } = cursor.mode else { return None };
        Some(pos)
    }

    /// Advance to the first `(doc_id, tf)` pair with `doc_id >= target`, skipping full BP128 blocks when possible.
    #[allow(dead_code)]
    pub(crate) fn skip_to(&mut self, target: u32) -> Option<(u32, u32)> {
        if self.remaining == 0 {
            return None;
        }
        if let PostingMode::Bp128(cursor) = &mut self.mode {
            let found = cursor.skip_to(target);
            self.remaining = cursor.remaining();
            return found;
        }
        self.by_ref().find(|&pair| pair.0 >= target)
    }
}

impl Iterator for PostingCursor<'_> {
    type Item = (u32, u32);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.mode {
            PostingMode::Inline(slot) => {
                self.remaining = self.remaining.checked_sub(1)?;
                slot.take()
            }
            PostingMode::VByte { bytes, pos, prev } => {
                self.remaining = self.remaining.checked_sub(1)?;
                let delta = read_varint(bytes, pos)?;
                let doc = match *prev {
                    Some(p) => p.checked_add(delta).filter(|_| delta != 0)?,
                    None => delta,
                };
                *prev = Some(doc);
                Some((doc, read_varint(bytes, pos)?))
            }
            PostingMode::Bp128(cursor) => {
                let pair = cursor.next_pair()?;
                self.remaining = cursor.remaining();
                Some(pair)
            }
            PostingMode::Invalid => None,
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.remaining as usize;
        (len, Some(len))
    }
}

impl ExactSizeIterator for PostingCursor<'_> {}