//! An inline pair or a position in an already validated field posting stream.
use super::{META_HIGH_MASK, META_INLINE, read_varint};

#[derive(Clone, Debug, Default)]
pub(crate) struct PostingCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    remaining: u32,
    prev: Option<u32>,
    inline: Option<(u32, u32)>,
}

impl<'a> PostingCursor<'a> {
    pub(super) fn new(bytes: &'a [u8], meta: u64) -> Self {
        let high = ((meta >> 32) & META_HIGH_MASK) as u32;
        let low = meta as u32;
        if meta & META_INLINE != 0 {
            Self { inline: Some((high, low)), remaining: 1, ..Self::default() }
        } else {
            Self { bytes, pos: high as usize, remaining: low, ..Self::default() }
        }
    }

    pub(super) fn validate(mut self, docs: usize, offset: usize) -> Option<usize> {
        if let Some((doc, _)) = self.inline {
            return ((doc as usize) < docs).then_some(offset);
        }
        if self.pos != offset || !(2..=docs).contains(&(self.remaining as usize)) {
            return None;
        }
        while self.remaining > 0 {
            if self.next()?.0 as usize >= docs {
                return None;
            }
        }
        Some(self.pos)
    }
}

impl Iterator for PostingCursor<'_> {
    type Item = (u32, u32);

    fn next(&mut self) -> Option<Self::Item> {
        self.remaining = self.remaining.checked_sub(1)?;
        if let Some(pair) = self.inline.take() {
            return Some(pair);
        }
        let delta = read_varint(self.bytes, &mut self.pos)?;
        let doc = match self.prev {
            Some(prev) => prev.checked_add(delta).filter(|_| delta != 0)?,
            None => delta,
        };
        self.prev = Some(doc);
        Some((doc, read_varint(self.bytes, &mut self.pos)?))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.remaining as usize;
        (len, Some(len))
    }
}

impl ExactSizeIterator for PostingCursor<'_> {}
