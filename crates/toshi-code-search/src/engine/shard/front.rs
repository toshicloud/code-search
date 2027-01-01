//! Sorted UTF-8 strings. Each restart offset is relative to the table start.
use std::borrow::Cow;
use super::{push_varint, read_varint, slice_at, u32_at, write::to_u32};

pub(super) const RESTART: usize = 16;

fn common(a: &str, b: &str) -> usize {
    a.floor_char_boundary(a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count())
}

pub(in crate::engine) fn terms_section(strings: &[&str]) -> Result<Vec<u8>, &'static str> {
    let count = to_u32(strings.len(), "too many strings")?;
    let mut out = vec![0; 4 + 4 * strings.len().div_ceil(RESTART)];
    out[..4].copy_from_slice(&count.to_le_bytes());
    let mut prev = "";
    for (id, &text) in strings.iter().enumerate() {
        if id != 0 && text <= prev {
            return Err("unsorted strings");
        }
        if id.is_multiple_of(RESTART) {
            let at = 4 + 4 * (id / RESTART);
            let off = to_u32(out.len(), "string table past u32")?;
            out[at..at + 4].copy_from_slice(&off.to_le_bytes());
        }
        append_term(&mut out, id, prev, text)?;
        prev = text;
    }
    Ok(out)
}

pub(super) fn append_term(out: &mut Vec<u8>, id: usize, prev: &str, text: &str) -> Result<(), &'static str> {
    let mut shared = 0;
    if !id.is_multiple_of(RESTART) {
        shared = common(prev, text);
        push_varint(out, to_u32(shared, "prefix past u32")?);
    }
    let suffix = &text.as_bytes()[shared..];
    push_varint(out, to_u32(suffix.len(), "suffix past u32")?);
    out.extend_from_slice(suffix);
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct StringTable {
    count: usize,
    start: usize,
    len: usize,
}

fn entry<'a>(bytes: &'a [u8], pos: &mut usize, id: usize) -> Option<(usize, &'a str)> {
    let shared = if id.is_multiple_of(RESTART) { 0 } else { read_varint(bytes, pos)? as usize };
    let len = read_varint(bytes, pos)? as usize;
    let suffix = std::str::from_utf8(slice_at(bytes, *pos, len)?).ok()?;
    *pos += len;
    Some((shared, suffix))
}

impl StringTable {
    pub(super) fn open(data: &[u8], start: usize, len: usize) -> Option<Self> {
        let bytes = slice_at(data, start, len)?;
        let count = u32_at(bytes, 0)? as usize;
        let mut pos = 4 + 4 * count.div_ceil(RESTART);
        let mut prev = String::new();
        for id in 0..count {
            let restart = id.is_multiple_of(RESTART);
            if restart && Self::offset(bytes, id / RESTART)? != pos {
                return None;
            }
            let (shared, suffix) = entry(bytes, &mut pos, id)?;
            let tail = prev.get(shared..)?;
            if (id != 0 && tail >= suffix) || (!restart && common(tail, suffix) != 0) {
                return None;
            }
            prev.truncate(shared);
            prev.push_str(suffix);
        }
        (pos == len).then_some(Self { count, start, len })
    }

    fn offset(bytes: &[u8], block: usize) -> Option<usize> {
        Some(u32_at(bytes, 4 + 4 * block)? as usize)
    }

    pub(super) fn lengths(&self, data: &[u8]) -> Option<Vec<usize>> {
        let bytes = slice_at(data, self.start, self.len)?;
        let mut pos = 4 + 4 * self.count.div_ceil(RESTART);
        (0..self.count).map(|id| {
            let (prefix, tail) = entry(bytes, &mut pos, id)?;
            Some(prefix + tail.len())
        }).collect()
    }

    pub(super) fn count(&self) -> usize {
        self.count
    }

    pub(super) fn get<'a>(&self, data: &'a [u8], id: u32) -> Option<Cow<'a, str>> {
        let id = id as usize;
        if id >= self.count {
            return None;
        }
        let bytes = slice_at(data, self.start, self.len)?;
        let block = id / RESTART;
        let mut pos = Self::offset(bytes, block)?;
        let mut text = Cow::Borrowed("");
        for i in block * RESTART..=id {
            let (shared, suffix) = entry(bytes, &mut pos, i)?;
            if shared == 0 {
                text = Cow::Borrowed(suffix);
            } else {
                let buf = text.to_mut();
                buf.truncate(shared);
                buf.push_str(suffix);
            }
        }
        Some(text)
    }

    pub(super) fn lookup(&self, data: &[u8], text: &str) -> Option<u32> {
        let bytes = slice_at(data, self.start, self.len)?;
        let (mut lo, mut hi) = (0, self.count.div_ceil(RESTART));
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mut pos = Self::offset(bytes, mid)?;
            match entry(bytes, &mut pos, 0)?.1.cmp(text) {
                std::cmp::Ordering::Equal => return Some((mid * RESTART) as u32),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        let block = lo.checked_sub(1)?;
        let mut pos = Self::offset(bytes, block)?;
        // While the previous string sorts before the key, only the length of
        // their common prefix matters. No reconstructed string is needed.
        let mut matched = 0;
        for id in block * RESTART..self.count.min(lo * RESTART) {
            let (shared, suffix) = entry(bytes, &mut pos, id)?;
            if shared < matched {
                break;
            }
            if shared > matched {
                continue;
            }
            let key = text.get(shared..)?;
            match suffix.cmp(key) {
                std::cmp::Ordering::Equal => return Some(id as u32),
                std::cmp::Ordering::Greater => break,
                std::cmp::Ordering::Less => matched += common(key, suffix),
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(words: &[&str]) {
        let bytes = terms_section(words).unwrap();
        let table = StringTable::open(&bytes, 0, bytes.len()).unwrap();
        assert_eq!(table.count(), words.len());
        for (i, &text) in words.iter().enumerate() {
            assert_eq!(table.get(&bytes, i as u32).as_deref(), Some(text));
            assert_eq!(table.lookup(&bytes, text), Some(i as u32));
            assert_eq!(table.lookup(&bytes, &format!("{text}\0")), None);
        }
        assert!(table.get(&bytes, words.len() as u32).is_none());
        assert!(table.get(&bytes, u32::MAX).is_none());
        assert_eq!(table.lookup(&bytes, "\u{10ffff}"), None);
    }

    #[test]
    fn restart_boundaries_and_partial_utf8_prefixes() {
        let words: Vec<_> = (0..1000).map(|id| format!("long_shared_prefix_{id:04}")).collect();
        let refs: Vec<_> = words.iter().map(String::as_str).collect();
        for n in [0, 1, 15, 16, 17, 1000] {
            check(&refs[..n]);
        }
        check(&["", "a", "aé", "aê", "aêa", "aë", "中一", "中二", "🦀", "🦁"]);
        let long = "é".repeat(150);
        check(&[&long, &format!("{long}a"), &format!("{long}b")]);
        assert!(terms_section(&["x", "x"]).is_err());
        assert!(terms_section(&["b", "a"]).is_err());
    }

    #[test]
    fn invalid_lengths_restarts_order_and_unicode_are_rejected() {
        let raw = terms_section(&["é", "éa", "éb"]).unwrap();
        let invalid = |bytes: &[u8]| assert!(StringTable::open(bytes, 0, bytes.len()).is_none());
        for cut in 0..raw.len() {
            invalid(&raw[..cut]);
        }
        assert!(StringTable::open(&raw, usize::MAX, 1).is_none());
        for (at, byte) in [(0, 0), (4, 9), (8, 127), (9, 255), (11, 1), (11, 3), (12, 127), (16, b'a')] {
            let mut bad = raw.clone();
            bad[at] = byte;
            invalid(&bad);
        }
        let mut bad = raw;
        bad.extend_from_slice(b"x");
        invalid(&bad);
        bad[8..13].fill(0xff);
        invalid(&bad);
        let mut many = terms_section(&["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]).unwrap();
        many[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        invalid(&many);
    }
}
