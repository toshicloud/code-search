//! Worker-local deduplication: folded keys cannot contain ASCII uppercase;
//! exact keys always do. Thus their low 24 bits never collide.
use super::{MAX_TRIGRAMS_PER_DOC, pack_exact_trigram, pack_trigram};
use std::cell::RefCell;

#[derive(Default)]
struct Seen {
    bits: Vec<u64>,
    touched: Vec<u32>,
}

thread_local! {
    static SEEN: RefCell<Seen> = RefCell::default();
}

/// Release the calling thread's bitmap when a walk finishes on this thread.
pub fn clear_trigram_scratch() {
    SEEN.with_borrow_mut(|seen| *seen = Seen::default());
}

impl Seen {
    #[inline]
    fn insert(&mut self, key: u32) {
        let word = &mut self.bits[(key as usize & 0xff_ffff) >> 6];
        let mask = 1 << (key & 63);
        if *word & mask == 0 {
            *word |= mask;
            self.touched.push(key);
        }
    }

    fn extract(&mut self, raw: &[u8]) -> Option<Box<[u32]>> {
        self.bits.resize(1 << 18, 0);
        for w in raw.windows(3) {
            self.insert(pack_trigram(w[0], w[1], w[2]));
            if let Some(key) = pack_exact_trigram(w[0], w[1], w[2]) {
                self.insert(key);
            }
            if self.touched.len() > MAX_TRIGRAMS_PER_DOC {
                break;
            }
        }
        for &key in &self.touched {
            self.bits[(key as usize & 0xff_ffff) >> 6] = 0;
        }
        let result = (self.touched.len() <= MAX_TRIGRAMS_PER_DOC).then(|| {
            self.touched.sort_unstable();
            Box::from(self.touched.as_slice())
        });
        self.touched.clear();
        result
    }
}

pub(crate) fn extract_worker_trigrams(raw: &[u8], truncated: bool) -> Option<Box<[u32]>> {
    if truncated || (!raw.is_ascii() && super::special_ascii_fold(raw)) {
        return None;
    }
    SEEN.with_borrow_mut(|seen| seen.extract(raw))
}

#[cfg(test)]
mod tests {
    use super::super::extract_doc_trigrams;
    use super::*;

    #[test]
    fn bitmap_matches_sorted_windows_and_resets_after_overflow() {
        let mut bytes = Vec::new();
        // Base-64 triples, separated by a byte outside the alphabet.
        for n in 0..MAX_TRIGRAMS_PER_DOC {
            bytes.extend_from_slice(&[
                128 | (n >> 12) as u8,
                128 | ((n >> 6) & 63) as u8,
                128 | (n & 63) as u8,
                255,
            ]);
        }
        let mut seen = std::collections::HashSet::new();
        let boundary = bytes
            .windows(3)
            .position(|w| seen.insert(w) && seen.len() == MAX_TRIGRAMS_PER_DOC)
            .unwrap()
            + 3;
        for raw in [
            b"".as_slice(),
            b"a",
            b"AA",
            b"ABCabcAbCabcABC",
            b"foo_42 foo_42",
            "π🙂東京Café".as_bytes(),
            "Kelvin".as_bytes(),
            "teſt".as_bytes(),
            &bytes[..boundary - 1],
            &bytes[..boundary],
            &bytes[..boundary + 1],
            &bytes,
            b"ABCabc",
        ] {
            for truncated in [false, true] {
                assert_eq!(
                    extract_worker_trigrams(raw, truncated),
                    extract_doc_trigrams(raw, truncated)
                );
            }
        }
        clear_trigram_scratch();
    }
}
