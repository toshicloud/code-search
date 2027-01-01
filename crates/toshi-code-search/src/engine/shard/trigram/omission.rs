//! Exact keys follow all folded keys in both sorted writers.
use super::*;

const EXACT_CASE_FOLDED_THRESHOLD: usize = 16;

pub(in crate::engine::shard) fn ubiquitous(docs: usize, df: usize) -> bool {
    docs >= 128 && df > docs / 3
}

// The low 24 bits preserve case, so clearing the tag alone is insufficient.
pub(super) fn folded(key: u32) -> u32 {
    pack_trigram((key >> 16) as u8, (key >> 8) as u8, key as u8)
}

#[derive(Default)]
pub(in crate::engine::shard) struct Selection(Vec<u32>);

impl Selection {
    pub(in crate::engine::shard) fn keep(&mut self, key: u32, df: usize) -> bool {
        if key & EXACT_CASE_BIT != 0 {
            return self.0.binary_search(&folded(key)).is_ok();
        }
        if df > EXACT_CASE_FOLDED_THRESHOLD {
            self.0.push(key);
        }
        true
    }
}

pub(super) fn fallback(key: u32, lookup: impl FnOnce(u32) -> Option<u64>) -> Option<u64> {
    if key & EXACT_CASE_BIT == 0 {
        return None;
    }
    let meta = lookup(folded(key))?;
    (meta & FLAG_OMITTED_ALL != FLAG_OMITTED_ALL
        && frequency(meta) as usize <= EXACT_CASE_FOLDED_THRESHOLD)
        .then_some(meta)
}
