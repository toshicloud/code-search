//! The term table every index field shares, and each field's BM25 postings keyed by its term ids.

use std::collections::HashMap;

use super::scoring::QueryScores;

/// A term's id in the index's [`TermInterner`].
pub(super) type TermId = u32;
/// A document's id in a [`super::CodeSearchIndex`].
pub(super) type DocId = u32;

/// Every term any field of the index holds, stored once and named by a [`TermId`]. Ids are never reused, so a
/// term whose last posting goes keeps its id and the next file holding it posts under the same one.
#[derive(Debug, Default)]
pub(super) struct TermInterner {
    /// All interned terms concatenated contiguously (one heap allocation total).
    buf: String,
    /// Byte offset of each term in `buf`, of length `count + 1`: term `id` spans
    /// `buf[offsets[id]..offsets[id + 1]]`. Empty until the first term is interned.
    offsets: Vec<u32>,
    /// Open-addressed linear-probing hash table of power-of-two capacity:
    /// `0` is an empty slot, otherwise `id + 1` for the occupied term id.
    table: Vec<u32>,
}

impl TermInterner {
    /// Number of distinct terms interned so far.
    pub(super) fn count(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    /// The stored copy of the term with the given `id`.
    pub(super) fn term_str(&self, id: TermId) -> &str {
        let start = self.offsets[id as usize] as usize;
        let end = self.offsets[id as usize + 1] as usize;
        &self.buf[start..end]
    }

    /// FNV-1a (64-bit) over the term bytes: the hash a shard's term table is probed by too.
    pub(super) fn fnv1a_hash(term: &str) -> u64 {
        let mut hash = 0xcbf29ce484222325u64;
        for &byte in term.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x100000001b3u64);
        }
        hash
    }

    /// The first empty slot probing linearly from `term`'s hash in `table`.
    fn probe_empty(table: &[u32], hash: u64) -> usize {
        let mask = table.len() - 1;
        let mut idx = (hash as usize) & mask;
        while table[idx] != 0 {
            idx = (idx + 1) & mask;
        }
        idx
    }

    /// Grows `table` to the next power of two, rehashing every occupied slot.
    fn grow_table(&mut self) {
        let new_capacity = if self.table.is_empty() {
            32
        } else {
            self.table.len() * 2
        };
        let mut new_table = vec![0u32; new_capacity];
        for &slot in &self.table {
            if slot != 0 {
                let id = slot - 1;
                let idx = Self::probe_empty(&new_table, Self::fnv1a_hash(self.term_str(id)));
                new_table[idx] = slot;
            }
        }
        self.table = new_table;
    }

    /// The id of `term`, given a new one (appended to the arena) where it has none.
    pub(super) fn intern(&mut self, term: &str) -> TermId {
        if let Some(id) = self.lookup(term) {
            return id;
        }
        if self.table.is_empty() || (self.count() + 1) * 10 > self.table.len() * 7 {
            self.grow_table();
        }
        if self.offsets.is_empty() {
            self.offsets.push(0);
        }
        let id = TermId::try_from(self.count()).expect("term interner id overflow");
        u32::try_from(self.buf.len()).expect("term interner byte offset overflow");
        self.buf.push_str(term);
        let end = u32::try_from(self.buf.len()).expect("term interner byte offset overflow");
        self.offsets.push(end);
        let idx = Self::probe_empty(&self.table, Self::fnv1a_hash(term));
        self.table[idx] = id + 1;
        id
    }

    /// The id of `term`, where any field ever held it.
    pub(super) fn lookup(&self, term: &str) -> Option<TermId> {
        if self.table.is_empty() {
            return None;
        }
        let mask = self.table.len() - 1;
        let mut idx = (Self::fnv1a_hash(term) as usize) & mask;
        loop {
            let slot = self.table[idx];
            if slot == 0 {
                return None;
            }
            let id = slot - 1;
            if self.term_str(id) == term {
                return Some(id);
            }
            idx = (idx + 1) & mask;
        }
    }

    /// How many distinct terms the table holds.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.count()
    }

    /// Releases spare capacity in the arena and offset table.
    #[allow(dead_code)]
    pub(super) fn shrink_to_fit(&mut self) {
        self.buf.shrink_to_fit();
        self.offsets.shrink_to_fit();
    }

    /// Heap bytes: the string arena, the offset table and the hash table capacities.
    pub(super) fn estimated_heap_bytes(&self) -> usize {
        self.buf.capacity()
            + self.offsets.capacity() * std::mem::size_of::<u32>()
            + self.table.capacity() * std::mem::size_of::<u32>()
    }
}

/// A query key resolved to its [`TermId`], with its weight and the concept it covers.
#[derive(Clone, Copy, Debug)]
pub(super) struct ResolvedTerm {
    pub(super) id: TermId,
    pub(super) weight: f64,
    pub(super) concept: usize,
}

/// One term's postings, sorted ascending by [`DocId`]: a single doc is stored inline (`One`, no heap allocation),
/// two or more in a `Vec` (`Many`); a term's document frequency is its posting's length.
#[derive(Debug)]
pub(super) enum PostingList {
    One((DocId, u32)),
    Many(Vec<(DocId, u32)>),
}

impl PostingList {
    /// Posts `doc_id` with frequency `tf`, upgrading `One` to sorted `Many` for a second doc and
    /// preserving the append-fast-path / binary-search sorted invariant for `Many`.
    pub(super) fn upsert(&mut self, doc_id: DocId, tf: u32) {
        match self {
            Self::One(pair) if pair.0 == doc_id => pair.1 = tf,
            Self::One(pair) => {
                let mut v = vec![*pair, (doc_id, tf)];
                v.sort_by_key(|&(doc, _)| doc);
                *self = Self::Many(v);
            }
            Self::Many(v) => {
                if v.last().is_none_or(|&(last, _)| last < doc_id) {
                    v.push((doc_id, tf));
                } else {
                    match v.binary_search_by_key(&doc_id, |&(doc, _)| doc) {
                        Ok(at) => v[at].1 = tf,
                        Err(at) => v.insert(at, (doc_id, tf)),
                    }
                }
            }
        }
    }

    /// Takes `doc_id` out; downgrades a one-left `Many` back to inline `One` (freeing its `Vec`).
    /// Returns whether the posting is now empty and its map entry should be dropped.
    pub(super) fn remove(&mut self, doc_id: DocId) -> bool {
        match self {
            Self::One(pair) => pair.0 == doc_id,
            Self::Many(v) => {
                if let Ok(at) = v.binary_search_by_key(&doc_id, |&(doc, _)| doc) {
                    v.remove(at);
                }
                if v.len() == 1 {
                    let pair = v[0];
                    *self = Self::One(pair);
                    false
                } else {
                    v.is_empty()
                }
            }
        }
    }

    /// Demotes a one-entry `Many` back to inline `One` (freeing its `Vec`); otherwise
    /// releases the `Vec`'s spare capacity.
    #[allow(dead_code)]
    pub(super) fn shrink_to_fit(&mut self) {
        if let Self::Many(v) = self {
            if v.len() == 1 {
                let pair = v[0];
                *self = Self::One(pair);
            } else {
                v.shrink_to_fit();
            }
        }
    }

    /// The postings as a slice: `from_ref` for the inline `One`, the `Vec` itself for `Many`.
    pub(super) fn as_slice(&self) -> &[(DocId, u32)] {
        match self {
            Self::One(pair) => std::slice::from_ref(pair),
            Self::Many(v) => v,
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Many(v) => v.len(),
        }
    }

    /// Heap bytes beyond the inline data: `0` for `One`, the `Vec` capacity for `Many`.
    #[allow(dead_code)]
    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::One(_) => 0,
            Self::Many(v) => v
                .capacity()
                .saturating_mul(std::mem::size_of::<(DocId, u32)>()),
        }
    }
}

/// One field's postings: per term, the docs holding it and its frequency in each, sorted ascending by [`DocId`],
/// so a term's document frequency is its posting's length.
#[derive(Debug, Default)]
pub(super) struct FieldIndex {
    postings: HashMap<TermId, PostingList>,
    total_tokens: usize,
    /// Documents with at least one token in this field, which its average length is over.
    doc_count: usize,
}

impl FieldIndex {
    /// The tokens the field holds over every document.
    #[cfg_attr(not(test), allow(dead_code, reason = "the base shard writer takes it once the index writes shards"))]
    pub(super) fn total_tokens(&self) -> usize {
        self.total_tokens
    }

    /// The documents with at least one token in the field.
    #[cfg_attr(not(test), allow(dead_code, reason = "the base shard writer takes it once the index writes shards"))]
    pub(super) fn doc_count(&self) -> usize {
        self.doc_count
    }

    /// Every term's postings, in no order, each ascending by doc.
    #[cfg_attr(not(test), allow(dead_code, reason = "the base shard writer takes it once the index writes shards"))]
    pub(super) fn postings_iter(&self) -> impl Iterator<Item = (TermId, &[(DocId, u32)])> {
        self.postings.iter().map(|(&id, posting)| (id, posting.as_slice()))
    }

    /// Posts `doc_id`'s `terms`, `doc_len` tokens long, interning each; returns the ids [`FieldIndex::remove_doc`]
    /// takes back out.
    pub(super) fn add_doc(
        &mut self,
        doc_id: DocId,
        terms: &HashMap<String, u32>,
        doc_len: usize,
        interner: &mut TermInterner,
    ) -> Vec<TermId> {
        self.total_tokens = self.total_tokens.saturating_add(doc_len);
        self.doc_count += usize::from(doc_len > 0);
        let mut ids = Vec::with_capacity(terms.len());
        for (term, &tf) in terms {
            let id = interner.intern(term);
            ids.push(id);
            self.postings
                .entry(id)
                .or_insert(PostingList::One((doc_id, tf)))
                .upsert(doc_id, tf);
        }
        ids.shrink_to_fit();
        ids
    }

    /// Takes `doc_id`, `doc_len` tokens long, out of the postings of `term_ids`, dropping a posting left empty.
    pub(super) fn remove_doc(&mut self, doc_id: DocId, term_ids: &[TermId], doc_len: usize) {
        self.total_tokens = self.total_tokens.saturating_sub(doc_len);
        self.doc_count = self.doc_count.saturating_sub(usize::from(doc_len > 0));
        for id in term_ids {
            let drop_entry = self
                .postings
                .get_mut(id)
                .is_some_and(|posting| posting.remove(doc_id));
            if drop_entry {
                self.postings.remove(id);
            }
        }
    }

    /// Adds each doc's BM25 score over `terms` in this field to `acc`, `weight` and `doc_len` giving a doc's
    /// field weight and token count, and sets the bit of each concept (the first 64) a doc matched.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn score_query(
        &self,
        terms: &[ResolvedTerm],
        num_docs: usize,
        k1: f64,
        b: f64,
        weight: impl Fn(DocId) -> f64,
        doc_len: impl Fn(DocId) -> usize,
        acc: &mut QueryScores,
    ) {
        if num_docs == 0 || self.total_tokens == 0 {
            return;
        }
        let n = num_docs as f64;
        let avgdl = (self.total_tokens as f64) / (self.doc_count.max(1) as f64);
        if avgdl <= 0.0 {
            return;
        }

        for term in terms {
            let Some(posting) = self.postings.get(&term.id) else {
                continue;
            };
            let df = posting.len() as f64;
            let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
            if idf <= 0.0 {
                continue;
            }
            for &(doc_id, tf) in posting.as_slice() {
                let tf_f = f64::from(tf);
                let dl = doc_len(doc_id) as f64;
                let denom = tf_f + k1 * (1.0 - b + b * (dl / avgdl));
                if denom > 0.0 {
                    let contrib = term.weight * weight(doc_id) * idf * (tf_f * (k1 + 1.0)) / denom;
                    *acc.scores.entry(doc_id).or_insert(0.0) += contrib;
                    if term.concept < 64 {
                        *acc.masks.entry(doc_id).or_insert(0) |= 1u64 << term.concept;
                    }
                }
            }
        }
    }

    /// The docs holding `id` in this field, ascending, with its frequency in each.
    #[cfg(test)]
    pub(super) fn posting(&self, id: TermId) -> Option<&[(DocId, u32)]> {
        self.postings.get(&id).map(PostingList::as_slice)
    }

    /// Shrinks every posting list (demoting one-entry `Many`s to inline `One`) and the postings map.
    #[allow(dead_code)]
    pub(super) fn shrink_to_fit(&mut self) {
        for list in self.postings.values_mut() {
            list.shrink_to_fit();
        }
        self.postings.shrink_to_fit();
    }

    /// Approximate heap bytes: map buckets plus the `Many` posting vectors (`One` adds none).
    pub(super) fn estimated_heap_bytes(&self) -> usize {
        self.postings
            .capacity()
            .saturating_mul(std::mem::size_of::<(TermId, PostingList)>().saturating_add(1))
            .saturating_add(
                self.postings
                    .values()
                    .map(PostingList::heap_bytes)
                    .fold(0usize, usize::saturating_add),
            )
    }

    /// `(total_tokens, doc_count, distinct terms)`, after checking every posting is non-empty and strictly
    /// ascending by doc.
    #[cfg(test)]
    pub(super) fn stats(&self) -> (usize, usize, usize) {
        for (id, posting) in &self.postings {
            let posting = posting.as_slice();
            assert!(!posting.is_empty(), "term {id} has an empty posting");
            assert!(
                posting.windows(2).all(|w| w[0].0 < w[1].0),
                "term {id} posting unsorted: {posting:?}"
            );
        }
        (self.total_tokens, self.doc_count, self.postings.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_interner_has_no_heap() {
        let interner = TermInterner::default();
        assert_eq!(interner.len(), 0);
        assert_eq!(interner.estimated_heap_bytes(), 0);
        assert_eq!(interner.lookup("anything"), None);
    }

    #[test]
    fn intern_lookup_roundtrip() {
        let mut interner = TermInterner::default();
        let alpha = interner.intern("alpha");
        let beta = interner.intern("beta");
        let empty = interner.intern("");
        assert_eq!(alpha, 0);
        assert_eq!(beta, 1);
        assert_eq!(empty, 2);
        assert_eq!(interner.lookup("alpha"), Some(alpha));
        assert_eq!(interner.lookup("beta"), Some(beta));
        assert_eq!(interner.lookup(""), Some(empty));
        assert_eq!(interner.intern("alpha"), alpha);
        assert_eq!(interner.lookup("gamma"), None);
        assert_eq!(interner.len(), 3);
    }

    #[test]
    fn many_terms_survive_collisions_and_resizing() {
        let mut interner = TermInterner::default();
        let mut ids = Vec::new();
        for i in 0..2_000u32 {
            ids.push(interner.intern(&format!("term-{i}-value")));
        }
        assert_eq!(interner.len(), 2_000);
        for (i, &id) in ids.iter().enumerate() {
            assert_eq!(id as usize, i);
            assert_eq!(interner.lookup(&format!("term-{i}-value")), Some(id));
            assert_eq!(interner.intern(&format!("term-{i}-value")), id);
        }
        assert_eq!(interner.len(), 2_000);
        assert_eq!(interner.lookup("term-2000-value"), None);
    }

    #[test]
    fn shrink_to_fit_reduces_heap_and_keeps_terms() {
        let mut interner = TermInterner::default();
        for i in 0..2_000u32 {
            interner.intern(&format!("term-{i}-value"));
        }
        let before = interner.estimated_heap_bytes();
        interner.shrink_to_fit();
        let after = interner.estimated_heap_bytes();
        assert!(
            after < before,
            "shrink_to_fit did not reduce heap: {before} -> {after}"
        );
        assert_eq!(interner.lookup("term-0-value"), Some(0));
        assert_eq!(interner.lookup("term-1999-value"), Some(1_999));
    }

    #[test]
    fn posting_list_shrink_demotes_single_entry_many() {
        let mut many = PostingList::Many(vec![(7, 3)]);
        many.shrink_to_fit();
        assert!(matches!(many, PostingList::One((7, 3))));

        let mut two = PostingList::Many(Vec::with_capacity(64));
        two.upsert(1, 1);
        two.upsert(2, 2);
        // `One` upgraded to `Many` above keeps len 2; shrinking keeps it a `Many`.
        two.shrink_to_fit();
        assert!(matches!(two, PostingList::Many(ref v) if v.len() == 2));
        assert_eq!(two.as_slice(), &[(1, 1), (2, 2)]);
    }

    #[test]
    fn field_index_shrink_demotes_single_entry_postings() {
        let mut postings: HashMap<TermId, PostingList> = HashMap::new();
        postings.insert(0, PostingList::Many(vec![(1, 2)]));
        postings.insert(1, PostingList::Many(vec![(1, 1), (2, 4)]));
        let mut field = FieldIndex {
            postings,
            total_tokens: 0,
            doc_count: 0,
        };
        field.shrink_to_fit();
        assert!(matches!(field.postings[&0], PostingList::One((1, 2))));
        assert_eq!(field.posting(1), Some(&[(1, 1), (2, 4)][..]));
    }
}
