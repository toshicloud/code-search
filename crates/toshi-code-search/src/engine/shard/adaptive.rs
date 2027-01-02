//! Minimum serialized cost, including every skip, tail, frequency and bound.
use super::*;

pub(super) enum List<'a> {
    Docs(&'a [u32]),
    Field(&'a [(u32, u32)]),
}

pub(super) fn encode(
    list: List<'_>,
    docs: usize,
    out: &mut Vec<u8>,
    off: usize,
) -> Result<u64, &'static str> {
    let (df, singleton) = match list {
        List::Docs(ids) => (ids.len(), (ids[0], 1)),
        List::Field(pairs) => (pairs.len(), pairs[0]),
    };
    if matches!(list, List::Docs(_)) && trigram::ubiquitous(docs, df) && df <= META_DF_MASK as usize {
        return Ok(FLAG_OMITTED_ALL | df as u64);
    }
    if df == 1 {
        return Ok(META_INLINE | (u64::from(singleton.0) << 32) | u64::from(singleton.1));
    }
    let start = out.len();
    if off > MAX_ADDRESS || df > META_DF_MASK as usize {
        return Err("posting offset or frequency too large");
    }
    let meta = ((off as u64) << 32) | df as u64;
    let at = |i: usize| match list {
        List::Docs(ids) => (ids[i], None),
        List::Field(pairs) => (pairs[i].0, Some(pairs[i].1)),
    };
    let mut prev = 0;
    let mut freq_bytes = 0;
    for i in 0..df {
        let (doc, tf) = at(i);
        push_varint(out, doc - prev);
        if let Some(tf) = tf {
            let from = out.len();
            push_varint(out, tf);
            freq_bytes += out.len() - from;
        }
        prev = doc;
    }
    let end = out.len();
    let mut best = end - start;
    let mut flag = 0;
    if df >= bp128::MIN_DF {
        match list {
            List::Docs(ids) => bp128::encode_doc_list(ids, out)?,
            List::Field(pairs) => bp128::encode_field_list(pairs, out)?,
        }
        if out.len() - end < best {
            flag = FLAG_BP128;
            best = out.len() - end;
        }
    }
    let bit_bytes = docs.div_ceil(8);
    if df > docs / 8 && bit_bytes + freq_bytes < best {
        out.truncate(start);
        out.resize(start + bit_bytes, 0);
        for i in 0..df {
            let (id, tf) = at(i);
            out[start + id as usize / 8] |= 1 << (id % 8);
            if let Some(tf) = tf {
                push_varint(out, tf);
            }
        }
        return Ok(meta | FLAG_BITSET);
    }
    if flag != 0 {
        out.copy_within(end.., start);
    }
    out.truncate(start + best);
    Ok(meta | flag)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zero_max_is_not_an_absent_bound() {
        let pairs: Vec<_> = (0..129).map(|i| (i, 0)).collect();
        let mut bytes = vec![];
        let meta = encode(List::Field(&pairs), 129, &mut bytes, 0).unwrap();
        let mut cursor = postings::PostingCursor::new(&bytes, meta, 129);
        assert_eq!(cursor.block_bound(), Some((127, 0)));
        assert_eq!(cursor.nth(127), Some((127, 0)));
        assert_eq!(cursor.block_bound(), Some((128, 0)));
        assert!(postings::PostingCursor::validate_in(&bytes, meta, 129, 0).is_none());
        bytes[10] = 1;
        assert!(postings::PostingCursor::validate_in(&bytes, meta, 129, 0).is_none());
    }

    #[test]
    fn exact_cost_beats_fixed_thresholds() {
        let sparse: Vec<_> = (0..128)
            .map(|i| i + if i > 100 { 50_000 } else { 0 })
            .collect();
        let dense: Vec<_> = (0..128).map(|i| i * 2).collect();
        for (ids, docs, expected) in [
            (&sparse, 60_000, 0),
            (&dense, 2048, FLAG_BP128),
            (&dense, 384, FLAG_BP128),
            (&dense, 256, FLAG_OMITTED_ALL),
        ] {
            let mut out = vec![];
            let meta = encode(List::Docs(ids), docs, &mut out, 0).unwrap();
            assert_eq!(meta & (FLAG_BITSET | FLAG_BP128), expected);
            assert!(out.len() <= ids.len() + 2);
        }
        let mut out = vec![];
        let meta = encode(List::Docs(&dense[..100]), 300, &mut out, 0).unwrap();
        assert_eq!(meta & FLAG_OMITTED_ALL, FLAG_BP128);
        let pairs: Vec<_> = sparse.iter().map(|&id| (id, 1)).collect();
        out.clear();
        let meta = encode(List::Field(&pairs), 60_000, &mut out, 0).unwrap();
        assert_eq!(meta & (FLAG_BITSET | FLAG_BP128), FLAG_BP128);
        assert_ne!(out[8] & pef::TAG, 0);
        assert!(std::mem::size_of::<postings::PostingCursor>() <= 80);
    }
}
