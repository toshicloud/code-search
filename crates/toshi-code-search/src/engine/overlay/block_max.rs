//! Exact block MaxScore for sealed, homogeneous shards. The original scorer
//! handles overlays and copy demotion (which depends on non-winning docs).
use super::super::shard::postings::PostingCursor;
use super::*;
use std::collections::BinaryHeap;

struct Stream<'a> {
    cursor: PostingCursor<'a>,
    head: Option<(u32, u32)>,
    field: usize,
    weight: f64,
    test_field: bool,
    idf: f64,
    avg: f64,
    term: &'a scoring::PlannedTerm,
}

impl Stream<'_> {
    // A buffered head may belong to the previous block. Always include it.
    fn bound(&self) -> Option<(u32, u32)> {
        let (id, tf) = self.head?;
        Some(match self.cursor.block_bound() {
            Some((end, max)) => (end, max.max(tf)),
            None => (id, tf),
        })
    }

    fn contribution(&self, cfg: &CodeSearchConfig, tf: u32, len: usize, attenuation: f64) -> f64 {
        let tf = f64::from(tf);
        let denom = tf + cfg.k1 * (1.0 - cfg.b + cfg.b * (len as f64 / self.avg));
        if denom <= 0.0 {
            return 0.0;
        }
        self.term.weight * (self.weight * attenuation) * self.idf * (tf * (cfg.k1 + 1.0)) / denom
    }
}

impl CodeSearchIndex {
    pub(super) fn block_max_scores(
        &self,
        base: &BaseLayer,
        plan: &QueryPlan,
        wants_tests: bool,
        k: usize,
        allow: &impl Fn(&str) -> bool,
    ) -> Option<Scores> {
        let cfg = &self.config;
        if !self.docs.is_empty()
            || base.tombstoned_count != 0
            || base.shard.has_copies
            || self.len() < 128
            || k >= self.len()
            || !(0.0..=1.0).contains(&cfg.b)
            || !(0.0..=1e6).contains(&cfg.k1)
        {
            return None;
        }
        let mut streams = vec![];
        let terms: Vec<_> = plan
            .terms
            .iter()
            .filter_map(|t| Some((t, base.shard.lookup_term(&t.key)?)))
            .collect();
        for (field, (_, weight, test_field, _)) in self.scored_fields().into_iter().enumerate() {
            if !(0.0..=1e6).contains(&weight) {
                return None;
            }
            let (tokens, docs) = base.live_field_stats(field);
            if tokens == 0 {
                continue;
            }
            let avg = tokens as f64 / docs.max(1) as f64;
            for &(term, id) in &terms {
                let Some(mut cursor) = base.shard.postings(field, id) else {
                    continue;
                };
                let df = cursor.len() as f64;
                let idf = ((self.len() as f64 - df + 0.5) / (df + 0.5) + 1.0).ln();
                let head = cursor.next();
                streams.push(Stream {
                    cursor,
                    head,
                    field,
                    weight,
                    test_field,
                    idf,
                    avg,
                    term,
                });
            }
        }
        if !streams.iter().any(|s| s.cursor.block_bound().is_some()) {
            return None;
        }
        let mut heap = BinaryHeap::new();
        let mut scores = HashMap::new();
        let mut masks = HashMap::new();
        // Scores are positive finite doubles, so their bits have numeric order.
        let mut first = 0;
        while let Some(end) = streams.iter().filter_map(|s| s.bound().map(|b| b.0)).min() {
            let threshold = if heap.len() < k {
                0.0
            } else {
                f64::from_bits(heap.peek().copied().map(|std::cmp::Reverse(bits)| bits)?)
            };
            let mut upper = 0.0;
            for s in &streams {
                if let Some((id, _)) = s.head
                    && id <= end
                {
                    // Monotone in tf, antitone in length. Round outward to cover
                    // division and the intermediate BM25 products at saturation.
                    upper +=
                        s.contribution(cfg, s.bound()?.1, base.shard.min_lengths[s.field], 1.0);
                }
            }
            // Exact declarations can rise above the lexical peak after scoring.
            let protected = plan
                .definitions
                .range(base_key(first)..=base_key(end))
                .next()
                .is_some();
            first = end.saturating_add(1);
            if !protected && upper * scoring::EXACT_DEF_BOOST * (1.0 + 1e-10) < threshold {
                for s in &mut streams {
                    if s.head.is_some_and(|p| p.0 <= end) {
                        s.head = s.cursor.skip_to(end + 1);
                    }
                }
                continue;
            }
            let mut touched = Vec::new();
            for s in &mut streams {
                while let Some((id, tf)) = s.head.filter(|p| p.0 <= end) {
                    s.head = s.cursor.next();
                    let doc = base.shard.doc(id)?;
                    let key = base_key(id);
                    let attenuation = if !wants_tests && (s.test_field || doc.is_test_file) {
                        TEST_ATTENUATION
                    } else {
                        1.0
                    };
                    let len = doc.field_lens[s.field];
                    if tf == 0 && cfg.k1 * (1.0 - cfg.b + cfg.b * (len as f64 / s.avg)) <= 0.0 {
                        continue;
                    }
                    *scores.entry(key).or_insert_with(|| {
                        touched.push(id);
                        0.0
                    }) += s.contribution(cfg, tf, len, attenuation);
                    if s.term.concept < 64 {
                        *masks.entry(key).or_insert(0) |= 1u64 << s.term.concept;
                    }
                }
            }
            for id in touched {
                let key = base_key(id);
                let lower = scores[&key]
                    * plan.score_coverage_multiplier(masks.get(&key).copied().unwrap_or(0))
                    * plan.path_weight(base.path(id));
                if lower > threshold && allow(base.path(id)) {
                    heap.push(std::cmp::Reverse(lower.to_bits()));
                    if heap.len() > k {
                        heap.pop();
                    }
                }
            }
        }
        Some((scores, masks))
    }
}

#[test]
fn block_max_prunes_and_matches_exhaustive_top_k() {
    let mut index = CodeSearchIndex::new();
    for i in 0..640 {
        let text = if i < 128 {
            "alpha beta ".repeat(24)
        } else {
            format!("alpha beta {}", "other ".repeat(100))
        };
        assert!(index.upsert_file(format!("d{i:04}.txt"), &text));
    }
    let queries = ["alpha", "alpha beta"];
    let exhaustive = queries.map(|q| index.search_filtered(q, 9, |p| !p.ends_with("0.txt")));
    assert!(index.seal_to_shard(&crate::shard_store::InMemoryShardStore::new(), "max"));
    for (q, expected) in queries.into_iter().zip(exhaustive) {
        let plan = scoring::plan_query(q);
        let base = index.base.as_ref().unwrap();
        let pruned = index
            .block_max_scores(base, &plan, false, 9, &|_| true)
            .unwrap();
        assert!(pruned.0.len() < index.overlay_scores(base, &plan, false).0.len());
        assert_eq!(
            index.search_filtered(q, 9, |p| !p.ends_with("0.txt")),
            expected
        );
    }
}
