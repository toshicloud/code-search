//! Combine evidence using the existing union of per-document concept masks.
//! No extra postings, stored fields, or per-hit maps.

use super::{PlannedTerm, QueryPlan, is_prose_stopword};
use crate::engine::for_each_token;

const SYNONYMS: &[&[&str]] = &[
    &["collapse", "fold"],
    &["egress", "outbound"],
    &["ingress", "inbound"],
    &["redact", "scrub", "mask"],
    &["evict", "expire", "prune"],
    &["debounce", "throttle"],
    &["parse", "decode"],
    &["serialize", "encode"],
    &["retry", "backoff"],
    &["auth", "credential"],
];
const RELATED: f64 = 0.35;
const META: &[&str] = &[
    "check", "lint", "script", "spec", "guard", "tool", "bench", "fixture",
];
const SOURCE_DIRS: &[&str] = &["src", "lib", "pkg", "crates", "packages", "app"];
const META_DIRS: &[&str] = &[
    "tools",
    "scripts",
    "checks",
    "bench",
    "benches",
    "benchmarks",
];

pub(in crate::engine) struct Coverage {
    weights: [f64; 64],
    total: f64,
    prefer_source: bool,
}

impl QueryPlan {
    pub(in crate::engine) fn conceptual(&self) -> bool {
        self.content_mask.count_ones() >= 3
    }

    pub(super) fn expand_concepts(&mut self, words: &[&str]) {
        if words.iter().filter(|w| !is_prose_stopword(w)).count() < 3 || self.concepts.len() > 64 {
            return;
        }
        for (i, concept) in self.concepts.iter().enumerate() {
            if !is_prose_stopword(&concept.exact) {
                self.content_mask |= 1 << i;
            }
        }
        // On short prose queries reserve the upper half of the same mask for
        // weak evidence. A synonym cannot count twice or replace an exact hit.
        if !self.conceptual() || self.concepts.len() > 32 {
            return;
        }
        for &group in SYNONYMS {
            let mut matching = self.concepts.iter().enumerate().filter(|(_, c)| {
                group.iter().any(|&word| {
                    c.exact == word
                        || c.stem.as_deref().and_then(|s| s.strip_prefix('~'))
                            == Some(word.trim_end_matches('e'))
                })
            });
            let Some((i, _)) = matching.next() else {
                continue;
            };
            if matching.next().is_some() {
                continue;
            }
            for &word in group {
                if self.terms.iter().any(|t| t.key == word) {
                    continue;
                }
                let root = word.trim_end_matches('e');
                if self.concepts[i]
                    .stem
                    .as_deref()
                    .and_then(|s| s.strip_prefix('~'))
                    == Some(root)
                {
                    continue;
                }
                self.terms.push(PlannedTerm {
                    key: word.into(),
                    weight: RELATED,
                    concept: i + 32,
                });
                self.snippet_terms.insert(word.into());
            }
        }
    }

    pub(in crate::engine) fn coverage_weights(
        &self,
        masks: impl Iterator<Item = u64>,
        docs: usize,
    ) -> Option<Coverage> {
        if !self.conceptual() {
            return None;
        }
        let mut weights = [0.0; 64];
        for mask in masks {
            let mut bits = self.covered(mask);
            while bits != 0 {
                weights[bits.trailing_zeros() as usize] += 1.0;
                bits &= bits - 1;
            }
        }
        let mut total = 0.0;
        for df in &mut weights {
            if *df > 0.0 {
                // Smooth rare terms so an incidental singleton can't dominate.
                *df = 1.0 + ((docs as f64 + 1.0) / (*df + 0.5)).ln().sqrt();
                total += *df;
            }
        }
        let prefer_source = !self.exact.iter().any(|word| {
            META.contains(&word.as_str())
                || META.contains(&word.trim_end_matches('s'))
                || matches!(word.as_str(), "benches" | "benchmark" | "benchmarks")
        });
        Some(Coverage {
            weights,
            total: total.max(1.0),
            prefer_source,
        })
    }

    fn covered(&self, mask: u64) -> u64 {
        let related = if self.concepts.len() <= 32 {
            mask >> 32
        } else {
            0
        };
        (mask | related) & self.content_mask
    }

    pub(in crate::engine) fn relevance(
        &self,
        path: &str,
        mask: u64,
        coverage: &Coverage,
        exact: f64,
    ) -> f64 {
        let mut bits = self.covered(mask);
        let mut weight = 0.0;
        while bits != 0 {
            let i = bits.trailing_zeros() as usize;
            weight += coverage.weights[i] * if mask & (1 << i) != 0 { 1.0 } else { RELATED };
            bits &= bits - 1;
        }
        let share = weight / coverage.total;
        // A single named symbol is weak evidence for a sentence. Keep
        // its exact boost proportional to how much of the request it explains.
        let mut factor = (0.25 + 0.75 * share * share) * (1.0 + (exact - 1.0) * share) / exact;
        let mut dirs = path.rsplit(['/', '\\']);
        let file = dirs.next().unwrap_or(path);
        let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
        let mut path_mask = 0;
        let hit = |path_mask: &mut u64, token: &str| {
            if let Some(term) = self
                .terms
                .iter()
                .find(|t| t.key == token && t.concept < self.concepts.len())
            {
                *path_mask |= (1 << term.concept) & self.content_mask;
            }
        };
        for_each_token(stem, &mut |token| hit(&mut path_mask, token));
        let leaf = path_mask != 0;
        let mut source = false;
        let mut meta = false;
        for dir in dirs {
            source |= SOURCE_DIRS.contains(&dir);
            meta |= META_DIRS.contains(&dir);
            for_each_token(dir, &mut |token| hit(&mut path_mask, token));
        }
        if coverage.prefer_source {
            factor *= if meta {
                0.94
            } else if source {
                1.06
            } else {
                1.0
            };
        }
        let count = path_mask.count_ones();
        if count >= 2 {
            factor *= 1.0 + 0.25 * f64::from(count.min(4) - 1);
            if leaf {
                factor *= if exact > 1.0 { 1.4 } else { 1.25 };
            }
        }
        factor
    }
}
