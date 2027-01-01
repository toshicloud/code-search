//! Exact identifiers get a declaration tier above lexical mentions. Compare
//! graph evidence within that tier, retaining BM25 differences on ties.

use super::{QueryPlan, SymbolKind};
use crate::engine::CodeSearchIndex;
use crate::engine::graph::DefinitionRank;
use crate::engine::overlay::{DocKey, base_key, delta_key};
use std::collections::{HashMap, HashSet};

impl CodeSearchIndex {
    pub(in crate::engine) fn search_definitions(
        &self,
        plan: &mut QueryPlan,
        query: &str,
        allow: &impl Fn(&str) -> bool,
        wants_tests: bool,
    ) {
        let name = query
            .trim()
            .trim_matches(['`', '"', '\'', '(', ')', ',', ';']);
        if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return;
        }
        // Avoid an all-pairs caller census for ubiquitous names. They still
        // get the declaration tier, without resolving ambiguous references.
        let names = Default::default();
        let view = self.graph_view(&names);
        let mut record = |path: &str, is_test: bool, rank: DefinitionRank| {
            if (!is_test || wants_tests)
                && let Some(key) = self.live_key(path)
            {
                let entry = plan.definitions.entry(key).or_default();
                *entry = rank.max(*entry);
            }
        };
        let mut defs = view.primary_defs(name).filter(|(path, _)| allow(path));
        let Some((path, test)) = defs.next() else {
            return;
        };
        if defs.next().is_none() {
            record(path, test, DefinitionRank::default());
        } else if defs.nth(62).is_some() {
            for (path, test) in view.primary_defs(name).filter(|(path, _)| allow(path)) {
                record(path, test, DefinitionRank::default());
            }
        } else {
            for (rank, loc) in self.ranked_defs(name, allow) {
                if !matches!(loc.def.kind, SymbolKind::Impl | SymbolKind::Module) {
                    record(&loc.path, loc.is_test, rank);
                }
            }
        }
    }

    fn live_key(&self, path: &str) -> Option<DocKey> {
        self.path_to_id
            .get(path)
            .copied()
            .map(delta_key)
            .or_else(|| self.base.as_ref()?.lookup_live(path).map(base_key))
    }

    pub(in crate::engine) fn promote_definitions(
        &self,
        scores: &mut HashMap<DocKey, f64>,
        plan: &QueryPlan,
        demoted: &HashSet<DocKey>,
        preferred: &[&str],
    ) {
        if plan.definitions.is_empty() && preferred.is_empty() {
            return;
        }
        let mut peak = scores.values().copied().fold(0.0, f64::max);
        let lexical_peak = peak;
        for (key, rank) in &plan.definitions {
            if !demoted.contains(key)
                && let Some(score) = scores.get_mut(key)
            {
                // Saturate fan-in: a common hub should not make a namesake
                // disappear from an ambiguous answer.
                let hub = rank.callers as f64 / (rank.callers as f64 + 3.0);
                let evidence = 0.35 * hub + if rank.exported { 0.07 } else { 0.0 };
                *score = (*score * 1.15).max(lexical_peak * 1.01) * (1.0 + evidence);
                peak = peak.max(*score);
            }
        }
        for &path in preferred {
            if let Some(key) = self.live_key(path)
                && let Some(score) = scores.get_mut(&key)
            {
                *score += peak;
            }
        }
    }
}
