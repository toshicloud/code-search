//! Definition evidence shared by exact search and trace. No additional shard fields.

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DefinitionRank {
    pub(crate) callers: usize,
    pub(crate) exported: bool,
}

impl<'a> GraphView<'a> {
    /// Borrow the declaration metadata directly, including inline test status.
    pub(crate) fn primary_defs<'s>(
        &'s self,
        name: &str,
    ) -> impl Iterator<Item = (&'a str, bool)> + use<'s, 'a> {
        self.defs_named(name)
            .filter(|d| !matches!(d.sym.kind, SymbolKind::Impl | SymbolKind::Module))
            .map(|d| (d.path, d.sym.is_test))
    }

    /// For each of `locs`, all named `name`, how many non-test files other than its own refer to it. A reference
    /// counts only for the definitions it scores best, and only with a confidence of at least 50.
    pub(super) fn external_caller_counts(
        &self,
        name: &str,
        locs: &[DefRef<'_>],
        allow: &impl Fn(&str) -> bool,
    ) -> Vec<usize> {
        let mut files: Vec<HashSet<&str>> = vec![HashSet::new(); locs.len()];
        let mut cache = ScoreCache::new(allow);
        let targets: Vec<_> = locs
            .iter()
            .map(|loc| {
                let target = Target {
                    path: loc.path,
                    name: loc.name,
                    container: loc.container,
                    start_line: loc.sym.start(),
                };
                let prepared = cache.prepared_target(self, &target);
                (target, prepared)
            })
            .collect();
        let mut scores = Vec::with_capacity(targets.len());
        for g in self.refs_named(name) {
            let g_path = g.path;
            if !cache.allows(g_path) {
                continue;
            }
            let production = !g.file.is_test_file(g_path);
            let counted = |v: &RefView| {
                production && !v.site.is_in_test() && !v.enclosing.is_some_and(|e| e.is_test)
            };
            let Some(view) = self.view(&g).filter(counted) else {
                continue;
            };
            scores.clear();
            scores.extend(targets.iter().map(|(target, prepared)| {
                cache.score_named(self, target, prepared, &view, target.name)
            }));
            let Some(best) = scores.iter().copied().flatten().max().filter(|&c| c >= 50) else {
                continue;
            };
            for (idx, (&score, loc)) in scores.iter().zip(locs).enumerate() {
                if score == Some(best) && g_path != loc.path {
                    files[idx].insert(g_path);
                }
            }
        }
        files.into_iter().map(|s| s.len()).collect()
    }
}
