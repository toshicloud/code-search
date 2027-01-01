//! Call graph queries over both live layers.
use super::*;

impl CodeSearchIndex {
    /// The call graph across the live base docs, where there is a base, and the delta.
    pub(super) fn graph_view<'a>(&'a self, names: &'a shard::scratch::TextSlots) -> graph::GraphView<'a> {
        graph::GraphView::with_names(self.base.as_ref(), &self.graph, names)
    }

    /// The 1-hop callers, tests and callees of `symbol`, defined in the indexed file `path`, with every edge's
    /// path admitted by `allow_path`, best first and cut to `caps`.
    pub fn symbol_graph(
        &self,
        path: &str,
        symbol: &SymbolDef,
        caps: GraphCaps,
        allow_path: impl Fn(&str) -> bool,
    ) -> SymbolGraph {
        let names = Default::default();
        let view = self.graph_view(&names);
        let mut graph = view.symbol_graph(path, symbol, caps, &allow_path);
        view.merge_compiler_edges_into_symbol_graph(&self.compiler_edges(), path, symbol, caps, &allow_path, &mut graph);
        graph
    }

    /// The callers of `symbol`, defined in the indexed file `path`, up to `max_depth` (at most 2) hops out, in paths
    /// `allow_path` admits, best first and cut to `cap`.
    pub fn transitive_callers(
        &self,
        path: &str,
        symbol: &SymbolDef,
        max_depth: u8,
        cap: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> TransitiveCallersReport {
        let names = Default::default();
        let view = self.graph_view(&names);
        let mut report = view.transitive_callers(path, symbol, max_depth, cap, &allow_path);
        view.merge_compiler_edges_into_transitive_callers(
            &self.compiler_edges(), path, symbol, (max_depth, cap), &allow_path, &mut report,
        );
        report
    }

    /// Callees up to the requested depth, admitted by `allow_path` and capped per depth.
    pub fn transitive_callees(
        &self,
        path: &str,
        symbol: &SymbolDef,
        max_depth: u8,
        cap: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> graph::TransitiveCalleesReport {
        self.graph_view(&Default::default()).transitive_callees(path, symbol, max_depth, cap, allow_path)
    }

    /// The files that depend on the indexed file `rel_path`, in paths `allow_path` admits and cut to `cap`.
    pub fn file_impact(&self, rel_path: &str, cap: usize, allow_path: impl Fn(&str) -> bool) -> FileImpactReport {
        self.graph_view(&Default::default()).file_impact(rel_path, cap, allow_path)
    }

    /// The symbols `diffs` remove, each with up to `max_sites_per_symbol` surviving sites in paths `allow_path`
    /// admits.
    pub fn removed_symbols(
        &self,
        diffs: &[FileDiff],
        max_sites_per_symbol: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> RemovedSymbolsReport {
        self.graph_view(&Default::default()).removed_symbols(diffs, max_sites_per_symbol, allow_path)
    }

    /// The definitions `query` names (`parse`, `Foo::parse` or `Foo.parse`) in paths `allow_path` admits,
    /// production code first.
    pub fn find_defs(&self, query: &str, allow_path: impl Fn(&str) -> bool) -> Vec<SymbolLocation> {
        self.graph_view(&Default::default()).find_defs(query, allow_path)
    }

    /// The lexical census of `symbol`, defined in `path`: complete when every mention of its name (or an import
    /// alias of it) in the files `allow_path` admits is its definition, an import, an edge of `reported`, another
    /// definition or a call on another known container that can't dispatch to it; otherwise the open frontier. A symbol
    /// no longer in `path` is unverified, and a path `allow_path` rejects is never read, counted or named.
    pub fn caller_check(
        &self,
        path: &str,
        symbol: &SymbolDef,
        reported: &SymbolGraph,
        allow_path: impl Fn(&str) -> bool,
    ) -> CallerCheckReport {
        if !allow_path(path) {
            return CallerCheckReport::unverified(None);
        }
        let present = self
            .symbols_in(path)
            .iter()
            .any(|s| s == symbol || (s.name == symbol.name && s.start_line == symbol.start_line));
        if symbol.name.is_empty() || !present {
            return CallerCheckReport::unverified(Some(path.to_owned()));
        }
        let admitted: HashSet<&str> = self.live_docs().map(|(_, d)| d.path()).filter(|p| allow_path(p)).collect();
        let compiler_edges_guard = self.compiler_edges();
        let version = self.content_version.load(Ordering::Acquire);
        let key = CallerCheckCacheKey {
            path: path.to_owned(),
            symbol_name: symbol.name.clone(),
            symbol_kind: symbol.kind,
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            admitted_digest: hash_admitted_paths(&admitted),
            reported_digest: hash_reported_edges(reported),
        };
        {
            let mut cache = self.caller_check_cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = cache.get(version, &key) {
                return hit;
            }
            #[cfg(test)]
            {
                cache.misses += 1;
            }
        }
        // Only the files that can name the symbol are inflated; the census still counts and resolves over every admitted one.
        let texts = self.census_candidates(path, symbol, reported, &admitted);
        let docs = texts.iter().filter(|d| !d.unreadable).map(|d| {
            (d.path.as_str(), &*d.text, self.find(d.path.as_str()).and_then(DocRef::sha256))
        });
        let mut report = caller_check::census_with_hashes(
            self.graph_view(&Default::default()), Some(&compiler_edges_guard), path, symbol, reported, &admitted, docs,
        );
        for d in texts.iter().filter(|d| d.unreadable) {
            report.mark_unverified(Some(d.path.as_str().to_owned()), 0);
        }
        // Never cache reports with unverified files (including transient external-content read failures).
        if report.unverified_files == 0 {
            self.caller_check_cache.lock().unwrap_or_else(PoisonError::into_inner).insert(version, key, report.clone());
        }
        report
    }
}
