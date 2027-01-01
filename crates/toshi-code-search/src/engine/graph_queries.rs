//! Call graph queries over both live layers.
use super::*;

static SHARED_CALLER_CHECK_CACHE: std::sync::LazyLock<Mutex<CallerCheckCache>> =
    std::sync::LazyLock::new(Default::default);

/// Drop memoized caller reports for all shared clean shards.
pub fn clear_shared_caller_check_cache() {
    *SHARED_CALLER_CHECK_CACHE.lock().unwrap_or_else(PoisonError::into_inner) = Default::default();
}

impl GraphEdge {
    /// Whether this edge is in a standalone test file rather than an inline test block.
    pub fn in_test_file(&self) -> bool {
        ast::is_test_file_path(&self.path)
    }
}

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
        // Keep inline test evidence through compiler-edge merging, which uses it to
        // classify incoming sites. Only then apply the display cap to each source.
        let gather = GraphCaps { tests: usize::MAX, ..caps };
        let mut graph = view.symbol_graph(path, symbol, gather, &allow_path);
        view.merge_compiler_edges_into_symbol_graph(&self.compiler_edges(), path, symbol, gather, &allow_path, &mut graph);
        let tests = &mut graph.tests;
        // Retain only the first cap dedicated edges and the first cap inline
        // edges in file-diverse order before sorting this small shortlist.
        let mut taken = [0usize; 2];
        tests.retain(|edge| {
            let count = &mut taken[usize::from(edge.in_test_file())];
            *count += 1;
            *count <= caps.tests
        });
        tests.sort_by_cached_key(|edge| !edge.in_test_file());
        if caps.tests > 1 && tests.len() > caps.tests
            && let Some(inline) = tests.iter().position(|edge| !edge.in_test_file())
            && inline >= caps.tests
        {
            tests.swap(caps.tests - 1, inline);
        }
        tests.truncate(caps.tests);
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
        self.ranked_defs(query, allow_path).into_iter().map(|(_, loc)| loc).collect()
    }

    pub(super) fn ranked_defs(
        &self, query: &str, allow_path: impl Fn(&str) -> bool,
    ) -> Vec<(graph::DefinitionRank, SymbolLocation)> {
        self.graph_view(&Default::default()).ranked_defs(query, allow_path, |path, line| {
            self.file_content(path).is_some_and(|text| {
                let Some(line) = text.lines().nth(line.saturating_sub(1)) else { return false };
                let head = line.trim_start();
                head.starts_with("pub ") || head.starts_with("export ") || head.starts_with("public ")
            })
        })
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
        self.check_callers(path, symbol, reported, Some(&allow_path))
    }

    /// Check the entire live index without evaluating a path predicate on memo hits.
    pub fn caller_check_all(&self, path: &str, symbol: &SymbolDef, reported: &SymbolGraph) -> CallerCheckReport {
        self.check_callers(path, symbol, reported, None)
    }

    fn check_callers(
        &self, path: &str, symbol: &SymbolDef, reported: &SymbolGraph, filter: Option<&dyn Fn(&str) -> bool>,
    ) -> CallerCheckReport {
        if filter.is_some_and(|allow| !allow(path)) {
            return CallerCheckReport::unverified(None);
        }
        // An opaque predicate may change between calls. Recheck membership, but don't
        // sort, hash or allocate paths on a full-scope hit. None identifies this
        // generation's entire live set; filtered scopes use stable layer/doc ids.
        let mut excluded = Vec::new();
        if let Some(allow) = filter {
            for (id, doc) in self.live_docs() {
                if !allow(doc.path()) {
                    excluded.push(id);
                }
            }
        }
        let edges = self.compiler_edges();
        let version = self.content_version.load(Ordering::Acquire);
        let scope = if excluded.is_empty() {
            None
        } else {
            let mut cache = self.caller_check_cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((v, ids, digest)) = &cache.scope
                && *v == version && ids == &excluded
            {
                Some(*digest)
            } else {
                let mut hash = Sha256::new();
                for id in &excluded {
                    hash.update(id.to_le_bytes());
                }
                let digest = hash.finalize().into();
                cache.scope = Some((version, excluded.clone(), digest));
                Some(digest)
            }
        };
        // A compiler-edge overlay can change dispatch without changing any document.
        let open_id = self.base.as_ref().filter(|base| self.docs.is_empty() && edges.is_empty()
            && base.live_doc_count() == base.shard.doc_count() as usize).map(|base| base.shard.open_id);
        let (reports_cache, version) = if open_id.is_some() {
            (&*SHARED_CALLER_CHECK_CACHE, 0)
        } else {
            (&self.caller_check_cache, version)
        };
        let key = CallerCheckCacheKey::new(open_id, path, symbol, reported, scope);
        let hit = reports_cache.lock().unwrap_or_else(PoisonError::into_inner).get(version, &key);
        if let Some(hit) = hit {
            #[cfg(test)]
            if open_id.is_some() {
                self.caller_check_cache.lock().unwrap_or_else(PoisonError::into_inner).hits += 1;
            }
            return hit;
        }
        let present = self.symbols_in(path).iter()
            .any(|s| s == symbol || (s.name == symbol.name && s.start_line == symbol.start_line));
        if symbol.name.is_empty() || !present {
            return CallerCheckReport::unverified(Some(path.to_owned()));
        }
        #[cfg(test)]
        {
            self.caller_check_cache.lock().unwrap_or_else(PoisonError::into_inner).misses += 1;
        }
        let excluded: HashSet<_> = excluded.into_iter().collect();
        let admitted: HashSet<_> = self.live_docs().filter(|(id, _)| !excluded.contains(id)).map(|(_, d)| d.path()).collect();
        let (texts, shareable, read_failed) = self.census_inputs(path, symbol, reported, &admitted);
        let names = Default::default();
        let graph = self.graph_view(&names);
        let mut siblings = Vec::new();
        // Trace asks for one definition at a time. Warm only a bounded group with
        // identical inputs. A different scope or read-back edge set still misses.
        if shareable && !read_failed {
            let allow = |p: &str| admitted.contains(p);
            const MAX_SIBLINGS: usize = 7;
            let mut defs = graph.sibling_defs(&symbol.name)
                .filter(|(p, s)| allow(p) && (*p != path || s != symbol)).peekable();
            let candidates: HashSet<_> = if defs.peek().is_some() {
                texts.iter().map(|d| d.path.as_str()).collect()
            } else {
                HashSet::new()
            };
            for (other, def) in defs.take(MAX_SIBLINGS).filter(|(p, _)| candidates.contains(p)) {
                let caps = GraphCaps { callees: 0, ..GraphCaps::TRACE };
                let mut g = graph.symbol_graph(other, &def, caps, allow);
                graph.merge_compiler_edges_into_symbol_graph(&edges, other, &def, caps, &allow, &mut g);
                if g.callers.iter().chain(&g.tests).all(|e| candidates.contains(e.path.as_str())) {
                    siblings.push((other, def, g));
                }
            }
        }
        let mut targets = vec![(path, symbol, reported)];
        targets.extend(siblings.iter().map(|(p, s, g)| (*p, s, g)));
        let docs = texts.iter().filter(|d| !d.unreadable).map(|d| d.scan());
        let (mut reports, parse_failed) = caller_check::census_with_hashes(
            graph, Some(&edges), &targets, &admitted, docs,
        );
        for d in texts.iter().filter(|d| d.unreadable) {
            reports[0].mark_unverified(Some(d.path.as_str().to_owned()), 0);
        }
        if !read_failed && !parse_failed {
            let mut cache = reports_cache.lock().unwrap_or_else(PoisonError::into_inner);
            for ((p, s, g), result) in targets.iter().zip(&reports).skip(1) {
                cache.insert(version, CallerCheckCacheKey::new(open_id, p, s, g, scope), result.clone());
            }
            cache.insert(version, key, reports[0].clone());
        }
        reports.swap_remove(0)
    }
}

impl CallerCheckCacheKey {
    fn new(open_id: Option<u64>, path: &str, symbol: &SymbolDef, reported: &SymbolGraph, scope: Option<[u8; 32]>) -> Self {
        Self {
            open_id,
            path: path.to_owned(),
            symbol_name: symbol.name.clone(),
            symbol_kind: symbol.kind,
            start_line: symbol.start_line,
            end_line: symbol.end_line,
            admitted_digest: scope,
            reported_digest: hash_reported_edges(reported),
        }
    }
}

fn hash_reported_edges(reported: &SymbolGraph) -> [u8; 32] {
    let mut h = Sha256::new();
    for edges in [reported.callers.as_slice(), reported.tests.as_slice()] {
        let mut pairs: Vec<(&str, usize)> = edges.iter().map(|e| (e.path.as_str(), e.line)).collect();
        pairs.sort_unstable();
        h.update((pairs.len() as u64).to_le_bytes());
        for (path, line) in pairs {
            h.update((path.len() as u64).to_le_bytes());
            h.update(path.as_bytes());
            h.update((line as u64).to_le_bytes());
        }
    }
    h.finalize().into()
}
