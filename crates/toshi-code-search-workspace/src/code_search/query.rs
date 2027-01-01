//! Read access and graph queries on the workspace index.

use super::*;
use toshi_code_search::engine::SearchIntent;

impl WorkspaceCodeSearch {
    /// The indexed text of the workspace-relative `path`, where it is indexed.
    pub fn file_content(&self, path: &str) -> Option<Cow<'_, str>> {
        self.index.file_content(path)
    }

    /// Whether the workspace-relative `path` is indexed, without reading its text.
    pub fn has_file(&self, path: &str) -> bool {
        self.index.has_file(path)
    }

    /// The folded workspace root.
    pub fn workspace_root(&self) -> &str {
        &self.workspace_root
    }

    /// The largest file size in bytes this index accepts.
    pub fn max_file_bytes(&self) -> usize {
        self.max_file_bytes
    }

    /// The best `limit` files for `query`, best first; none while the root `.gitignore`'s rules can't be had,
    /// since its new rules may ignore any file indexed under the old ones.
    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.search(query, limit)
    }

    /// [`WorkspaceCodeSearch::search`] over only the files `allow_path` admits, each rejected before the cut to
    /// `limit`.
    pub fn search_filtered(
        &self,
        query: &str,
        limit: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<SearchHit> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.search_filtered(query, limit, allow_path)
    }

    /// [`WorkspaceCodeSearch::search_filtered`] over only the files `policy` also lets be read, as
    /// [`WorkspaceCodeSearch::readable_hits`] tells it.
    pub fn search_filtered_readable(
        &self,
        query: &str,
        limit: usize,
        policy: Option<&ReadPolicy>,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<SearchHit> {
        self.search_scoped_readable(query, limit, policy, DocClass::default(), allow_path)
    }

    /// [`WorkspaceCodeSearch::search_filtered_readable`] for a caller whose scope asks for the files of `asked`
    /// ([`CodeSearchIndex::search_scoped`]).
    pub fn search_scoped_readable(
        &self,
        query: &str,
        limit: usize,
        policy: Option<&ReadPolicy>,
        asked: DocClass,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<SearchHit> {
        self.search_with_intent(query, limit, policy, SearchIntent { asked, ..Default::default() }, allow_path)
    }

    pub(crate) fn search_with_intent(
        &self, query: &str, limit: usize, policy: Option<&ReadPolicy>,
        intent: SearchIntent<'_>, allow_path: impl Fn(&str) -> bool,
    ) -> Vec<SearchHit> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        let readable = self.readable_by(policy);
        self.index.search_with_intent(query, limit, intent, |path| {
            allow_path(path) && readable(path)
        })
    }

    /// Whether the indexed file at `rel` is generated code or a fixture.
    pub fn doc_class(&self, rel: &str) -> DocClass {
        self.index.doc_class(rel)
    }

    /// How many files are indexed.
    pub fn indexed_files(&self) -> usize {
        self.index.len()
    }

    /// The symbols defined in the indexed file at `rel_path`; none where it isn't indexed, or while the root
    /// `.gitignore`'s rules can't be had.
    pub fn symbols_in(&self, rel_path: &str) -> Cow<'_, [SymbolDef]> {
        if self.gitignore_unreadable {
            return Cow::Borrowed(&[]);
        }
        self.index.symbols_in(rel_path)
    }

    pub fn record_compiler_edges(&self, edges: impl IntoIterator<Item = CompilerEdge>) -> usize {
        if self.gitignore_unreadable {
            0
        } else {
            self.index.record_compiler_edges(edges)
        }
    }
    pub fn compiler_edges_harvested(&self, rel: &str, sym: &str, sha: &str) -> bool {
        !self.gitignore_unreadable && self.index.compiler_edges_harvested(rel, sym, sha)
    }
    pub fn mark_compiler_edges_harvested(&self, rel: &str, sym: &str, sha: &str) {
        if !self.gitignore_unreadable {
            self.index.mark_compiler_edges_harvested(rel, sym, sha);
        }
    }
    pub fn scip_already_ingested(&self, digest: &str, scope_key: &str) -> bool {
        !self.gitignore_unreadable && self.index.scip_already_ingested(digest, scope_key)
    }
    pub fn ingest_scip_bytes(
        &self,
        bytes: &[u8],
        digest: &str,
        scope_key: &str,
        allow: impl Fn(&str) -> bool,
    ) -> usize {
        if self.gitignore_unreadable {
            return 0;
        }
        self.index
            .ingest_scip_bytes(bytes, digest, scope_key, allow)
            .unwrap_or(0)
    }
    /// One-hop edges admitted by `allow`; none while the root ignore rules are unavailable.
    pub fn symbol_graph(
        &self,
        rel: &str,
        symbol: &SymbolDef,
        caps: GraphCaps,
        allow: impl Fn(&str) -> bool,
    ) -> SymbolGraph {
        if self.gitignore_unreadable {
            return SymbolGraph::default();
        }
        self.index.symbol_graph(rel, symbol, caps, allow)
    }
    pub(crate) fn impl_files_for(
        &self,
        name: &str,
        max_files: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        if self.gitignore_unreadable || max_files == 0 {
            return Vec::new();
        }
        self.index.impl_files_for(name, max_files, allow_path)
    }
    /// The types that implement or extend the `name` declared in `rel`, in paths `allow` admits.
    pub fn implementers(
        &self,
        name: &str,
        rel: &str,
        allow: impl Fn(&str) -> bool,
    ) -> Vec<Implementer> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.implementers(name, Some(rel), allow)
    }
    /// The trait methods a call may reach `symbol` (defined in `rel`) through, with every path one `allow` admits.
    pub fn trait_dispatch(
        &self,
        rel: &str,
        symbol: &SymbolDef,
        caps: GraphCaps,
        allow: impl Fn(&str) -> bool,
    ) -> Vec<TraitDispatch> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.trait_dispatch(rel, symbol, caps, allow)
    }
    /// The tests that reach any of `seeds` through at most three calls, nearest first, cut to `cap`; `confirm` says of
    /// each path it is given whether its file still reads back.
    pub fn reaching_tests(
        &self,
        seeds: &[(String, SymbolDef)],
        cap: usize,
        allow: impl Fn(&str) -> bool,
        confirm: impl Fn(&[&str]) -> Vec<bool>,
    ) -> ReachingTests {
        if self.gitignore_unreadable {
            return ReachingTests::default();
        }
        self.index.reaching_tests(seeds, cap, allow, confirm)
    }
    /// The test files that by name and place are `rel`'s own, cut to `cap`.
    pub fn nearby_tests(&self, rel: &str, cap: usize, allow: impl Fn(&str) -> bool) -> Vec<String> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.nearby_tests(rel, cap, allow)
    }
    /// The callers of `symbol` (defined in `rel`) up to `max_depth` (at most 10) hops out, paths admitted by `allow`, cut to `cap`.
    pub fn transitive_callers(
        &self,
        rel: &str,
        symbol: &SymbolDef,
        max_depth: u8,
        cap: usize,
        allow: impl Fn(&str) -> bool,
    ) -> TransitiveCallersReport {
        if self.gitignore_unreadable {
            return TransitiveCallersReport::default();
        }
        self.index
            .transitive_callers(rel, symbol, max_depth, cap, allow)
    }
    /// Callees up to ten hops out, admitted by `allow` and capped per depth.
    pub fn transitive_callees(
        &self,
        rel: &str,
        symbol: &SymbolDef,
        max_depth: u8,
        cap: usize,
        allow: impl Fn(&str) -> bool,
    ) -> TransitiveCalleesReport {
        if self.gitignore_unreadable {
            return TransitiveCalleesReport::default();
        }
        self.index
            .transitive_callees(rel, symbol, max_depth, cap, allow)
    }
    /// Build history outside the shared index lock, with the same repository lineage.
    pub fn cochange_prewarm_shell(&self) -> Option<Self> {
        if self.gitignore_unreadable {
            return None;
        }
        let provider = self.git_history.as_ref()?;
        let mut shell = Self::new(&self.workspace_root).ok()?.with_git_history(Arc::clone(provider));
        shell.shard_store.clone_from(&self.shard_store);
        Some(shell)
    }

    /// Prewarm now publishes directly to the shared cache. Kept for hosts
    /// that hand the shell back after warming it outside the index lock.
    pub fn adopt_cochange(&mut self, _built: Self) {}
    /// Warm the git co-change cache for HEAD so the first trace doesn't pay cold `git log`.
    pub fn prewarm_cochange(&self) {
        self.prewarm_cochange_readable(None);
    }
    /// [`Self::prewarm_cochange`] for the history `policy` lets be read.
    pub fn prewarm_cochange_readable(&self, policy: Option<&ReadPolicy>) {
        if !self.gitignore_unreadable && self.git_history.is_some() {
            let _ = self.also_changed_readable("", 0, policy, |_| false);
        }
    }
    /// Whether the index holds only part of the workspace because its last walk stopped at a limit.
    pub fn is_walk_capped(&self) -> bool {
        self.last_walk_capped
    }
    /// The files that depend on the indexed file `rel`, paths admitted by `allow`, cut to `cap`.
    pub fn file_impact(
        &self,
        rel: &str,
        cap: usize,
        allow: impl Fn(&str) -> bool,
    ) -> FileImpactReport {
        if self.gitignore_unreadable {
            return FileImpactReport {
                target_path: rel.to_owned(),
                ..FileImpactReport::default()
            };
        }
        self.index.file_impact(rel, cap, allow)
    }
    /// The symbols `diffs` remove and the sites in paths `allow` admits that still name them, up to `max_sites_per_symbol` each.
    pub fn audit_removed_symbols(
        &self,
        diffs: &[FileDiff],
        max_sites_per_symbol: usize,
        allow: impl Fn(&str) -> bool,
    ) -> RemovedSymbolsReport {
        if self.gitignore_unreadable {
            return RemovedSymbolsReport::default();
        }
        self.index
            .removed_symbols(diffs, max_sites_per_symbol, allow)
    }
    /// The definitions `query` names (`parse`, `Foo::parse`, `Foo.parse`) in paths `allow_path` admits; none
    /// while the root `.gitignore`'s rules can't be had.
    pub fn find_defs(&self, query: &str, allow_path: impl Fn(&str) -> bool) -> Vec<SymbolLocation> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.find_defs(query, allow_path)
    }
    /// Check `reported` against the lexical census of `symbol` over allowed files ([`CodeSearchIndex::caller_check`]).
    /// Unverified, never complete, while root ignore rules are unavailable.
    pub(crate) fn caller_check_all(
        &self, path: &str, symbol: &SymbolDef, graph: &SymbolGraph,
    ) -> CallerCheckReport {
        if self.gitignore_unreadable { return CallerCheckReport::unverified(None); }
        self.index.caller_check_all(path, symbol, graph)
    }

    pub fn caller_check(
        &self,
        rel_path: &str,
        symbol: &SymbolDef,
        reported: &SymbolGraph,
        allow_path: impl Fn(&str) -> bool,
    ) -> CallerCheckReport {
        if self.gitignore_unreadable {
            return CallerCheckReport::unverified(None);
        }
        self.index
            .caller_check(rel_path, symbol, reported, allow_path)
    }
    /// Every indexed path `allow_path` admits, sorted; none while the root `.gitignore`'s rules can't be had.
    pub fn indexed_paths(&self, allow_path: impl Fn(&str) -> bool) -> Vec<String> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.indexed_paths(allow_path)
    }
}
