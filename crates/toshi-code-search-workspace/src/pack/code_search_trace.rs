//! `code_search`'s symbol view over the index's 1-hop graph: the best hit's matched symbol whole, the
//! `callers:`, `tests:` and `callees:` footer of the best hits, and `mode: "trace"`, which answers the
//! definitions a symbol name (`parse`, `Foo::parse`, `Foo.parse`) names, each whole and with more of its graph.
//!
//! Every graph edge and definition shown is at a path [`Scope::allows`]: below the call's prefix, not found gone,
//! inside the workspace root and readable under the asking session's policy, so a caller, test or callee in a file
//! the call may not see is never named. Each graph edge's file must also read back through the asking session's
//! backend as indexed ([`Scope::read_back`]), so an edge another backend's walk left in a shared index is never named.
//!
//! The tests that reach a definition, directly or through its callers, are named with the commands that run them
//! ([`verify`]). Transitive edges are in [`depth`], blast-radius and removed-symbol views in [`impact`].

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::sync::Mutex;

use crate::ReadPolicy;

use super::super::fs::{DigestStatus, Fs};

use super::DiffSource;
use super::glob::CompiledGlobFilter;
use super::{
    CodeSearchArgs, CodeSearchServices, LINE_BYTES, TOP_HIT_BODY_BYTES, below_prefix, body_fold,
    clip, shown_path,
};
use crate::code_search::{
    CallerCheckReport, GraphCaps, MAX_SCIP_BYTES, SearchHit, SymbolDef, SymbolGraph, SymbolKind, SymbolLocation,
    WorkspaceCodeSearch,
};
use crate::pack::provenance::{
    Answer, MAX_REFERENCED_PATHS, PathRole, Provenance, Recorder, RenderedBlock, distinct_paths,
};
use crate::test_reports::{TestReportCache, TestReportIndex};
use toshi_code_search::engine::is_denied_secret_path;

#[path = "code_search_trace/depth.rs"]
mod depth;
pub(crate) use super::{TraceDirection, TraceOptions};
#[path = "code_search_trace/frontier.rs"]
mod frontier;
pub(super) use frontier::{
    MAX_CONFIRM_FILES, SEARCH_CALLER_CHECK_CONFIRM_CAP, caller_check_line,
    caller_check_line_with_cap, verified_caller_check, verified_caller_check_with_cap,
};
use frontier::{
    MAX_FRONTIER_BYTES_FULL, MAX_FRONTIER_BYTES_MEDIUM, build_structured_frontier,
    format_frontier_section, verified_multilevel_caller_check,
    verified_multilevel_caller_check_with_cap,
};
#[path = "code_search_trace/impact.rs"]
pub(super) mod impact;
use impact::{
    Block, Detail, callers_line_len, def_hit, dispatch_lines, file_impact, impls_line,
    looks_like_unified_diff, removed_symbols,
};
#[path = "code_search_trace/rank.rs"]
mod rank;
use rank::footer_lines;
pub(crate) use rank::{display_symbol_name, footer, graph_of, ranked, symbol_body, top_body};
#[path = "code_search_trace/routes.rs"]
mod routes;
#[path = "code_search_trace/snippets.rs"]
mod snippets;
use snippets::{SnippetLimits, pack_trace_snippets};
#[path = "code_search_trace/verify.rs"]
mod verify;
pub(super) use verify::verify_lines;
use verify::{MAX_VERIFY_COMMANDS, VerifyTests, ecosystem_of};

/// Bytes kept after a definition's footer in `mode: "trace"` for its inline call sites, uncertainty-first
/// context snippets, and `caller_check:` headline together: compact call sites reserve room first,
/// multi-line snippets fill remaining room (open-frontier first, then confirmed callers), and the
/// `caller_check:` headline is never cut.
pub(super) const CALLER_CHECK_RESERVE_BYTES: usize = 2_500;

/// Most definitions one `mode: "trace"` answer shows, and most each name of a multi-symbol query adds.
const MAX_TRACE_DEFS: usize = 5;
const DEFS_PER_TOKEN: usize = 2;
/// Most bytes one `mode: "trace"` answer spends; a definition past it is a one-line stub. A multi-definition
/// answer keeps [`TRACE_TRAILER_BYTES`] of it for its merged verify commands and notes.
pub(crate) const TRACE_MAX_BYTES: usize = 12_000;
const TRACE_TRAILER_BYTES: usize = (MAX_VERIFY_COMMANDS + 4) * LINE_BYTES;
/// What a definition past the budget is shown as, after its header cut to [`LINE_BYTES`].
const STUB_NOTE: &str = " — omitted (budget); trace individually\n";
const STUB_BYTES: usize = 1 + LINE_BYTES + STUB_NOTE.len();
/// Least bytes one definition of a multi-definition trace is trimmed toward, so a small definition is not
/// starved by the fair share when the answer is nearly spent.
const MIN_MULTI_DEF_BYTES: usize = 1_536;
/// Said before ranked hits where a trace's query names no definition and no hit is clearly best.
const DOWNGRADE_NOTE: &str = "no exact definition matched; showing ranked search hits (pass symbol name(s) or path to mode=\"trace\")";

/// What [`ranked`] decided about a `mode: "trace"` answer, for [`format_trace`] to say.
#[derive(Clone, Default)]
struct TraceMeta {
    /// A route request bypasses definition ranking, including in auto mode.
    pub(super) route_to: Option<String>,
    /// The names of a multi-symbol query that no definition matched.
    unresolved: Vec<String>,
    /// Said where no definition matched and the one clearly best hit is traced instead.
    fallback_note: Option<String>,
    /// No definition matched and no hit is clearly best: the hits are answered as `mode: "search"` would, at this limit.
    downgrade_to_search: Option<usize>,
    /// Every definition the single-symbol query named, admitted by `scope` and in ranked order; confirmed
    /// in [`render_trace_defs`] once the warm index has refreshed any drifted top hits.
    pub(super) single_query_defs: Vec<SymbolLocation>,
}

/// The paths one answer may name: below `prefix` where there is one, none of `gone`, and each readable under
/// `policy` inside the workspace root; a graph edge's, only where its file reads back through `fs` as indexed.
pub(crate) struct Scope<'a> {
    pub(crate) prefix: Option<&'a str>,
    pub(crate) glob: Option<&'a CompiledGlobFilter>,
    pub(crate) diff_source: DiffSource,
    pub(crate) gone: &'a [String],
    pub(crate) policy: Option<&'a ReadPolicy>,
    /// The asking session's backend.
    pub(crate) fs: &'a dyn Fs,
    /// Per answer, whether each edge path asked about read back through `fs` as indexed: each is read at most once.
    pub(crate) read_back: RefCell<HashMap<String, bool>>,
    /// The router's parsed test reports, kept across calls; without it verify commands are shown unranked.
    test_reports: Option<&'a Mutex<TestReportCache>>,
    /// The reports on disk, loaded once per answer the first time a graph names a test.
    reports: OnceCell<TestReportIndex>,
    /// Optional index generation already verified clean against disk for this RPC call.
    verified_clean_generation: Option<u64>,
    /// Per answer, whether each path asked about is one [`Scope::allows`].
    allowed_cache: RefCell<HashMap<String, bool>>,
    /// Every indexed path the scope admits, listed once per answer.
    admitted_paths: OnceCell<Vec<String>>,
    trace_meta: RefCell<TraceMeta>,
    /// The files the block being rendered names.
    recorder: Recorder,
}

impl<'a> Scope<'a> {
    pub(crate) fn new(
        prefix: Option<&'a str>,
        gone: &'a [String],
        policy: Option<&'a ReadPolicy>,
        fs: &'a dyn Fs,
    ) -> Self {
        Scope {
            prefix,
            glob: None,
            diff_source: DiffSource::Unresolved,
            gone,
            policy,
            fs,
            read_back: RefCell::default(),
            test_reports: None,
            reports: OnceCell::new(),
            verified_clean_generation: None,
            allowed_cache: RefCell::default(),
            admitted_paths: OnceCell::new(),
            trace_meta: RefCell::default(),
            recorder: Recorder::default(),
        }
    }

    /// `rel` as the answer shows it, recorded as named by the block being rendered. Every file an answer names is
    /// written through here or noted beside its text.
    pub(crate) fn shown(&self, role: PathRole, under: &str, rel: &str) -> String {
        self.recorder.note(role, rel);
        shown_path(under, rel)
    }

    pub(crate) fn note(&self, role: PathRole, rel: &str) {
        self.recorder.note(role, rel);
    }

    pub(crate) fn absorb(&self, provenance: Provenance) {
        self.recorder.absorb(provenance);
    }

    /// What `render` makes, and every file it named.
    pub(crate) fn capture<T>(&self, render: impl FnOnce() -> T) -> (T, Provenance) {
        self.recorder.capture(render)
    }

    /// [`Scope::capture`] for a block rendered across several statements; each open is closed once.
    pub(crate) fn open_block(&self) {
        self.recorder.open();
    }

    pub(crate) fn close_block(&self) -> Provenance {
        self.recorder.close()
    }

    pub(super) fn wants_tests(&self, query: &str) -> bool {
        SearchHit::query_wants_tests(query)
            || self.glob.is_some_and(|glob| super::glob::targets_tests(&glob.cache_key()))
    }

    pub(crate) fn with_glob(mut self, glob: Option<&'a CompiledGlobFilter>) -> Self {
        self.glob = glob;
        self
    }

    pub(crate) fn with_diff_source(mut self, source: DiffSource) -> Self {
        self.diff_source = source;
        self
    }

    /// The same scope, reading `services`' test reports.
    pub(crate) fn with_services(mut self, services: &CodeSearchServices<'a>) -> Self {
        self.test_reports = services.test_reports;
        self
    }

    /// Record an index generation already verified clean against disk for this RPC call so
    /// [`Scope::confirm`] avoids re-statting and re-hashing unchanged files at that generation.
    pub(crate) fn with_verified_clean_generation(mut self, generation: Option<u64>) -> Self {
        self.verified_clean_generation = generation;
        self
    }

    /// Drops each edge of `graph` whose file doesn't read back through `fs` with the text `search` holds for it:
    /// refused, missing, unreadable or other bytes now ([`Scope::confirm`]).
    fn read_back(&self, search: &WorkspaceCodeSearch, graph: &mut SymbolGraph) {
        self.confirm(
            search,
            graph
                .callers
                .iter()
                .chain(&graph.tests)
                .chain(&graph.callees)
                .map(|edge| edge.path.as_str()),
        );
        for edges in [&mut graph.callers, &mut graph.tests, &mut graph.callees] {
            edges.retain(|edge| self.read_back_ok(&edge.path));
        }
    }

    /// Records each of `hits` as read back through `fs` as indexed ([`super::confirmed`]), so none is read again
    /// this answer.
    pub(crate) fn read_back_as_indexed(&self, hits: &[SearchHit]) {
        let mut known = self.read_back.borrow_mut();
        for hit in hits {
            known.insert(hit.path.clone(), true);
        }
    }

    /// Whether the workspace-relative `rel` read back through `fs` as indexed this answer; `false` where it
    /// didn't or wasn't asked about.
    pub(crate) fn read_back_ok(&self, rel: &str) -> bool {
        self.read_back.borrow().get(rel) == Some(&true)
    }

    /// Whether `rel` was asked about this answer and didn't read back.
    fn refused(&self, rel: &str) -> bool {
        self.read_back.borrow().get(rel) == Some(&false)
    }

    /// Checks each of the workspace-relative `paths` not yet checked this answer through `fs` in one
    /// `verify_digests` batch, and keeps whether it holds the digest `search` holds for it; a file `search` has no
    /// digest for, and any status but `Same`, is `false`.
    pub(crate) fn confirm<'p>(
        &self,
        search: &WorkspaceCodeSearch,
        paths: impl IntoIterator<Item = &'p str>,
    ) {
        let mut known = self.read_back.borrow_mut();
        if self.verified_clean_generation == Some(search.generation())
            && search.is_workspace_indexed()
        {
            for rel in paths {
                if !known.contains_key(rel) {
                    known.insert(rel.to_owned(), search.file_sha256(rel).is_some());
                }
            }
            return;
        }
        let mut fresh: Vec<String> = paths
            .into_iter()
            .filter(|rel| !known.contains_key(*rel))
            .map(str::to_owned)
            .collect();
        fresh.sort_unstable();
        fresh.dedup();
        if fresh.is_empty() {
            return;
        }
        let root = search.workspace_root().trim_end_matches('/');
        let (mut rels, mut at) = (Vec::new(), Vec::new());
        for rel in fresh {
            match search.file_sha256(&rel) {
                Some(digest) => at.push((format!("{root}/{rel}"), digest)),
                None => {
                    known.insert(rel, false);
                    continue;
                }
            }
            rels.push(rel);
        }
        let checks: Vec<(&str, &str)> = at
            .iter()
            .map(|(path, digest)| (path.as_str(), *digest))
            .collect();
        let statuses = if checks.is_empty() {
            Vec::new()
        } else {
            self.fs.verify_digests(&checks)
        };
        for (idx, rel) in rels.into_iter().enumerate() {
            known.insert(rel, statuses.get(idx).copied() == Some(DigestStatus::Same));
        }
    }

    /// Validate each in-scope path at most once, without caching paths outside the requested slice.
    pub(crate) fn allows(&self, search: &WorkspaceCodeSearch, rel: &str) -> bool {
        if self.prefix.is_some_and(|p| !below_prefix(rel, p))
            || self.gone.iter().any(|g| g == rel)
            || self.glob.is_some_and(|g| !g.matches(rel))
        {
            return false;
        }
        if let Some(known) = self.allowed_cache.borrow().get(rel).copied() {
            return known;
        }
        let allowed = !is_denied_secret_path(rel) && search.validate_path(rel, self.policy).is_ok();
        self.allowed_cache
            .borrow_mut()
            .insert(rel.to_owned(), allowed);
        allowed
    }

    // Unrestricted workspace paths were checked at admission. A restricted
    // scope can also cover the entire index after filtering.
    pub(super) fn unrestricted(&self) -> bool {
        self.prefix.is_none() && self.glob.is_none() && self.gone.is_empty() && self.policy.is_none()
    }

    pub(super) fn caller_check(
        &self, search: &WorkspaceCodeSearch, path: &str, symbol: &SymbolDef, graph: &SymbolGraph,
    ) -> CallerCheckReport {
        if self.unrestricted() || self.admitted_paths(search).len() == search.indexed_files() {
            search.caller_check_all(path, symbol, graph)
        } else {
            search.caller_check(path, symbol, graph, |rel| self.allows(search, rel))
        }
    }

    pub(super) fn admitted_paths(&self, search: &WorkspaceCodeSearch) -> &[String] {
        self.admitted_paths
            .get_or_init(|| search.indexed_paths(|rel| self.allows(search, rel)))
    }
}

/// The workspace's compiler index, whose edges a trace takes in where there is one.
const SCIP_INDEX: &str = "index.scip";

/// Whether the index holds the edges of the [`SCIP_INDEX`] on disk now.
fn maybe_ingest_scip(search: &WorkspaceCodeSearch, scope: &Scope<'_>) -> bool {
    let Ok(path) = search.validate_path(SCIP_INDEX, scope.policy) else {
        return false;
    };
    let Ok(Some(stat)) = scope.fs.stat(&path) else {
        return false;
    };
    if stat.path != path || stat.dir || stat.size > MAX_SCIP_BYTES as u64 {
        return false;
    }
    let policy = scope.policy.map(|p| (&p.read_denies, &p.read_exceptions));
    let key = match scope.glob {
        Some(glob) => serde_json::to_vec(&(scope.prefix, scope.gone, policy, glob.cache_key())),
        None => serde_json::to_vec(&(scope.prefix, scope.gone, policy)),
    };
    let Ok(key) = key else { return false };
    let scope_key = toshi_code_search::sha256::sha256_hex(&key);
    if search.scip_already_ingested(&stat.digest, &scope_key) {
        return true;
    }
    if let Ok(contents) = scope.fs.read(&path)
        && contents.digest == stat.digest
    {
        search.ingest_scip_bytes(&contents.bytes, &stat.digest, &scope_key, |p| {
            scope.allows(search, p)
        });
        return true;
    }
    false
}

/// `mode: "trace"`'s answer: each hit's matched definition as `path:start-end [kind name]`, then its lines whole
/// ([`symbol_body`], folded around the words of `query` where long), a type's `impls:` ([`impls_line`]), its graph
/// cut to [`GraphCaps::TRACE`] ([`footer`]), its depth-2 callers,
/// its two-phase compact call sites and uncertainty-first multi-line snippets ([`pack_trace_snippets`]), its
/// `caller_check:` headline and reason-grouped open frontier ([`format_frontier_section`]), then its tests' verify
/// commands ([`verify_lines`]). Several definitions are each shown with less ([`Detail`]), one census per symbol,
/// their verify commands merged at the bottom, and those past [`TRACE_MAX_BYTES`] as one-line stubs; then what
/// [`ranked`] noted. Where [`ranked`] found no definition and no clear best hit, the hits as `mode: "search"`
/// shows them. Empty where no hit shows one.
#[cfg(test)]
pub(crate) fn format_trace(
    search: &WorkspaceCodeSearch,
    hits: &[SearchHit],
    query: &str,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    format_trace_with_options(search, hits, query, under, scope, TraceOptions::default())
}

#[cfg(test)]
pub(crate) fn format_trace_with_options(
    search: &WorkspaceCodeSearch,
    hits: &[SearchHit],
    query: &str,
    under: &str,
    scope: &Scope<'_>,
    options: TraceOptions,
) -> String {
    let mut out = trace_answer(search, hits, query, under, scope, options, TRACE_MAX_BYTES);
    out.sanitize(super::format::sanitize_owned);
    out.text()
}

/// [`format_trace`] as blocks, one per definition, in at most `max_bytes` where its parts can be trimmed to it.
pub(crate) fn trace_answer(
    search: &WorkspaceCodeSearch,
    hits: &[SearchHit],
    query: &str,
    under: &str,
    scope: &Scope<'_>,
    options: TraceOptions,
    max_bytes: usize,
) -> Answer {
    let compiler_edges = maybe_ingest_scip(search, scope);
    let mut out = if let Some(to) = scope.trace_meta.borrow().route_to.clone() {
        let (route, provenance) =
            scope.capture(|| routes::format_route(search, query, &to, under, scope));
        Answer::of(route, provenance)
    } else if looks_like_unified_diff(query) {
        removed_symbols(search, query, under, scope)
    } else if let Some(impact) = file_impact(search, query, under, scope) {
        impact
    } else {
        let meta = scope.trace_meta.borrow().clone();
        if let Some(limit) = meta.downgrade_to_search {
            if hits.is_empty() {
                Answer::default()
            } else {
                let args = CodeSearchArgs {
                    query: query.to_owned(),
                    limit: u64::try_from(limit).ok(),
                    ..CodeSearchArgs::default()
                };
                let ranked = super::format::render_ranked(search, &args, hits, under, scope);
                introduced(&format!("{DOWNGRADE_NOTE}\n\n"), ranked)
            }
        } else {
            let mut notes = String::new();
            if !meta.unresolved.is_empty() {
                let names = meta.unresolved.join(", ");
                notes.push_str(&format!(
                    "unresolved: {} — use mode=\"search\"\n",
                    clip(&names, LINE_BYTES / 2)
                ));
            }
            if let Some(note) = meta.fallback_note.clone() {
                notes.push_str(&format!("note: {}\n", clip(&note, LINE_BYTES)));
            }
            let rendered = render_trace_defs(
                search,
                hits,
                query,
                under,
                scope,
                max_bytes,
                TraceContext {
                    notes: &notes,
                    meta: &meta,
                    include_depth2: true,
                    caller_check_cap: MAX_CONFIRM_FILES,
                    options,
                },
            );
            if rendered.is_empty() {
                lexical_fallback(
                    search,
                    query,
                    CodeSearchArgs::default().display_limit(),
                    under,
                    scope,
                )
            } else {
                rendered
            }
        }
    };
    if out.is_empty()
        && scope.trace_meta.borrow().route_to.is_none()
        && !looks_like_unified_diff(query)
    {
        let (hint, provenance) =
            scope.capture(|| super::skeleton::enoent::trace_no_match(search, query, under, scope));
        out = Answer::of(hint.unwrap_or_default(), provenance);
    }
    if compiler_edges && let Some(first) = out.blocks.first_mut() {
        first.provenance.note(PathRole::Metadata, SCIP_INDEX);
    }
    out
}

/// `answer` after `note`, in at most [`TRACE_MAX_BYTES`]; empty where the answer is.
fn introduced(note: &str, answer: Answer) -> Answer {
    if answer.is_empty() {
        return answer;
    }
    let mut out = Answer::plain(note);
    out.append(answer);
    out.cut_to_lines(TRACE_MAX_BYTES);
    out
}

/// The definitions in defs rendered as a trace answer within max_bytes (never past TRACE_MAX_BYTES), or
/// empty where nothing renders: no lexical fallback, which is format_trace's alone.
#[cfg(test)]
pub(crate) fn format_trace_defs(
    search: &WorkspaceCodeSearch,
    defs: &[SearchHit],
    query: &str,
    under: &str,
    scope: &Scope<'_>,
    max_bytes: usize,
) -> String {
    let mut out = trace_defs_answer(search, defs, query, under, scope, max_bytes);
    out.sanitize(super::format::sanitize_owned);
    out.text()
}

/// [`format_trace_defs`] as blocks.
pub(crate) fn trace_defs_answer(
    search: &WorkspaceCodeSearch,
    defs: &[SearchHit],
    query: &str,
    under: &str,
    scope: &Scope<'_>,
    max_bytes: usize,
) -> Answer {
    render_trace_defs(
        search,
        defs,
        query,
        under,
        scope,
        max_bytes.min(TRACE_MAX_BYTES),
        TraceContext {
            notes: "",
            meta: &TraceMeta::default(),
            include_depth2: false,
            caller_check_cap: SEARCH_CALLER_CHECK_CONFIRM_CAP,
            options: TraceOptions::default(),
        },
    )
}

#[path = "code_search_trace/render.rs"]
mod render;
use render::{TraceContext, render_trace_defs};
#[cfg(test)]
use render::{BlockFit, DefView};

/// The best definitions of tokens for an auto-locate answer: at most DEFS_PER_TOKEN per token, every
/// token's best first (round-robin), deduplicated, at most limit (and MAX_TRACE_DEFS) in all, every path
/// confirmed and admitted by scope and reading back as indexed, as def_hits.
pub(crate) fn resolve_auto_defs(
    search: &WorkspaceCodeSearch,
    tokens: &[String],
    limit: usize,
    scope: &Scope<'_>,
) -> Vec<SearchHit> {
    let trace_limit = limit.min(MAX_TRACE_DEFS);
    if trace_limit == 0 || tokens.is_empty() {
        return Vec::new();
    }
    let mut resolved: Vec<Vec<SymbolLocation>> = Vec::new();
    for token in tokens {
        let allow = |rel: &str| scope.allows(search, rel);
        let mut defs = search.find_defs(token, allow);
        if defs.is_empty() {
            continue;
        }
        defs.truncate(DEFS_PER_TOKEN);
        resolved.push(defs);
    }
    let mut selected: Vec<SymbolLocation> = Vec::new();
    let mut seen: std::collections::HashSet<(String, usize, String)> =
        std::collections::HashSet::new();
    for round in 0..DEFS_PER_TOKEN {
        for loc in resolved.iter().filter_map(|defs| defs.get(round)) {
            if selected.len() < trace_limit
                && seen.insert((loc.path.clone(), loc.def.start_line, loc.def.name.clone()))
            {
                selected.push(loc.clone());
            }
        }
    }
    scope.confirm(search, selected.iter().map(|loc| loc.path.as_str()));
    selected.retain(|loc| scope.allows(search, &loc.path) && scope.read_back_ok(&loc.path));
    selected.into_iter().map(def_hit).collect()
}

/// Whether `query` names an indexed workspace file that `scope` explicitly excludes (`path_prefix`, policy, or `gone`).
fn is_excluded_indexed_file(
    search: &WorkspaceCodeSearch,
    query: &str,
    under: &str,
    scope: &Scope<'_>,
) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.contains('\n') {
        return false;
    }
    let root = search.workspace_root().trim_end_matches('/');
    let rel = if trimmed.starts_with('/') {
        let Some(rest) = trimmed.strip_prefix(root).and_then(|s| s.strip_prefix('/')) else {
            return false;
        };
        rest.trim_start_matches('/')
    } else {
        trimmed.trim_start_matches("./").trim_start_matches('/')
    };
    if rel.is_empty() {
        return false;
    }
    let mut candidates = vec![rel.to_owned()];
    if !under.is_empty() {
        candidates.push(format!("{}/{rel}", under.trim_end_matches('/')));
    }
    candidates
        .into_iter()
        .any(|path| search.has_file(&path) && !scope.allows(search, &path))
}

/// Fail-open lexical fallback for a trace with no exact definitions: ranked hits for `query`,
/// each confirmed through `scope.fs`, under a fallback header, capped to [`TRACE_MAX_BYTES`].
fn lexical_fallback(
    search: &WorkspaceCodeSearch,
    query: &str,
    limit: usize,
    under: &str,
    scope: &Scope<'_>,
) -> Answer {
    if is_excluded_indexed_file(search, query, under, scope) {
        return Answer::default();
    }
    let mut fallback_hits = super::glob::kept_hits(
        search,
        query,
        limit.max(super::SEARCH_CANDIDATES),
        scope.prefix,
        scope.policy,
        scope.gone,
        scope.glob,
    );
    if fallback_hits.is_empty() {
        return Answer::default();
    }
    scope.confirm(search, fallback_hits.iter().map(|hit| hit.path.as_str()));
    fallback_hits.retain(|hit| scope.allows(search, &hit.path) && scope.read_back_ok(&hit.path));
    if fallback_hits.is_empty() {
        return Answer::default();
    }
    let args = CodeSearchArgs {
        query: query.to_owned(),
        limit: u64::try_from(limit).ok(),
        ..CodeSearchArgs::default()
    };
    let ranked = super::format::render_ranked(search, &args, &fallback_hits, under, scope);
    let single_line: String = query.split_whitespace().collect::<Vec<_>>().join(" ");
    let shown_query = clip(&single_line, LINE_BYTES / 2);
    let header = format!(
        "No exact symbol definitions for {shown_query}; showing ranked lexical matches (fallback):"
    );
    introduced(&format!("{header}\n\n"), ranked)
}

/// `text` capped to [`TRACE_MAX_BYTES`] bytes.
fn fit_trace_bytes(text: String) -> String {
    fit_trace_bytes_at(text, TRACE_MAX_BYTES)
}

/// `text` capped to `max_bytes` bytes on a UTF-8 boundary, preferring the last newline within
/// the cap (keeping its trailing newline) so a leading header line survives whole.
fn fit_trace_bytes_at(text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    if let Some(nl) = text[..end].rfind('\n')
        && nl > 0
        && nl < max_bytes
    {
        let mut out = text;
        out.truncate(nl + 1);
        return out;
    }
    text[..end].to_owned()
}



#[cfg(test)]
#[path = "code_search_trace/depth_tests.rs"]
mod depth_tests;
#[cfg(test)]
#[path = "code_search_trace/snippets_tests.rs"]
mod snippets_tests;
#[cfg(test)]
#[path = "code_search_trace_tests.rs"]
mod trace_tests;
