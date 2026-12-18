//! `code_search`'s symbol view over the index's 1-hop graph: the best hit's matched symbol whole, the
//! `callers:`, `tests:` and `callees:` footer of the best hits, and `mode: "trace"`, which answers the
//! definitions a symbol name (`parse`, `Foo::parse`, `Foo.parse`) names, each whole and with more of its graph.
//!
//! Every graph edge and definition shown is at a path [`Scope::allows`]: below the call's prefix, not found gone,
//! inside the workspace root and readable under the asking session's policy, so a caller, test or callee in a file
//! the call may not see is never named. Each graph edge's file must also read back through the asking session's
//! backend as indexed ([`Scope::read_back`]), so an edge another backend's walk left in a shared index is never named.
//!
//! Where the answer's scope is the whole workspace, the tests a graph names get their verify commands, ordered by
//! the reports on disk ([`verify_lines`]). Transitive edges are in [`depth`], blast-radius and removed-symbol views in [`impact`].

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use crate::FsError;
use crate::ReadPolicy;

use super::super::fs::{Contents, DigestStatus, Fs, Stat};

use super::super::path;
use super::DiffSource;
use super::glob::CompiledGlobFilter;
use super::{
    CodeSearchArgs, CodeSearchServices, LINE_BYTES, TOP_HIT_BODY_BYTES, below_prefix, body_fold,
    clip, shown_path,
};
use crate::code_search::{
    GraphCaps, MAX_SCIP_BYTES, SearchHit, SymbolDef, SymbolGraph, SymbolLocation,
    WorkspaceCodeSearch,
};
use crate::test_reports::{self, Ecosystem, TestReportCache, TestReportIndex, VerifyTarget};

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
    Block, Detail, callers_line_len, def_hit, format_file_impact, format_removed_symbols,
    impls_line, looks_like_unified_diff,
};
#[path = "code_search_trace/rank.rs"]
mod rank;
pub(crate) use rank::{display_symbol_name, footer, graph_of, ranked, symbol_body, top_body};
#[path = "code_search_trace/routes.rs"]
mod routes;
#[path = "code_search_trace/snippets.rs"]
mod snippets;
use snippets::{SnippetLimits, pack_trace_snippets};

/// Most verify commands one graph's tests are shown with.
const MAX_VERIFY_COMMANDS: usize = 3;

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
const TRACE_TRAILER_BYTES: usize = (MAX_VERIFY_COMMANDS + 2) * LINE_BYTES;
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
    /// The router's parsed test reports, kept across calls; without it no verify command is shown.
    test_reports: Option<&'a Mutex<TestReportCache>>,
    /// The reports on disk, loaded once per answer the first time a graph names a test.
    reports: OnceCell<TestReportIndex>,
    /// Per answer, whether each path asked about is one [`Scope::allows`].
    allowed_cache: RefCell<HashMap<String, bool>>,
    /// Every indexed path the scope admits, listed once per answer.
    admitted_paths: OnceCell<Vec<String>>,
    trace_meta: RefCell<TraceMeta>,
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
            allowed_cache: RefCell::default(),
            admitted_paths: OnceCell::new(),
            trace_meta: RefCell::default(),
        }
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

    /// Checks each of the workspace-relative `paths` not yet checked this answer through `fs` in one
    /// `verify_digests` batch, and keeps whether it holds the digest `search` holds for it; a file `search` has no
    /// digest for, and any status but `Same`, is `false`.
    pub(crate) fn confirm<'p>(
        &self,
        search: &WorkspaceCodeSearch,
        paths: impl IntoIterator<Item = &'p str>,
    ) {
        let mut known = self.read_back.borrow_mut();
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
        let allowed = search.validate_path(rel, self.policy).is_ok();
        self.allowed_cache
            .borrow_mut()
            .insert(rel.to_owned(), allowed);
        allowed
    }

    /// Every indexed path the scope admits ([`Scope::allows`]), sorted, listed once per answer.
    pub(super) fn admitted_paths(&self, search: &WorkspaceCodeSearch) -> &[String] {
        self.admitted_paths
            .get_or_init(|| search.indexed_paths(|rel| self.allows(search, rel)))
    }
}

fn maybe_ingest_scip(search: &WorkspaceCodeSearch, scope: &Scope<'_>) {
    let Ok(path) = search.validate_path("index.scip", scope.policy) else {
        return;
    };
    let Ok(Some(stat)) = scope.fs.stat(&path) else {
        return;
    };
    if stat.path != path || stat.dir || stat.size > MAX_SCIP_BYTES as u64 {
        return;
    }
    let policy = scope.policy.map(|p| (&p.read_denies, &p.read_exceptions));
    let key = match scope.glob {
        Some(glob) => serde_json::to_vec(&(scope.prefix, scope.gone, policy, glob.cache_key())),
        None => serde_json::to_vec(&(scope.prefix, scope.gone, policy)),
    };
    let Ok(key) = key else { return };
    let scope_key = toshi_code_search::sha256::sha256_hex(&key);
    if search.scip_already_ingested(&stat.digest, &scope_key) {
        return;
    }
    if let Ok(contents) = scope.fs.read(&path)
        && contents.digest == stat.digest
    {
        search.ingest_scip_bytes(&contents.bytes, &stat.digest, &scope_key, |p| {
            scope.allows(search, p)
        });
    }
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

pub(crate) fn format_trace_with_options(
    search: &WorkspaceCodeSearch,
    hits: &[SearchHit],
    query: &str,
    under: &str,
    scope: &Scope<'_>,
    options: TraceOptions,
) -> String {
    maybe_ingest_scip(search, scope);
    let out = if let Some(to) = scope.trace_meta.borrow().route_to.clone() {
        routes::format_route(search, query, &to, under, scope)
    } else if looks_like_unified_diff(query) {
        format_removed_symbols(search, query, under, scope)
    } else if let Some(impact) = format_file_impact(search, query, under, scope) {
        impact
    } else {
        let meta = scope.trace_meta.borrow().clone();
        if let Some(limit) = meta.downgrade_to_search {
            if hits.is_empty() {
                String::new()
            } else {
                let args = CodeSearchArgs {
                    query: query.to_owned(),
                    limit: u64::try_from(limit).ok(),
                    ..CodeSearchArgs::default()
                };
                let ranked = super::format_ranked(search, &args, hits, under, scope);
                if ranked.is_empty() {
                    String::new()
                } else {
                    fit_trace_bytes(format!("{DOWNGRADE_NOTE}\n\n{ranked}"))
                }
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
                TRACE_MAX_BYTES,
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
    let out = if out.is_empty()
        && scope.trace_meta.borrow().route_to.is_none()
        && !looks_like_unified_diff(query)
    {
        super::skeleton::enoent::trace_no_match(search, query, under, scope).unwrap_or_default()
    } else {
        out
    };
    super::format::sanitize_owned(out)
}

/// The definitions in defs rendered as a trace answer within max_bytes (never past TRACE_MAX_BYTES), or
/// empty where nothing renders: no lexical fallback, which is format_trace's alone.
pub(crate) fn format_trace_defs(
    search: &WorkspaceCodeSearch,
    defs: &[SearchHit],
    query: &str,
    under: &str,
    scope: &Scope<'_>,
    max_bytes: usize,
) -> String {
    super::format::sanitize_owned(render_trace_defs(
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
    ))
}

struct TraceContext<'a> {
    notes: &'a str,
    meta: &'a TraceMeta,
    include_depth2: bool,
    caller_check_cap: usize,
    options: TraceOptions,
}

fn render_trace_defs(
    search: &WorkspaceCodeSearch,
    hits: &[SearchHit],
    query: &str,
    under: &str,
    scope: &Scope<'_>,
    max_bytes: usize,
    context: TraceContext<'_>,
) -> String {
    let TraceContext {
        notes,
        meta,
        include_depth2,
        caller_check_cap,
        options,
    } = context;
    let defs: Vec<(&SearchHit, &SymbolDef)> = hits
        .iter()
        .filter_map(|hit| Some((hit, hit.matched_symbols.first()?)))
        .collect();
    let view = DefView {
        search,
        scope,
        under,
        keywords: body_fold::extract_keywords(&[query]),
        detail: Detail::of(defs.len()),
        include_depth2,
        caller_check_cap,
        options,
    };
    let count = defs.len();
    let confirmed: Vec<SymbolLocation> = if meta.single_query_defs.is_empty() {
        Vec::new()
    } else {
        scope.confirm(
            search,
            meta.single_query_defs.iter().map(|loc| loc.path.as_str()),
        );
        meta.single_query_defs
            .iter()
            .filter(|loc| scope.allows(search, &loc.path) && scope.read_back_ok(&loc.path))
            .cloned()
            .collect()
    };
    let total_defs = confirmed.len();
    let display_total = if meta.single_query_defs.is_empty() {
        count
    } else {
        total_defs
    };
    let namesake = super::format::disambig::format_namesake_table(
        search,
        hits,
        &confirmed,
        display_total,
        under,
        scope,
    );
    let mut trailer = notes.to_owned();
    if !meta.single_query_defs.is_empty() && total_defs > hits.len() {
        let overflow_dirs = rank::overflow_group_dirs(
            confirmed
                .iter()
                .skip(hits.len())
                .map(|loc| loc.path.as_str()),
        );
        let all_dirs = rank::overflow_group_dirs(confirmed.iter().map(|loc| loc.path.as_str()));
        let overflow_top_dir = all_dirs
            .iter()
            .find(|group| group.dir != ".")
            .map(|group| group.dir.clone());
        let name = confirmed
            .first()
            .map(|loc| loc.def.name.as_str())
            .or_else(|| defs.first().map(|(_, sym)| sym.name.as_str()))
            .unwrap_or(query);
        let wants_tests = SearchHit::query_wants_tests(query);
        if let Some(rollup) = super::format::disambig::format_trace_overflow_rollup(
            super::format::disambig::TraceOverflow {
                name,
                total_defs,
                shown_defs: hits.len(),
                overflow_dirs: &overflow_dirs,
                overflow_top_dir: overflow_top_dir.as_deref(),
                has_tests: confirmed.iter().any(|loc| loc.is_test),
                wants_tests,
                under,
            },
        ) {
            trailer.push_str(&rollup);
            trailer.push('\n');
        }
    }
    let prefix = namesake
        .map(|table| format!("{table}\n"))
        .unwrap_or_default();
    let prefix_sep = usize::from(!prefix.is_empty());
    // The notes, a multi-definition answer's merged verify commands, the namesake table and a stub for each
    // definition still to come are kept room for, so the whole answer stays within max_bytes.
    let budget = max_bytes.saturating_sub(
        trailer.len() + if count > 1 { TRACE_TRAILER_BYTES } else { 0 } + prefix.len() + prefix_sep,
    );
    let (mut text, mut targets) = (String::new(), Vec::new());
    let mut rendered_any_def = false;
    for (at, (hit, symbol)) in defs.into_iter().enumerate() {
        let remaining = count - at;
        let avail = budget.saturating_sub(text.len());
        let max_room = avail.saturating_sub((remaining - 1) * STUB_BYTES);
        let sep = usize::from(rendered_any_def);
        let block_room = max_room.saturating_sub(sep);
        let fit = view.block_within(hit, symbol, rendered_any_def.then_some(block_room));
        let fitted = match fit {
            BlockFit::Ready(block) if count == 1 => Some(block.fit(max_room)),
            BlockFit::Ready(block) => {
                let fair_cap = (avail / remaining).max(MIN_MULTI_DEF_BYTES).min(block_room);
                let (rendered, graph) = block.fit_shared(fair_cap, block_room, !rendered_any_def);
                if !rendered_any_def || sep + rendered.len() <= max_room {
                    Some((rendered, graph))
                } else {
                    None
                }
            }
            BlockFit::Missing => continue,
            BlockFit::OverBudget => None,
        };
        let Some((block, graph)) = fitted else {
            let kind = format!("{:?}", symbol.kind).to_lowercase();
            let (shown, start, end) = (
                shown_path(under, &hit.path),
                symbol.start_line,
                symbol.end_line,
            );
            let sym_label = display_symbol_name(search, &hit.path, symbol);
            let head = format!("{shown}:{start}-{end} [{kind} {sym_label}]");
            if rendered_any_def || prefix.is_empty() {
                text.push('\n');
            }
            text.push_str(&format!("{}{STUB_NOTE}", clip(&head, LINE_BYTES)));
            rendered_any_def = true;
            continue;
        };
        if rendered_any_def {
            text.push('\n');
        }
        text.push_str(&block);
        rendered_any_def = true;
        test_targets(&graph, &mut targets);
    }
    if !rendered_any_def {
        return String::new();
    }
    if count > 1 && options.direction != TraceDirection::Callees {
        let verify = verify_commands(search, &targets, scope);
        if !verify.is_empty()
            && prefix.len() + prefix_sep + text.len() + 1 + verify.len() + trailer.len()
                <= max_bytes
        {
            text.push('\n');
            text.push_str(&verify);
        }
    }
    text.push_str(&trailer);
    let out = if prefix.is_empty() {
        text
    } else {
        format!("{prefix}\n{text}")
    };
    fit_trace_bytes_at(out, max_bytes)
}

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
) -> String {
    if is_excluded_indexed_file(search, query, under, scope) {
        return String::new();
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
        return String::new();
    }
    scope.confirm(search, fallback_hits.iter().map(|hit| hit.path.as_str()));
    fallback_hits.retain(|hit| scope.allows(search, &hit.path) && scope.read_back_ok(&hit.path));
    if fallback_hits.is_empty() {
        return String::new();
    }
    let args = CodeSearchArgs {
        query: query.to_owned(),
        limit: u64::try_from(limit).ok(),
        ..CodeSearchArgs::default()
    };
    let ranked = super::format_ranked(search, &args, &fallback_hits, under, scope);
    if ranked.is_empty() {
        return String::new();
    }
    let single_line: String = query.split_whitespace().collect::<Vec<_>>().join(" ");
    let shown_query = clip(&single_line, LINE_BYTES / 2);
    let header = format!(
        "No exact symbol definitions for {shown_query}; showing ranked lexical matches (fallback):"
    );
    fit_trace_bytes(format!("{header}\n\n{ranked}"))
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

/// One trace answer's view of its definitions ([`format_trace`]).
struct DefView<'s, 'a> {
    search: &'s WorkspaceCodeSearch,
    scope: &'s Scope<'a>,
    under: &'s str,
    keywords: Vec<String>,
    detail: Detail,
    include_depth2: bool,
    caller_check_cap: usize,
    options: TraceOptions,
}

enum BlockFit {
    Ready(Box<Block>),
    OverBudget,
    Missing,
}

impl DefView<'_, '_> {
    fn block_within(
        &self,
        hit: &SearchHit,
        symbol: &SymbolDef,
        max_room: Option<usize>,
    ) -> BlockFit {
        let (search, scope, under) = (self.search, self.scope, self.under);
        let Some((start, end, body)) = symbol_body(
            search,
            &hit.path,
            symbol,
            &[],
            &self.keywords,
            self.detail.body_bytes(),
        ) else {
            return BlockFit::Missing;
        };
        let kind = format!("{:?}", symbol.kind).to_lowercase();
        let sym_label = display_symbol_name(search, &hit.path, symbol);
        let mut head = format!(
            "{}:{start}-{end} [{kind} {sym_label}]\n",
            shown_path(under, &hit.path)
        );
        head.push_str(&impls_line(search, symbol, under, scope));
        let body = format!("{body}\n");
        let graph = graph_of(
            search,
            &hit.path,
            symbol,
            depth::graph_caps(self.options.direction),
            scope,
        );
        let footer = footer(search, &graph, under, scope);
        if max_room.is_some_and(|room| head.len() + callers_line_len(&footer) >= room) {
            return BlockFit::OverBudget;
        }
        let explicit_depth = self.options.depth.is_some()
            && !(self.options.direction == TraceDirection::Both && self.options.depth == Some(2));
        let depth2 = if self.include_depth2 && (self.detail != Detail::Outline || explicit_depth) {
            depth::depth_section(
                search,
                &hit.path,
                symbol,
                &graph,
                under,
                scope,
                self.options,
            )
        } else {
            String::new()
        };
        let callees_only = self.options.direction == TraceDirection::Callees;
        let cap = self.caller_check_cap;
        let (caller_check, packed, frontier_details) = match self.detail {
            _ if callees_only => Default::default(),
            Detail::Full => {
                let multi = match cap {
                    MAX_CONFIRM_FILES => {
                        verified_multilevel_caller_check(search, scope, &hit.path, symbol, &graph)
                    }
                    _ => verified_multilevel_caller_check_with_cap(
                        search, scope, &hit.path, symbol, &graph, cap,
                    ),
                };
                let headline = format!("{}\n", multi.format_line(|p| shown_path(under, p)));
                let frontier_rep = multi.frontier_report();
                let structured =
                    build_structured_frontier(search, scope, frontier_rep, &graph, under);
                let details = format_frontier_section(&structured, MAX_FRONTIER_BYTES_FULL);
                let budget = CALLER_CHECK_RESERVE_BYTES.saturating_sub(headline.len());
                let packed = pack_trace_snippets(
                    search,
                    scope,
                    &graph,
                    frontier_rep,
                    under,
                    SnippetLimits::full(budget),
                );
                (headline, packed, details)
            }
            Detail::Medium => {
                let report = match cap {
                    MAX_CONFIRM_FILES => {
                        verified_caller_check(search, scope, &hit.path, symbol, &graph)
                    }
                    _ => verified_caller_check_with_cap(
                        search, scope, &hit.path, symbol, &graph, cap,
                    ),
                };
                let headline = format!("{}\n", report.format_line(|p| shown_path(under, p)));
                let structured = build_structured_frontier(search, scope, &report, &graph, under);
                let details = format_frontier_section(&structured, MAX_FRONTIER_BYTES_MEDIUM);
                let packed = pack_trace_snippets(
                    search,
                    scope,
                    &graph,
                    &report,
                    under,
                    SnippetLimits::medium(),
                );
                (headline, packed, details)
            }
            Detail::Outline => {
                let headline = match cap {
                    MAX_CONFIRM_FILES => {
                        caller_check_line(search, scope, &hit.path, symbol, &graph, under)
                    }
                    _ => caller_check_line_with_cap(
                        search, scope, &hit.path, symbol, &graph, under, cap,
                    ),
                };
                (headline, Default::default(), String::new())
            }
        };
        let verify = if !callees_only && self.detail == Detail::Full {
            verify_lines(search, &graph, scope)
        } else {
            String::new()
        };
        BlockFit::Ready(Box::new(Block {
            head,
            body,
            footer,
            depth2,
            compact_sites: packed.compact_sites,
            context_snippets: packed.context_snippets,
            open_snippets_only: packed.open_snippets_only,
            caller_check,
            frontier_details,
            verify,
            graph,
        }))
    }
}

/// `verify commands, ranked subset (not exhaustive):` and at most [`MAX_VERIFY_COMMANDS`] commands that run the
/// tests `graph` names, failed last time first and each fastest first, as the reports on disk under the workspace
/// root say ([`test_reports::build_verify_commands`]). The reports are read through the scope's backend and
/// policy once per answer, unchanged ones taken from the router's cache. Empty where the graph names no test a
/// runner takes, the router keeps no reports, or the answer's scope is narrowed by a prefix, so nothing outside the
/// folder the call leased is read.
pub(super) fn verify_lines(
    search: &WorkspaceCodeSearch,
    graph: &SymbolGraph,
    scope: &Scope<'_>,
) -> String {
    let mut targets: Vec<VerifyTarget> = Vec::new();
    test_targets(graph, &mut targets);
    verify_commands(search, &targets, scope)
}

/// Adds each test `graph` names that a runner takes to `targets`, once.
fn test_targets(graph: &SymbolGraph, targets: &mut Vec<VerifyTarget>) {
    for edge in &graph.tests {
        let Some(ecosystem) = ecosystem_of(&edge.path) else {
            continue;
        };
        let test_name = edge.symbol.clone().filter(|name| !name.is_empty());
        let target = VerifyTarget {
            ecosystem,
            rel_path: edge.path.clone(),
            test_name,
        };
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
}

/// The verify-command lines for `targets` ([`verify_lines`]'s ranking and limits); empty where there is none, the
/// router keeps no reports, or the scope is narrowed by a prefix.
fn verify_commands(
    search: &WorkspaceCodeSearch,
    targets: &[VerifyTarget],
    scope: &Scope<'_>,
) -> String {
    let Some(cache) = scope.test_reports.filter(|_| scope.prefix.is_none()) else {
        return String::new();
    };
    if targets.is_empty() {
        return String::new();
    }
    // Targets often share manifests and parent directories. Never reuse these reads across commands.
    type Memo<T> = RefCell<HashMap<String, Result<T, FsError>>>;
    struct MemoFs<'a> {
        fs: &'a dyn Fs,
        stats: Memo<Option<Stat>>,
        reads: Memo<Contents>,
        lists: Memo<Vec<Stat>>,
    }
    impl Fs for MemoFs<'_> {
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            self.stats
                .borrow_mut()
                .entry(path.to_owned())
                .or_insert_with(|| self.fs.stat(path))
                .clone()
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            self.reads
                .borrow_mut()
                .entry(path.to_owned())
                .or_insert_with(|| self.fs.read(path))
                .clone()
        }
        fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
            self.lists
                .borrow_mut()
                .entry(path.to_owned())
                .or_insert_with(|| self.fs.list(path))
                .clone()
        }
        fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.fs.write(path, bytes, if_digest)
        }
        fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
            self.fs.delete(path, if_digest)
        }
    }
    let memo_fs = MemoFs {
        fs: scope.fs,
        stats: Memo::default(),
        reads: Memo::default(),
        lists: Memo::default(),
    };
    let root = search.workspace_root();
    let index = scope.reports.get_or_init(|| {
        let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
        test_reports::load_test_reports(&memo_fs, scope.policy, root, &[], Some(&mut cache))
    });
    let commands =
        test_reports::build_verify_commands(&memo_fs, scope.policy, root, index, targets);
    let lines = test_reports::format_verify_lines(&commands, MAX_VERIFY_COMMANDS);
    lines
        .iter()
        .map(|line| format!("{}\n", clip(line, LINE_BYTES)))
        .collect()
}

/// The ecosystem whose runner takes the test file at `rel`, by its extension.
fn ecosystem_of(rel: &str) -> Option<Ecosystem> {
    let (_, ext) = path::name(rel).rsplit_once('.')?;
    match ext {
        "rs" => Some(Ecosystem::Rust),
        "py" => Some(Ecosystem::Python),
        "go" => Some(Ecosystem::Go),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "cts" => Some(Ecosystem::JsTs),
        _ => None,
    }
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
