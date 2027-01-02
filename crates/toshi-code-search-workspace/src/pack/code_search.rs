//! `code_search`: ranked, identifier- and symbol-aware search over the router's live [`WorkspaceCodeSearch`],
//! read behind `grep`'s grant. The index is filled through the asking session's backend the first time it is
//! needed; every hit is checked against the session's sandbox policy before it is shown.

use std::sync::{Arc, Mutex, RwLock};

use crate::FsError;
use crate::ReadPolicy;
pub use crate::pack::code_search_spec::*;

use super::fs::{Contents, DigestStatus, Fs, Stat, is_denied, is_not_found};
use super::provenance::Answer;
use super::{Done, Failure, Outcome, path, tool};
use crate::code_search::{
    CodeSearchCache, DEFAULT_MAX_FILE_BYTES, FlightTarget, SearchHit, WorkspaceCodeSearch,
    is_walk_cancelled,
};
use crate::test_reports::TestReportCache;
use lock::{Answering, DeferredPrewarmWait, FlightKey, answer_from};
use trace::Scope;

const _: () = assert!(MAX_TRANSITIVE_DEPTH == crate::code_search::MAX_TRANSITIVE_DEPTH);

/// Fewest ranked hits `mode: "search"` keeps, each held to the prefix, the policy and read back through the backend,
/// so the answer's confidence is told from more than the hits it shows and the rest are rolled up by folder.
const SEARCH_CANDIDATES: usize = 64;
/// The best hits are shown with a window of their file: up to `WIDE_LINES_BEFORE` lines before the snippet's start
/// and `WIDE_LINES_AFTER` after it, at most `WIDE_LINES_MAX`. The rest show their snippet alone, in at most
/// `COMPACT_SNIPPET_LINES` lines.
const WIDE_HITS: usize = 3;
const WIDE_LINES_BEFORE: usize = 8;
const WIDE_LINES_AFTER: usize = 16;
const WIDE_LINES_MAX: usize = 25;
const COMPACT_SNIPPET_LINES: usize = 6;
/// Most bytes one shown line keeps, and most bytes one hit's shown lines keep together, so a minified file's
/// single line can't flood the answer. A cut line ends in [`CUT`].
pub(crate) const LINE_BYTES: usize = 240;
pub(crate) const SNIPPET_BYTES: usize = 2048;
const CUT: &str = "…";
/// The best hit's matched symbol is shown in at most `TOP_HIT_BODY_BYTES`: whole where it spans at most
/// [`body_fold::VERBATIM_LINE_THRESHOLD`] lines, else folded around the hit; so is each definition `mode: "trace"`
/// answers.
const TOP_HIT_BODY_BYTES: usize = 4096;

#[path = "code_search_body_fold.rs"]
mod body_fold;
#[path = "code_search_diff.rs"]
mod diff;
#[path = "code_search_format.rs"]
mod format;
#[path = "code_search_glob.rs"]
pub mod glob;
#[path = "code_search_lazy.rs"]
mod lazy;
#[path = "code_search_lock.rs"]
pub mod lock;
#[path = "code_search_skeleton.rs"]
mod skeleton;
pub use lazy::clear_lazy_scan_scratch;
pub use skeleton::clear_skeleton_file_cache;
#[path = "code_search_stacktrace.rs"]
mod stacktrace;
#[path = "code_search_trace.rs"]
mod trace;
#[cfg(test)]
pub(crate) use format::bounded;
use format::{answer_hits, no_hits};
pub(crate) use format::{bounded_to, clip, shown_path};
#[cfg(test)]
pub(crate) use format::{format_hits, format_ranked};

/// Optional hook to enrich `code_search` call edges with compiler/LSP edges.
pub type CallEdgeEnricher<'a> = &'a dyn Fn(&RwLock<WorkspaceCodeSearch>, &str, &[SearchHit]);
/// What `code_search` answers over: the router's live index `search` and `cache` of other folders' indexes, and
/// where the router has them, its parsed `test_reports`, which order the verify commands an answer's tests name.
#[derive(Clone, Copy)]
pub struct CodeSearchServices<'a> {
    pub search: &'a RwLock<WorkspaceCodeSearch>,
    pub cache: &'a CodeSearchCache,
    pub test_reports: Option<&'a Mutex<TestReportCache>>,
    pub enrich_call_edges: Option<CallEdgeEnricher<'a>>,
    /// Index generation already verified clean against disk for this RPC call (for example by an
    /// attached kernel watcher). Only trusted on `self.search` at this exact generation.
    pub verified_clean_generation: Option<u64>,
}

impl<'a> CodeSearchServices<'a> {
    fn walk_foreground(
        &self,
        index: &mut WorkspaceCodeSearch,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        subtree: Option<&str>,
        cancel: &dyn Fn() -> bool,
    ) -> Result<crate::code_search::IndexStats, String> {
        match self.cache.prewarm_coordinator() {
            Some(coord) => coord.walk_foreground(index, fs, policy, subtree, cancel),
            None => index.walk_cold(fs, policy, subtree, cancel),
        }
    }

    /// The services of `search` and `cache` alone: no test reports or call-edge enrichment.
    pub fn indexes(search: &'a RwLock<WorkspaceCodeSearch>, cache: &'a CodeSearchCache) -> Self {
        CodeSearchServices {
            search,
            cache,
            test_reports: None,
            enrich_call_edges: None,
            verified_clean_generation: None,
        }
    }

    /// Mark `generation` of `self.search` as already verified clean against disk for this call.
    pub fn with_verified_clean_generation(mut self, generation: Option<u64>) -> Self {
        self.verified_clean_generation = generation;
        self
    }
}

/// Wrapper around an [`Fs`] that short-circuits every I/O wave with [`FsError::cancelled`] once cancelled.
pub struct CancellableFs<'a, F: Fs> {
    inner: &'a F,
    is_cancelled: &'a dyn Fn() -> bool,
}

impl<'a, F: Fs> CancellableFs<'a, F> {
    pub fn new(inner: &'a F, is_cancelled: &'a dyn Fn() -> bool) -> Self {
        Self {
            inner,
            is_cancelled,
        }
    }
}

impl<F: Fs> Fs for CancellableFs<'_, F> {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        if (self.is_cancelled)() {
            return Err(FsError::cancelled());
        }
        self.inner.stat(path)
    }

    fn read(&self, path: &str) -> Result<Contents, FsError> {
        if (self.is_cancelled)() {
            return Err(FsError::cancelled());
        }
        self.inner.read(path)
    }

    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        if (self.is_cancelled)() {
            return Err(FsError::cancelled());
        }
        self.inner.list(path)
    }

    fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
        if (self.is_cancelled)() {
            return paths.iter().map(|_| Err(FsError::cancelled())).collect();
        }
        self.inner.list_batch(paths)
    }

    fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
        if (self.is_cancelled)() {
            return paths.iter().map(|_| Err(FsError::cancelled())).collect();
        }
        self.inner.stat_batch(paths)
    }

    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        if (self.is_cancelled)() {
            return paths.iter().map(|_| Err(FsError::cancelled())).collect();
        }
        self.inner.read_batch(paths)
    }

    fn scan_raw_batch(
        &self,
        paths: &[&str],
        max_bytes: usize,
        predicate: &(dyn Fn(usize, &[u8]) -> bool + Sync),
    ) -> Vec<Result<Option<Vec<u8>>, FsError>> {
        const CANCEL_CHECK_CHUNK: usize = 1024;
        if (self.is_cancelled)() {
            return paths.iter().map(|_| Err(FsError::cancelled())).collect();
        }
        if paths.len() <= CANCEL_CHECK_CHUNK {
            let out = self.inner.scan_raw_batch(paths, max_bytes, predicate);
            if (self.is_cancelled)() {
                return paths.iter().map(|_| Err(FsError::cancelled())).collect();
            }
            return out;
        }
        let mut out = Vec::with_capacity(paths.len());
        for (chunk_idx, chunk) in paths.chunks(CANCEL_CHECK_CHUNK).enumerate() {
            if (self.is_cancelled)() {
                return paths.iter().map(|_| Err(FsError::cancelled())).collect();
            }
            let base = chunk_idx * CANCEL_CHECK_CHUNK;
            let mapped = |local_idx: usize, bytes: &[u8]| predicate(base + local_idx, bytes);
            out.extend(self.inner.scan_raw_batch(chunk, max_bytes, &mapped));
            if (self.is_cancelled)() {
                return paths.iter().map(|_| Err(FsError::cancelled())).collect();
            }
        }
        out
    }

    fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
        if (self.is_cancelled)() {
            return vec![DigestStatus::Drifted; checks.len()];
        }
        self.inner.verify_digests(checks)
    }

    fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
        if (self.is_cancelled)() {
            return Err(FsError::cancelled());
        }
        self.inner.write(path, bytes, if_digest)
    }

    fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
        if (self.is_cancelled)() {
            return Err(FsError::cancelled());
        }
        self.inner.delete(path, if_digest)
    }
}

/// Answer `args` below the folder [`resolve_search_folder`] names, the one `Tools/ScopeOf` leased: from `search`
/// where it covers `cwd` and that folder, else from `cache`'s index of `cwd` for `session` under `policy` where the
/// folder lies within `cwd`, which is made and kept there the first time that session asks in that folder under that
/// policy, so no session is answered from the files or the ignore rules another session's backend gave. Hits from an
/// index whose root lies above the folder are kept to those below it.
/// An index not yet walked is indexed through `fs` only where its root is that folder; any other cold search walks
/// that folder alone through `fs` for the call, so no call reads outside the folder it leased.
/// Every hit passes `policy` before it is shown, whoever built the index, and every path and line shown is what `fs`
/// holds: hits from an index an earlier walk made are read back through `fs` first (`confirmed`). A hit whose file
/// `fs` now holds other bytes is taken into that index in place, as an edit would be (`lock::refresh`), and the
/// ranking asked again; only where those hits still read back different is the call answered from an index of
/// the folder made through `fs` for it alone, with the kept index's lock released. A hit `fs` finds nothing at gives
/// way to the next (`answer_from`), and leaves the session's own cached index; the shared one keeps it, since
/// another session's backend may still hold it.
#[cfg(any(test, feature = "test-support"))]
pub fn run_code_search(
    search: &RwLock<WorkspaceCodeSearch>,
    cache: &CodeSearchCache,
    args: &CodeSearchArgs,
    fs: &dyn Fs,
    session: &str,
    policy: Option<&ReadPolicy>,
    cwd: Option<&str>,
) -> Outcome {
    run_code_search_with(
        CodeSearchServices::indexes(search, cache),
        args,
        fs,
        session,
        policy,
        cwd,
    )
}

/// `run_code_search` over all of `services`: each answer's scope reads its test reports.
#[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
pub fn run_code_search_with(
    services: CodeSearchServices<'_>,
    args: &CodeSearchArgs,
    fs: &dyn Fs,
    session: &str,
    policy: Option<&ReadPolicy>,
    cwd: Option<&str>,
) -> Outcome {
    run_code_search_with_cancel(services, args, fs, session, policy, cwd, &|| false)
}

/// [`run_code_search_with`] with cooperative cancellation checked before and during workspace/subtree walks.
pub fn run_code_search_with_cancel(
    services: CodeSearchServices<'_>,
    args: &CodeSearchArgs,
    fs: &dyn Fs,
    session: &str,
    policy: Option<&ReadPolicy>,
    cwd: Option<&str>,
    is_cancelled: &dyn Fn() -> bool,
) -> Outcome {
    if is_cancelled() {
        return Err(Failure::Host(FsError::cancelled()));
    }
    let CodeSearchServices { search, cache, .. } = services;
    let Some(cwd) = cwd.filter(|cwd| !cwd.is_empty()) else {
        return tool::refuse(
            "code_search: the session has no workspace folder to search".to_owned(),
        );
    };
    if let Err(error) = args.mode() {
        return tool::refuse(format!("code_search: {}", error.message));
    }
    let workspace = match path::absolute(cwd) {
        Ok(workspace) => workspace,
        Err(error) => return unindexed(error),
    };
    let folder = match resolve_search_folder(args.path_prefix.as_deref(), Some(&workspace)) {
        Ok(folder) => folder,
        Err(error) => return tool::refuse(format!("code_search: {}", error.message)),
    };
    // A folder outside the workspace holds none of its files: nothing there is read, by any index.
    if !within(&workspace, &folder) {
        let mut answer = Answer::plain(no_hits(&args.query));
        answer.enforce(args.max_bytes);
        return Ok(done(answer));
    }
    let has_prefix = args
        .path_prefix
        .as_deref()
        .is_some_and(|raw| !raw.is_empty());
    let (mut selection, shared) =
        lock::Selection::prepare(args, search, &workspace, &folder, policy)
            .map_err(Failure::Host)?;
    // Non-blocking readiness check (never waits for an in-flight prewarm yet).
    // Only a warm (indexed) session entry suppresses pooled lookup so an unindexed session slot
    // created during a cold lazy query still adopts a completed background prewarm on Query 2+.
    let warm_covering = cache.warm_covering(session, policy, &folder);
    let session_warm = warm_covering.as_ref().is_some_and(|idx| {
        let guard = lock::read(idx);
        let rel = relative_prefix(&folder, guard.workspace_root());
        let prefix = (!rel.is_empty()).then_some(rel.as_str());
        guard.covers_indexed_prefix(prefix)
    });
    let mut pooled = None;
    if shared.is_none()
        && !session_warm
        && let Some(coord) = cache.prewarm_coordinator()
    {
        pooled = coord.lookup_ready(&workspace, policy);
    }
    let (shared_warm, active_max_file_bytes) = match shared.as_deref() {
        Some(root) => {
            let guard = lock::read(search);
            let rel = relative_prefix(&folder, root);
            let prefix = (!rel.is_empty()).then_some(rel.as_str());
            (guard.covers_indexed_prefix(prefix), guard.max_file_bytes())
        }
        None => (false, DEFAULT_MAX_FILE_BYTES),
    };
    let pooled_warm = pooled.as_ref().is_some_and(|idx| {
        let guard = lock::read(idx);
        guard.is_workspace_indexed() && guard.covers(&workspace) && guard.covers(&folder)
    });
    let index_ready = shared_warm || session_warm || pooled_warm;

    // Cold-start fast paths run BEFORE blocking on an in-flight prewarm so Query 1 on a large
    // repository returns immediately without waiting for a full-workspace tree-sitter walk.
    if !index_ready && args.diff_kind() == Ok(None) && args.mode() == Ok(SearchMode::Skeleton) {
        let base_hint = shared.as_deref().unwrap_or(&workspace);
        if let Some(outcome) = skeleton::try_indexless_skeleton(
            &workspace,
            &folder,
            base_hint,
            has_prefix,
            active_max_file_bytes,
            args,
            fs,
            policy,
            &services,
            &selection,
            is_cancelled,
        ) {
            return refine_missing_prefix(outcome, &workspace, &folder, has_prefix, fs, policy);
        }
    }
    let lazy_eligible = !index_ready
        && args.diff_kind() == Ok(None)
        && matches!(args.mode(), Ok(SearchMode::Search | SearchMode::Auto))
        && args.to.as_deref().is_none_or(|to| to.trim().is_empty())
        && !args.query.trim().is_empty();

    // Publication at startup fills the existing handle. Never hold its read lock while waiting.
    // When `lazy_eligible` is true, defer joining an in-flight prewarm into `cold_answer` so a
    // cold large repo answers immediately via Lazy-AST instead of blocking behind a full walk.
    let mut deferred_shared_wait = false;
    let mut deferred_pooled_wait = false;
    if !index_ready && let Some(coord) = cache.prewarm_coordinator() {
        if let Some(root) = shared.as_deref() {
            if !lock::read(search).is_workspace_indexed() {
                if lazy_eligible {
                    deferred_shared_wait = !has_prefix;
                } else {
                    let _ = coord.wait_or_cancel_in_flight(root, policy, is_cancelled);
                    if is_cancelled() {
                        return Err(Failure::Host(FsError::cancelled()));
                    }
                }
            }
        } else if !session_warm && pooled.is_none() {
            if lazy_eligible {
                deferred_pooled_wait = !has_prefix;
            } else if !has_prefix {
                pooled = coord.wait_or_cancel_in_flight(&workspace, policy, is_cancelled);
                if is_cancelled() {
                    return Err(Failure::Host(FsError::cancelled()));
                }
            }
        }
    }
    let pooled_root = pooled
        .as_deref()
        .and_then(|index| selection.pooled_root(index, &workspace, &folder));
    // The shared index never takes a walk of a folder below its root: cold there, or unable to answer, it gives way
    // to the session's own index, its paths still shown relative to the shared root.
    if let Some(shared_root) = shared.as_deref().or(pooled_root.as_deref()) {
        let search = pooled.as_deref().unwrap_or(search);
        let flight = FlightKey {
            cache,
            target: FlightTarget::Shared(session.to_owned()),
            policy,
            root: shared_root,
        };
        let how = Answering {
            selection: &selection,
            under: "",
            subtrees: false,
            allow_lazy: lazy_eligible && pooled_root.is_none(),
            wait_prewarm_after_lazy: if deferred_shared_wait && pooled_root.is_none() {
                DeferredPrewarmWait::SharedSlot
            } else {
                DeferredPrewarmWait::None
            },
            flight: Some(flight),
            is_cancelled,
        };
        if let (Some(outcome), _) = answer_from(search, args, &folder, fs, policy, &services, how) {
            return refine_missing_prefix(outcome, &workspace, &folder, has_prefix, fs, policy);
        }
    }
    let base = shared.unwrap_or_else(|| workspace.clone());
    // Any other folder has an index of its own in the cache, locked alone, so a search in one workspace never waits
    // on another's walk; a folder below its root is walked alone into it and kept, one walk at a time.
    let index = match cache.workspace(session, policy, &workspace) {
        Ok(index) => index,
        Err(error) => return unindexed(error),
    };
    let under = if workspace == base {
        ""
    } else {
        path::below(&base, &workspace).unwrap_or(&workspace)
    };
    let flight = FlightKey {
        cache,
        target: FlightTarget::Session(session.to_owned()),
        policy,
        root: &workspace,
    };
    let how = Answering {
        selection: &selection,
        under,
        subtrees: true,
        allow_lazy: lazy_eligible,
        wait_prewarm_after_lazy: if deferred_pooled_wait {
            DeferredPrewarmWait::Pooled
        } else {
            DeferredPrewarmWait::None
        },
        flight: Some(flight),
        is_cancelled,
    };
    let (kept, gone) = answer_from(&index, args, &folder, fs, policy, &services, how);
    // This session's own index: a file its backend no longer holds is deleted from it, unless the index changed
    // since it was found gone, as an edit making it again would.
    gone.remove_from(&index);
    let outcome = kept.unwrap_or_else(|| {
        walked_alone(
            &workspace,
            &folder,
            &base,
            args,
            fs,
            policy,
            &services,
            &selection,
            is_cancelled,
        )
    });
    refine_missing_prefix(outcome, &workspace, &folder, has_prefix, fs, policy)
}

/// If a search scoped to a `path_prefix` below `workspace` returned no hits or refused, report when
/// `folder` does not exist along with the nearest existing in-scope ancestor directory.
fn refine_missing_prefix(
    outcome: Outcome,
    workspace: &str,
    folder: &str,
    has_prefix: bool,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
) -> Outcome {
    if !has_prefix || folder == workspace || !within(workspace, folder) {
        return outcome;
    }
    let check = match &outcome {
        Ok(done) => done.text.starts_with("No indexed file matches "),
        Err(Failure::Refused(_)) => true,
        Err(_) => false,
    };
    if !check || !super::search::policy_allows_read(policy, folder) {
        return outcome;
    }
    match fs.stat(folder) {
        Ok(None) => tool::refuse(super::search::missing_prefix_message(
            workspace, folder, fs, policy,
        )),
        _ => outcome,
    }
}

fn unindexed(error: String) -> Outcome {
    if is_walk_cancelled(&error) {
        return Err(Failure::Host(FsError::cancelled()));
    }
    tool::refuse(format!(
        "code_search: the workspace can't be indexed: {error}"
    ))
}

/// The answer from an index of `folder` alone, a folder or file at or below `workspace`, made through `fs` for
/// this call and held to `workspace`'s root `.gitignore` ([`WorkspaceCodeSearch::index_subtree`]), its paths
/// shown as the index of `base` would show them: below `base` relative to it, else absolute.
#[allow(clippy::too_many_arguments)]
fn walked_alone(
    workspace: &str,
    folder: &str,
    base: &str,
    args: &CodeSearchArgs,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    services: &CodeSearchServices<'_>,
    selection: &lock::Selection,
    is_cancelled: &dyn Fn() -> bool,
) -> Outcome {
    if is_cancelled() {
        return Err(Failure::Host(FsError::cancelled()));
    }
    let mut scoped = match WorkspaceCodeSearch::new(workspace) {
        Ok(scoped) => scoped,
        Err(error) => return unindexed(error),
    };
    if let Some(store) = services.cache.parse_cache() {
        scoped = scoped.with_parse_cache(store);
    }
    if let Err(error) =
        services.walk_foreground(&mut scoped, fs, policy, Some(folder), is_cancelled)
    {
        return unindexed(error);
    }
    if is_cancelled() {
        return Err(Failure::Host(FsError::cancelled()));
    }
    let prefix = relative_prefix(folder, workspace);
    let scope = Scope::new(
        Some(prefix.as_str()).filter(|prefix| !prefix.is_empty()),
        &[],
        policy,
        fs,
    )
    .with_services(services)
    .with_glob(selection.glob.as_ref())
    .with_diff_source(selection.diff_source_for(workspace));
    let hits = trace::ranked(&scoped, args, args.display_limit(), &scope);
    let under = if workspace == base {
        ""
    } else {
        path::below(base, workspace).unwrap_or(workspace)
    };
    Ok(done(answer_hits(&scoped, args, &hits, under, &scope)))
}

/// How many times one answer asks the ranking again past hits `fs` finds nothing at before it gives up on the
/// index and walks the workspace through `fs` for the call alone, so a backend that lacks most of it costs a walk,
/// not one read batch per handful of its files.
const MAX_GONE_ROUNDS: usize = 4;

/// The answer of `hits` from `search`, each path shown below the folder `under` where it isn't empty.
fn answered(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> Done {
    done(answer_hits(search, args, hits, under, scope))
}

/// `answer` as the run's result: its text, and the blocks that say which files each part of it names.
fn done(answer: Answer) -> Done {
    Done {
        text: answer.text(),
        truncated: answer.truncated,
        blocks: answer.blocks,
        ..Done::default()
    }
}

/// What reading an index's hits back through a session's backend found ([`confirmed`]).
pub(crate) enum Confirmed {
    /// Every hit read back as indexed, or was refused: those that read back, in order.
    Same(Vec<SearchHit>),
    /// Some hits' files hold other bytes now: each such file's absolute path and its bytes.
    Drifted(Vec<(String, Vec<u8>)>),
    /// None drifted, but `fs` finds nothing at some hits' files: each such file's workspace-relative path.
    Gone(Vec<String>),
    /// A hit couldn't be told: the backend failed to read it, or the index no longer holds its text.
    Unknown,
}

/// `hits` from an index of `root` another walk made, checked through `fs` with no lock held, against `held`, the
/// text the index held for each when it ranked them, and `digests`, its digest. Each hit with a digest is checked in
/// one `verify_digests` batch with no read; one `fs` finds changed, and each without a digest, is read back in one
/// batch. A hit `fs` refuses is dropped, with the index left as it was; a hit whose bytes differ from the indexed text
/// (another backend at the same path, or an edit the index missed) makes the answer [`Confirmed::Drifted`], with what
/// `fs` holds there now; else a hit `fs` finds nothing at makes it [`Confirmed::Gone`], so the ranking is asked
/// again without it. The hits that stay keep their ranked order.
pub(crate) fn confirmed(
    root: &str,
    hits: Vec<SearchHit>,
    held: Vec<Option<Arc<str>>>,
    digests: Vec<Option<String>>,
    fs: &dyn Fs,
) -> Confirmed {
    if hits.is_empty() {
        return Confirmed::Same(hits);
    }
    if held.len() != hits.len() || digests.len() != hits.len() || held.iter().any(Option::is_none) {
        return Confirmed::Unknown;
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Slot {
        Dropped,
        Keep,
        Gone,
    }
    let root = root.trim_end_matches('/');
    let paths: Vec<String> = hits
        .iter()
        .map(|hit| format!("{root}/{}", hit.path))
        .collect();
    let mut slots = vec![Slot::Dropped; hits.len()];
    let (to_verify, mut to_read): (Vec<usize>, Vec<usize>) = (0..hits.len()).partition(|&i| {
        digests[i]
            .as_deref()
            .is_some_and(|digest| !digest.is_empty())
    });
    if !to_verify.is_empty() {
        let checks: Vec<(&str, &str)> = to_verify
            .iter()
            .map(|&i| (paths[i].as_str(), digests[i].as_deref().unwrap_or_default()))
            .collect();
        let statuses = fs.verify_digests(&checks);
        for (idx, &i) in to_verify.iter().enumerate() {
            match statuses.get(idx).copied().unwrap_or(DigestStatus::Drifted) {
                DigestStatus::Same => slots[i] = Slot::Keep,
                DigestStatus::Missing => slots[i] = Slot::Gone,
                DigestStatus::Denied => {}
                DigestStatus::Drifted => to_read.push(i),
            }
        }
    }
    to_read.sort_unstable();
    let mut drifted = Vec::new();
    if !to_read.is_empty() {
        let reads = fs.read_batch(
            &to_read
                .iter()
                .map(|&i| paths[i].as_str())
                .collect::<Vec<_>>(),
        );
        if reads.len() != to_read.len() {
            return Confirmed::Unknown;
        }
        for (&i, read) in to_read.iter().zip(reads) {
            match read {
                Ok(contents) => {
                    let Some(held) = held[i].as_deref() else {
                        return Confirmed::Unknown;
                    };
                    if String::from_utf8_lossy(&contents.bytes) == held {
                        slots[i] = Slot::Keep;
                    } else {
                        drifted.push((paths[i].clone(), contents.bytes));
                    }
                }
                Err(error) if is_not_found(&error) => slots[i] = Slot::Gone,
                Err(error) if is_denied(&error) => {}
                Err(_) => return Confirmed::Unknown,
            }
        }
    }
    if !drifted.is_empty() {
        return Confirmed::Drifted(drifted);
    }
    if slots.contains(&Slot::Gone) {
        let gone = hits
            .into_iter()
            .zip(slots)
            .filter(|(_, slot)| *slot == Slot::Gone);
        return Confirmed::Gone(gone.map(|(hit, _)| hit.path).collect());
    }
    Confirmed::Same(
        hits.into_iter()
            .zip(slots)
            .filter(|(_, slot)| *slot == Slot::Keep)
            .map(|(hit, _)| hit)
            .collect(),
    )
}

#[cfg(test)]
pub(crate) use glob::unfiltered_hits as kept_hits;

/// `raw` as a folder relative to the workspace `root`, without a leading `./` or a trailing slash. An absolute
/// `raw` outside the root keeps its leading slash, so it matches no workspace-relative path.
pub(crate) fn relative_prefix(raw: &str, root: &str) -> String {
    let root = root.trim_end_matches('/');
    let raw = match raw.strip_prefix(root) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => rest.trim_start_matches('/'),
        _ => raw,
    };
    let raw = raw.trim_start_matches("./").trim_end_matches('/');
    if raw == "." {
        String::new()
    } else {
        raw.to_owned()
    }
}

#[cfg(test)]
#[path = "code_search_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "code_search_nav_tests.rs"]
mod nav_tests;

#[cfg(test)]
#[path = "code_search_ranking_tests.rs"]
mod ranking_tests;

#[cfg(test)]
#[path = "code_search_auto_locate_tests.rs"]
mod auto_locate_tests;

#[cfg(test)]
#[path = "code_search_cancel_tests.rs"]
mod cancel_tests;
#[cfg(test)]
#[path = "code_search_diff_tests.rs"]
mod diff_tests;
#[cfg(test)]
#[path = "code_search_doc_class_tests.rs"]
mod doc_class_tests;
#[cfg(test)]
#[path = "code_search_glob_tests.rs"]
mod glob_tests;
#[cfg(test)]
#[path = "code_search_polymorphism_tests.rs"]
mod polymorphism_tests;
#[cfg(test)]
#[path = "code_search_prewarm_coord_tests.rs"]
mod prewarm_coord_tests;
#[cfg(test)]
#[path = "code_search_skeleton_tests.rs"]
mod skeleton_tests;
#[cfg(test)]
#[path = "code_search_verify_tests.rs"]
mod verify_tests;
