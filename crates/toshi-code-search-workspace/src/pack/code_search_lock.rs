//! The two phases a [`WorkspaceCodeSearch`] behind its [`RwLock`] is read and changed in, so no backend call (a
//! walk, a read back, a `stat`) and no parse is made while its lock is held: what the backend is asked about is
//! taken under a brief read lock, the backend is asked with no lock held, and what it answered is committed under
//! one brief write lock, or the ranking asked again where the index changed meanwhile
//! ([`WorkspaceCodeSearch::generation`]). The one exception is an edit batch that lost that race
//! `MAX_COMMIT_ROUNDS` times in a row, made again under the write lock it is committed under
//! ([`EditBatch::commit`]).

use std::cell::RefCell;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::FsError;
use crate::ReadPolicy;

use super::super::fs::{Contents, DigestStatus, Fs, Stat};
use super::super::sandbox_fs;
use super::glob::CompiledGlobFilter;
use super::lazy::{self, LazyOutcome, ReplayListFs};
use super::trace::{self, Scope};
use super::{
    CodeSearchArgs, CodeSearchServices, Confirmed, DiffKind, DiffSource, Failure, MAX_GONE_ROUNDS,
    Outcome, answered, confirmed, relative_prefix, unindexed,
};
use crate::code_search::{
    CodeSearchCache, ColdWalkFlight, ColdWalkGuard, CoveringWait, EditPrep, EditedTarget,
    FlightTarget, PreparedEdit, SearchHit, WorkspaceCodeSearch, edited_target,
};
use crate::git_history::{DiffSpec, GitHistoryProvider};
use toshi_code_search::engine::is_denied_secret_path;

/// How many times one answer ranks again because the index changed between its ranking and its answer or its
/// refresh, before it answers from an index of the folder made through `fs` for the call alone.
const MAX_CHANGED_ROUNDS: usize = 4;
/// How many times a cold walk is made before it is installed, where the index changed during the one before.
const MAX_COLD_WALKS: usize = 2;
/// How many times one answer waits for another caller's cold walk of a folder holding its own before it walks anyway.
const MAX_FLIGHT_WAITS: usize = 4;
/// How many times an [`EditBatch`] is made again through the backend with no lock held, where the index changed
/// since it was made, before it is made again under the write lock it is committed under.
const MAX_COMMIT_ROUNDS: usize = 3;

/// `lock`'s index to read, a poisoned lock read as it was left.
pub(crate) fn read(lock: &RwLock<WorkspaceCodeSearch>) -> RwLockReadGuard<'_, WorkspaceCodeSearch> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

/// `lock`'s index to change, a poisoned lock taken as it was left.
pub(crate) fn write(
    lock: &RwLock<WorkspaceCodeSearch>,
) -> RwLockWriteGuard<'_, WorkspaceCodeSearch> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

/// The shared or per-session index whose cold walks share a flight under this policy and folded root.
pub(super) struct FlightKey<'a> {
    pub(super) cache: &'a CodeSearchCache,
    pub(super) target: FlightTarget,
    pub(super) policy: Option<&'a ReadPolicy>,
    pub(super) root: &'a str,
}

/// Prepared once per call, even when a shared index gives way to a session index or a private walk.
pub(super) struct Selection {
    pub(super) glob: Option<CompiledGlobFilter>,
    diff_spec: Option<DiffSpec>,
    history: Option<Arc<dyn GitHistoryProvider>>,
    policy: Option<ReadPolicy>,
    last_diff: RefCell<Option<(String, DiffSource)>>,
}

impl Selection {
    pub(super) fn prepare(
        args: &CodeSearchArgs,
        search: &RwLock<WorkspaceCodeSearch>,
        workspace: &str,
        folder: &str,
        policy: Option<&ReadPolicy>,
    ) -> Result<(Self, Option<String>), FsError> {
        let glob = args
            .glob
            .as_ref()
            .map(CompiledGlobFilter::compile)
            .transpose()?;
        let diff_spec = args.diff_kind()?.map(DiffKind::to_spec);
        let (shared, history) = {
            let index = read(search);
            let shared = (index.covers(workspace) && index.covers(folder))
                .then(|| index.workspace_root().to_owned());
            (
                shared,
                diff_spec.as_ref().and_then(|_| index.git_history.clone()),
            )
        };
        let selection = Self {
            glob,
            diff_spec,
            history,
            policy: policy.cloned(),
            last_diff: RefCell::default(),
        };
        Ok((selection, shared))
    }

    /// Check publication and scope together, releasing the read lock before answering.
    pub(super) fn pooled_root(
        &mut self,
        pooled: &RwLock<WorkspaceCodeSearch>,
        workspace: &str,
        folder: &str,
    ) -> Option<String> {
        let index = read(pooled);
        if !index.is_workspace_indexed() || !index.covers(workspace) || !index.covers(folder) {
            return None;
        }
        if self.diff_spec.is_some() && self.history.is_none() {
            self.history = index.git_history.clone();
        }
        Some(index.workspace_root().to_owned())
    }

    /// Fetch outside the index lock, relative to the index actually being asked.
    /// A fallback at the same root keeps the same snapshot, including unavailability.
    pub(super) fn diff_source_for(&self, root: &str) -> DiffSource {
        let Some(spec) = self.diff_spec.as_ref() else {
            return DiffSource::Unresolved;
        };
        if let Some((previous, source)) = &*self.last_diff.borrow()
            && previous == root
        {
            return source.clone();
        }
        let source = DiffSource::Fetched(self.history.as_ref().and_then(|g| {
            g.unified_diff_readable(root, spec, &|rel| {
                history_path_readable(root, rel, self.policy.as_ref())
            })
        }));
        self.last_diff
            .replace(Some((root.to_owned(), source.clone())));
        source
    }
}

/// Whether a diff of `root` may name the root-relative `rel`: never a secret file, nor one `policy` refuses.
pub(super) fn history_path_readable(root: &str, rel: &str, policy: Option<&ReadPolicy>) -> bool {
    !is_denied_secret_path(rel)
        && sandbox_fs::check_read(policy, &format!("{}/{rel}", root.trim_end_matches('/'))).is_ok()
}

/// Deferred prewarm join strategy when a cold `Search`/`Auto` query falls below the Lazy-AST
/// threshold and needs to join an in-flight background prewarm before walking the workspace.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DeferredPrewarmWait {
    None,
    /// Startup/shared handle: wait for in-flight publication into `lock` itself.
    SharedSlot,
    /// Pooled lookup: wait for a ready pooled workspace that lexically covers the asked root.
    Pooled,
}

/// How [`answer_from`] holds an index: the folder its paths are shown below (`""` for none), whether a cold walk of
/// a folder below its root is merged into it ([`WorkspaceCodeSearch::merge_cold_subtree_at`]), never so for the
/// shared index, and the flight its cold walks share, where it has one.
pub(super) struct Answering<'a> {
    pub(super) selection: &'a Selection,
    pub(super) under: &'a str,
    pub(super) subtrees: bool,
    pub(super) allow_lazy: bool,
    pub(super) wait_prewarm_after_lazy: DeferredPrewarmWait,
    pub(super) flight: Option<FlightKey<'a>>,
    pub(super) is_cancelled: &'a dyn Fn() -> bool,
}

/// What one answer is made with: the call's arguments, the asking session's backend and policy, the services, and
/// the folder its paths are shown below.
struct Asking<'a, 'b> {
    selection: &'a Selection,
    diff_source: &'a DiffSource,
    args: &'a CodeSearchArgs,
    fs: &'a dyn Fs,
    policy: Option<&'a ReadPolicy>,
    services: &'a CodeSearchServices<'b>,
    under: &'a str,
    is_cancelled: &'a dyn Fn() -> bool,
}

/// What [`answer_from`] does with an index that may be cold below the folder asked.
enum Cold {
    /// It covers the folder: answered as a warm index is.
    Warm,
    /// It is cold there and takes no walk of the folder alone: the caller answers otherwise.
    Refused,
    /// A deferred prewarm wait returned a ready pooled index for this root.
    Pooled(Arc<RwLock<WorkspaceCodeSearch>>),
    /// A cold walk answered.
    Answered(Box<Outcome>),
}

/// The answer the index behind `lock` gives below `folder`, a folded folder it covers, as [`super::run_code_search`]
/// says, with no backend asked while the lock is held. Where the index doesn't cover the folder
/// ([`WorkspaceCodeSearch::covers_indexed_prefix`]), the folder is walked through `fs` into a fresh index with no
/// lock held: the root ([`cold_answer`]), or where `how` takes subtrees the folder alone, merged in beside what the
/// index holds ([`cold_subtree_answer`]); a walk another caller of the same flight makes of a folder holding this one
/// is waited for instead. Else each round ranks under a read lock, keeping each hit's digest, and checks the hits
/// through `fs` with none ([`confirm_fast_or_fallback`]); files that read back different are made ready with
/// none ([`prepare_refresh`]) and taken in under one write lock ([`refresh`]). A round whose index changed since it
/// ranked is asked again, at most [`MAX_CHANGED_ROUNDS`] times. `None` where the caller should answer otherwise;
/// with it, the workspace-relative paths `fs` found nothing at, which the index still holds ([`Vanished`]).
pub(super) fn answer_from(
    lock: &RwLock<WorkspaceCodeSearch>,
    args: &CodeSearchArgs,
    folder: &str,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    services: &CodeSearchServices<'_>,
    how: Answering<'_>,
) -> (Option<Outcome>, Vanished) {
    let limit = args.display_limit();
    let mut gone = Vanished::default();
    let (root, prep) = {
        let index = read(lock);
        (index.workspace_root().to_owned(), index.edit_prep())
    };
    let diff_source = how.selection.diff_source_for(&root);
    let prefix = relative_prefix(folder, &root);
    let prefix = Some(prefix.as_str()).filter(|prefix| !prefix.is_empty());
    let ask = Asking {
        selection: how.selection,
        diff_source: &diff_source,
        args,
        fs,
        policy,
        services,
        under: how.under,
        is_cancelled: how.is_cancelled,
    };
    match when_cold(lock, folder, prefix, &ask, &how) {
        Cold::Warm => {}
        Cold::Refused => return (None, gone),
        Cold::Pooled(pooled) => {
            let pooled_how = Answering {
                allow_lazy: false,
                wait_prewarm_after_lazy: DeferredPrewarmWait::None,
                flight: None,
                ..how
            };
            return answer_from(&pooled, args, folder, fs, policy, services, pooled_how);
        }
        Cold::Answered(outcome) => return (Some(*outcome), gone),
    }
    let (mut refreshed, mut rounds, mut changed) = (false, 0, 0);
    loop {
        let (generation, hits, digests, scope) = {
            let index = read(lock);
            // A `.gitignore` change since may have dropped the subtree that covered the folder.
            if !index.covers_indexed_prefix(prefix) {
                return (None, gone);
            }
            // A file found gone before the index changed may have been made again since: it is asked again.
            if index.generation() != gone.generation {
                gone.paths.clear();
                gone.generation = index.generation();
            }
            let scope = Scope::new(prefix, &gone.paths, policy, fs)
                .with_services(services)
                .with_glob(how.selection.glob.as_ref())
                .with_diff_source(diff_source.clone());
            let hits = trace::ranked(&index, args, limit, &scope);
            let digests = hits
                .iter()
                .map(|hit| index.file_sha256(&hit.path).map(str::to_owned))
                .collect();
            (index.generation(), hits, digests, scope)
        };
        match confirm_fast_or_fallback(lock, generation, &root, hits, digests, fs) {
            Some(Confirmed::Same(hits)) => {
                if let Some(enrich) = services.enrich_call_edges {
                    enrich(lock, &root, &hits);
                }
                let index = read(lock);
                if index.generation() == generation {
                    scope.read_back_as_indexed(&hits);
                    let out = answered(&index, args, &hits, how.under, &scope);
                    drop(scope);
                    return (Some(Ok(out)), gone);
                }
            }
            // Held as gone only while the index is as it was ranked; else ranked again, and if still gone, found so.
            Some(Confirmed::Gone(paths)) => {
                drop(scope);
                if read(lock).generation() == generation {
                    gone.paths.extend(paths);
                    if rounds == MAX_GONE_ROUNDS {
                        return (None, gone);
                    }
                    rounds += 1;
                    continue;
                }
            }
            Some(Confirmed::Drifted(drifted)) if !refreshed => {
                let drifts = prepare_refresh(&prep, &root, drifted, fs, policy);
                let mut index = write(lock);
                if index.generation() == generation {
                    refreshed = true;
                    refresh(&mut index, drifts, policy);
                    // This call's own refresh leaves the files found gone as they were.
                    gone.generation = index.generation();
                    continue;
                }
            }
            Some(Confirmed::Drifted(_) | Confirmed::Unknown) => return (None, gone),
            None => {}
        }
        // The index changed between the ranking and its answer or refresh: what was read back may not hold.
        if changed == MAX_CHANGED_ROUNDS {
            return (None, gone);
        }
        changed += 1;
    }
}

/// Only inflate indexed text when a digest cannot settle the batch. None retries a changed generation.
fn confirm_fast_or_fallback(
    lock: &RwLock<WorkspaceCodeSearch>,
    generation: u64,
    root: &str,
    hits: Vec<SearchHit>,
    digests: Vec<Option<String>>,
    fs: &dyn Fs,
) -> Option<Confirmed> {
    if hits.is_empty() {
        return Some(Confirmed::Same(hits));
    }
    let held = || {
        let index = read(lock);
        (index.generation() == generation).then(|| {
            hits.iter()
                .map(|h| index.file_content_arc(&h.path))
                .collect()
        })
    };
    if digests
        .iter()
        .any(|d| d.as_ref().is_none_or(String::is_empty))
    {
        let text = held()?;
        return Some(confirmed(root, hits, text, digests, fs));
    }
    let root = root.trim_end_matches('/');
    let paths: Vec<_> = hits
        .iter()
        .map(|hit| format!("{root}/{}", hit.path))
        .collect();
    let checks: Vec<_> = paths
        .iter()
        .zip(&digests)
        .map(|(path, digest)| (path.as_str(), digest.as_deref().unwrap_or_default()))
        .collect();
    let statuses = fs.verify_digests(&checks);
    if statuses.len() == hits.len() && !statuses.contains(&DigestStatus::Drifted) {
        let missing = statuses.contains(&DigestStatus::Missing);
        let pairs = hits.into_iter().zip(statuses);
        return Some(if missing {
            Confirmed::Gone(
                pairs
                    .filter(|(_, s)| *s == DigestStatus::Missing)
                    .map(|(h, _)| h.path)
                    .collect(),
            )
        } else {
            Confirmed::Same(
                pairs
                    .filter(|(_, s)| *s == DigestStatus::Same)
                    .map(|(h, _)| h)
                    .collect(),
            )
        });
    }
    // Replay only this exact batch to confirmed: a backend may itself read files to check digests.
    struct Checked<'a>(&'a dyn Fs, &'a [(&'a str, &'a str)], Vec<DigestStatus>);
    impl Fs for Checked<'_> {
        fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
            if checks == self.1 {
                self.2.clone()
            } else {
                self.0.verify_digests(checks)
            }
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            self.0.read_batch(paths)
        }
        fn stat(&self, p: &str) -> Result<Option<Stat>, FsError> {
            self.0.stat(p)
        }
        fn read(&self, p: &str) -> Result<Contents, FsError> {
            self.0.read(p)
        }
        fn list(&self, p: &str) -> Result<Vec<Stat>, FsError> {
            self.0.list(p)
        }
        fn write(&self, p: &str, b: &[u8], d: &str) -> Result<String, FsError> {
            self.0.write(p, b, d)
        }
        fn delete(&self, p: &str, d: &str) -> Result<(), FsError> {
            self.0.delete(p, d)
        }
    }
    let text = held()?;
    Some(confirmed(
        root,
        hits,
        text,
        digests.clone(),
        &Checked(fs, &checks, statuses),
    ))
}

/// [`answer_from`]'s cold half: [`Cold::Warm`] where the index covers `prefix`, at once or once a walk of the same
/// flight that holds it has ended; [`Cold::Refused`] where it doesn't and `how` takes no subtree walk; else the
/// answer of this caller's own walk, made while it leads the flight so no other caller walks the folder meanwhile.
/// No index lock is held while it waits, and it waits at most [`MAX_FLIGHT_WAITS`] times before walking anyway.
fn when_cold(
    lock: &RwLock<WorkspaceCodeSearch>,
    folder: &str,
    prefix: Option<&str>,
    ask: &Asking<'_, '_>,
    how: &Answering<'_>,
) -> Cold {
    if read(lock).covers_indexed_prefix(prefix) {
        return Cold::Warm;
    }
    let cancelled = || Cold::Answered(Box::new(Err(Failure::Host(FsError::cancelled()))));
    let scoped_shared = prefix.is_some() && !how.subtrees;
    let mut lead: Option<ColdWalkGuard<'_>> = None;
    if let Some(key) = &how.flight {
        for _ in 0..MAX_FLIGHT_WAITS {
            if (ask.is_cancelled)() {
                return cancelled();
            }
            if scoped_shared {
                // This lease permits a wait for the root walk, never a new shared walk.
                match key.cache.wait_for_covering_cold_walk(
                    key.target.clone(),
                    key.policy,
                    key.root,
                    prefix,
                    ask.is_cancelled,
                ) {
                    CoveringWait::Cancelled => return cancelled(),
                    CoveringWait::NoCoveringFlight => break,
                    CoveringWait::Waited => {}
                }
            } else {
                match key.cache.begin_cold_walk_with_cancel(
                    key.target.clone(),
                    key.policy,
                    key.root,
                    prefix,
                    ask.is_cancelled,
                ) {
                    ColdWalkFlight::Cancelled => return cancelled(),
                    ColdWalkFlight::Lead(guard) => {
                        lead = Some(guard);
                        break;
                    }
                    ColdWalkFlight::Waited => {}
                }
            }
            if (ask.is_cancelled)() {
                return cancelled();
            }
            if read(lock).covers_indexed_prefix(prefix) {
                return Cold::Warm;
            }
        }
    }
    if (ask.is_cancelled)() {
        return cancelled();
    }
    // Snapshot only after admission: a previous leader may have landed between our first read and registration.
    let cold = {
        let index = read(lock);
        if index.covers_indexed_prefix(prefix) {
            return Cold::Warm;
        }
        if scoped_shared {
            return Cold::Refused;
        }
        (index.fresh_for_cold_walk(), index.mutation_generation())
    };
    let outcome = match prefix {
        None => cold_answer(lock, cold, folder, ask, how),
        Some(prefix) => Cold::Answered(Box::new(cold_subtree_answer(
            lock, cold, folder, prefix, ask,
        ))),
    };
    // The flight ends once what it walked is installed or merged, never before.
    drop(lead);
    outcome
}

/// The answer from `walked`, an empty index of the same root ([`WorkspaceCodeSearch::fresh_for_cold_walk`]) made
/// at the index's mutation generation `start_mutation`, once it has walked the workspace through `fs` with no lock held. It is
/// installed behind `lock` and answered from there ([`WorkspaceCodeSearch::install_cold_workspace_at_mutation`]), unless
/// another walk was installed meanwhile, or the index changed during the walk at most [`MAX_COLD_WALKS`] times in
/// a row (each time walked again): this call then answers from its own walk, which is what its backend holds.
fn cold_answer(
    lock: &RwLock<WorkspaceCodeSearch>,
    (mut walked, mut start_mutation): (WorkspaceCodeSearch, u64),
    folder: &str,
    ask: &Asking<'_, '_>,
    how: &Answering<'_>,
) -> Cold {
    let mut replay_fs: Option<ReplayListFs<'_>> = None;
    if how.allow_lazy {
        let root = walked.workspace_root().to_owned();
        let max_file_bytes = walked.max_file_bytes();
        match lazy::try_lazy_search(
            &root,
            ask.under,
            max_file_bytes,
            ask.args,
            ask.fs,
            ask.policy,
            ask.services,
            ask.selection,
            ask.is_cancelled,
        ) {
            LazyOutcome::Answered(outcome) => return Cold::Answered(Box::new(outcome)),
            LazyOutcome::Cancelled => {
                return Cold::Answered(Box::new(Err(Failure::Host(FsError::cancelled()))));
            }
            LazyOutcome::Error(err) => return Cold::Answered(Box::new(unindexed(err))),
            LazyOutcome::BelowThreshold(cached_lists) => {
                // Workspace is small (< LAZY_COLD_MIN_FILES): if an in-flight prewarm was deferred
                // for Lazy-AST, join it now before doing a full foreground walk.
                if let Some(coord) = ask.services.cache.prewarm_coordinator() {
                    match how.wait_prewarm_after_lazy {
                        DeferredPrewarmWait::None => {}
                        DeferredPrewarmWait::SharedSlot => {
                            let _ =
                                coord.wait_or_cancel_in_flight(&root, ask.policy, ask.is_cancelled);
                            if (ask.is_cancelled)() {
                                return Cold::Answered(Box::new(Err(Failure::Host(
                                    FsError::cancelled(),
                                ))));
                            }
                            if read(lock).is_workspace_indexed() {
                                return Cold::Warm;
                            }
                        }
                        DeferredPrewarmWait::Pooled => {
                            let ready =
                                coord.wait_or_cancel_in_flight(&root, ask.policy, ask.is_cancelled);
                            if (ask.is_cancelled)() {
                                return Cold::Answered(Box::new(Err(Failure::Host(
                                    FsError::cancelled(),
                                ))));
                            }
                            if let Some(pooled) = ready {
                                let usable = {
                                    let index = read(&pooled);
                                    index.is_workspace_indexed()
                                        && index.covers(&root)
                                        && index.covers(folder)
                                };
                                if usable {
                                    return Cold::Pooled(pooled);
                                }
                            }
                        }
                    }
                }
                if !cached_lists.is_empty() {
                    replay_fs = Some(ReplayListFs::new(ask.fs, cached_lists));
                }
            }
        }
    }
    let walk_fs: &dyn Fs = replay_fs.as_ref().map_or(ask.fs, |replay| replay);
    let (args, limit) = (ask.args, ask.args.display_limit());
    let scope = Scope::new(None, &[], ask.policy, ask.fs)
        .with_services(ask.services)
        .with_glob(ask.selection.glob.as_ref())
        .with_diff_source(ask.diff_source.clone());
    for walk in 1..=MAX_COLD_WALKS {
        if let Err(error) =
            walked.index_workspace_with_cancel(walk_fs, ask.policy, ask.is_cancelled)
        {
            return Cold::Answered(Box::new(unindexed(error)));
        }
        if (ask.is_cancelled)() {
            return Cold::Answered(Box::new(Err(Failure::Host(FsError::cancelled()))));
        }
        let mut index = write(lock);
        if index.is_workspace_indexed() {
            break;
        }
        if index.mutation_generation() != start_mutation {
            // An edit was taken in during the walk, which may have missed it: never installed over it.
            if walk == MAX_COLD_WALKS {
                break;
            }
            (walked, start_mutation) = (index.fresh_for_cold_walk(), index.mutation_generation());
            continue;
        }
        index.install_cold_workspace_at_mutation(walked, start_mutation);
        drop(index);
        let index = read(lock);
        return Cold::Answered(Box::new(Ok(answered(
            &index,
            args,
            &trace::ranked(&index, args, limit, &scope),
            ask.under,
            &scope,
        ))));
    }
    Cold::Answered(Box::new(Ok(answered(
        &walked,
        args,
        &trace::ranked(&walked, args, limit, &scope),
        ask.under,
        &scope,
    ))))
}

/// The answer from `walked`, an empty index of the same root made at the index's mutation generation `start_mutation`, once it has
/// walked `folder` alone, at the root-relative `prefix`, through `fs` with no lock held
/// ([`WorkspaceCodeSearch::index_subtree`]: only `folder` and the root `.gitignore` are read). Under one write lock it
/// is merged in beside what the index holds and answered from there ([`WorkspaceCodeSearch::merge_cold_subtree_at_mutation`]);
/// where another walk covered `prefix` meanwhile, the index answers. Where the index changed during the walk it is
/// walked again, at most [`MAX_COLD_WALKS`] times; then, or where the merge is refused, this call answers from its
/// own walk, and nothing is merged over a change it may have missed.
fn cold_subtree_answer(
    lock: &RwLock<WorkspaceCodeSearch>,
    (mut walked, mut start_mutation): (WorkspaceCodeSearch, u64),
    folder: &str,
    prefix: &str,
    ask: &Asking<'_, '_>,
) -> Outcome {
    let (args, limit) = (ask.args, ask.args.display_limit());
    let scope = Scope::new(Some(prefix), &[], ask.policy, ask.fs)
        .with_services(ask.services)
        .with_glob(ask.selection.glob.as_ref())
        .with_diff_source(ask.diff_source.clone());
    for walk in 1..=MAX_COLD_WALKS {
        if let Err(error) =
            walked.index_subtree_with_cancel(ask.fs, ask.policy, folder, ask.is_cancelled)
        {
            return unindexed(error);
        }
        if (ask.is_cancelled)() {
            return Err(Failure::Host(FsError::cancelled()));
        }
        let mut index = write(lock);
        let covered = index.covers_indexed_prefix(Some(prefix));
        if !covered && index.mutation_generation() != start_mutation {
            // An edit was taken in during the walk, which may have missed it: never merged over it.
            if walk == MAX_COLD_WALKS {
                break;
            }
            (walked, start_mutation) = (index.fresh_for_cold_walk(), index.mutation_generation());
            continue;
        }
        if !covered {
            // Refused where the index went whole or lost its rules meanwhile: this call answers from its own walk.
            if !index.can_merge_subtree_at_mutation(&walked, prefix, start_mutation) {
                break;
            }
            index.merge_cold_subtree_at_mutation(walked, prefix, start_mutation);
        }
        drop(index);
        let index = read(lock);
        return Ok(answered(
            &index,
            args,
            &trace::ranked(&index, args, limit, &scope),
            ask.under,
            &scope,
        ));
    }
    Ok(answered(
        &walked,
        args,
        &trace::ranked(&walked, args, limit, &scope),
        ask.under,
        &scope,
    ))
}
/// The workspace-relative paths a backend found nothing at, which the index still held at `generation`.
#[derive(Default)]
pub(super) struct Vanished {
    paths: Vec<String>,
    generation: u64,
}

impl Vanished {
    /// Delete each path from the index behind `lock` under one write lock, unless the index changed since they
    /// were found gone, as an edit making one again would: they then stay, for a later search to find gone again.
    /// Whether they were deleted.
    pub(super) fn remove_from(self, lock: &RwLock<WorkspaceCodeSearch>) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let mut index = write(lock);
        if index.generation() != self.generation {
            return false;
        }
        let root = index.workspace_root().trim_end_matches('/').to_owned();
        for rel in self.paths {
            index.remove_path(&format!("{root}/{rel}"));
        }
        true
    }
}

/// A drifted file made ready for [`refresh`] with no lock held.
pub(super) enum Drift {
    /// Bytes a walk would leave out as binary, at this absolute path.
    Binary(String),
    /// Its text, parsed, and where it leads now ([`edited_target`]).
    Text(PreparedEdit, EditedTarget),
}

/// The half of [`refresh`] that needs no lock, for each of `drifted` (an absolute path below `root` and the bytes
/// `fs` holds there): where it leads now, asked of `fs` only where `policy` lets it be read, as
/// [`WorkspaceCodeSearch::check_edited`] asks the policy first, and its parse ([`EditPrep::prepare`]).
pub(super) fn prepare_refresh(
    prep: &EditPrep,
    root: &str,
    drifted: Vec<(String, Vec<u8>)>,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
) -> Vec<Drift> {
    drifted
        .into_iter()
        .map(|(at, bytes)| {
            if bytes.contains(&0) {
                return Drift::Binary(at);
            }
            // A refused file is dropped at the commit, before its target is looked at.
            let target = match sandbox_fs::check_read(policy, &at) {
                Ok(()) => edited_target(fs, root, &at, policy),
                Err(error) => EditedTarget::Unknown(error.to_string()),
            };
            // Only a file still in place and readable is parsed, or its parse cached; any other is dropped unread.
            let text = match target {
                EditedTarget::Here => String::from_utf8_lossy(&bytes).into_owned(),
                _ => String::new(),
            };
            Drift::Text(prep.prepare(&at, text), target)
        })
        .collect()
}

/// Take each of `drifts` into `search` in place, as an edit of it would be: held to `policy` and to where it leads
/// ([`WorkspaceCodeSearch::apply_prepared_edit_as`]), so a file that now leads elsewhere or is refused leaves the
/// index. Bytes a walk would leave out as binary leave it too. A root `.gitignore` whose new text can't be taken
/// keeps its rules and suspends indexing, as after an edit.
pub(super) fn refresh(
    search: &mut WorkspaceCodeSearch,
    drifts: Vec<Drift>,
    policy: Option<&ReadPolicy>,
) {
    for drift in drifts {
        match drift {
            Drift::Binary(at) if search.is_gitignore(&at) => search.mark_gitignore_unreadable(),
            Drift::Binary(at) => {
                search.remove_path(&at);
            }
            Drift::Text(edit, target) => {
                let gitignore = search.is_gitignore(edit.path());
                // A refusal has already dropped the file; the rules it held stay until they can be read again.
                if search.apply_prepared_edit_as(edit, target, policy).is_err() && gitignore {
                    search.mark_gitignore_unreadable();
                }
            }
        }
    }
}

/// What one edit does to one index, in the order [`EditBatch::commit`] applies them.
enum Change {
    /// A deleted file ([`WorkspaceCodeSearch::remove_path`]).
    Remove(String),
    /// A file whose new text can't be had: dropped, or the root `.gitignore`'s rules kept and indexing suspended.
    Forget(String),
    /// Where a file leads now, asked with no lock held ([`WorkspaceCodeSearch::check_edited_as`]).
    Checked(String, EditedTarget),
    /// A file's new text, parsed with no lock held ([`WorkspaceCodeSearch::apply_prepared_edit`]).
    Upsert(PreparedEdit),
}

/// One written path as an [`EditBatch`] found it under the read lock.
struct Facts {
    path: String,
    /// It is the root `.gitignore`.
    gitignore: bool,
    /// It lies at or below a path known to lead elsewhere.
    escaped: bool,
    /// Its folded path, where it lies below the root and the policy lets it be read.
    valid: Option<String>,
}

/// What one tool call's edits do to one index: what they need of it, read under one brief read lock when the batch
/// is made, the backend asked and each text parsed with no lock held, and the changes committed in order under one
/// brief write lock ([`EditBatch::commit`]), where the index is still at the generation the batch read it at.
pub struct EditBatch<'a> {
    lock: &'a RwLock<WorkspaceCodeSearch>,
    prep: EditPrep,
    root: String,
    facts: Vec<Facts>,
    changes: Vec<Change>,
    /// The index's [`WorkspaceCodeSearch::generation`] when `facts` were read.
    generation: u64,
}

/// What `index` holds of each of `paths`, read under `policy`.
fn facts_of<'p>(
    index: &WorkspaceCodeSearch,
    paths: impl IntoIterator<Item = &'p str>,
    policy: Option<&ReadPolicy>,
) -> Vec<Facts> {
    paths
        .into_iter()
        .map(|path| Facts {
            path: path.to_owned(),
            gitignore: index.is_gitignore(path),
            escaped: index.is_known_escaped(path),
            valid: index.validate_path(path, policy).ok(),
        })
        .collect()
}

/// Commit `changes` to `index` in order, each as the call it stands for would.
fn apply(index: &mut WorkspaceCodeSearch, changes: Vec<Change>, policy: Option<&ReadPolicy>) {
    for change in changes {
        match change {
            Change::Forget(path) if index.is_gitignore(&path) => index.mark_gitignore_unreadable(),
            Change::Remove(path) | Change::Forget(path) => {
                index.remove_path(&path);
            }
            Change::Checked(path, target) => {
                let _ = index.check_edited_as(&path, target, policy);
            }
            Change::Upsert(edit) => {
                let gitignore = index.is_gitignore(edit.path());
                // A refusal has already dropped the file; the edit itself stands.
                if index.apply_prepared_edit(edit, policy).is_err() && gitignore {
                    index.mark_gitignore_unreadable();
                }
            }
        }
    }
}

impl<'a> EditBatch<'a> {
    /// The batch of the index behind `lock` for the `written` paths, read under `policy`.
    pub fn new<'p>(
        lock: &'a RwLock<WorkspaceCodeSearch>,
        written: impl IntoIterator<Item = &'p str>,
        policy: Option<&ReadPolicy>,
    ) -> Self {
        let index = read(lock);
        EditBatch {
            lock,
            prep: index.edit_prep(),
            root: index.workspace_root().to_owned(),
            facts: facts_of(&index, written, policy),
            changes: Vec::new(),
            generation: index.generation(),
        }
    }

    fn facts(&self, path: &str) -> Option<&Facts> {
        self.facts.iter().find(|facts| facts.path == path)
    }

    /// Whether `path` is the index's root `.gitignore` ([`WorkspaceCodeSearch::is_gitignore`]).
    pub fn is_gitignore(&self, path: &str) -> bool {
        self.facts(path).is_some_and(|facts| facts.gitignore)
    }

    /// Whether `path` lies at or below a path known to lead elsewhere ([`WorkspaceCodeSearch::is_known_escaped`]).
    pub fn is_known_escaped(&self, path: &str) -> bool {
        self.facts(path).is_some_and(|facts| facts.escaped)
    }

    /// Whether `path` lies below the root and the policy lets it be read ([`WorkspaceCodeSearch::validate_path`]).
    pub fn takes(&self, path: &str) -> bool {
        self.facts(path).is_some_and(|facts| facts.valid.is_some())
    }

    /// Drop the deleted `path`.
    pub fn remove(&mut self, path: &str) {
        self.changes.push(Change::Remove(path.to_owned()));
    }

    /// Drop `path`, whose new text can't be had; the root `.gitignore`'s rules stay and indexing waits.
    pub fn forget(&mut self, path: &str) {
        self.changes.push(Change::Forget(path.to_owned()));
    }

    /// Ask `fs` where the edited `path`, one the batch [`takes`](Self::takes), leads now, with no lock held:
    /// whether it is still where it was. What was found is committed as [`WorkspaceCodeSearch::check_edited`] would.
    pub fn check(&mut self, fs: &dyn Fs, path: &str, policy: Option<&ReadPolicy>) -> bool {
        let Some(resolved) = self.facts(path).and_then(|facts| facts.valid.clone()) else {
            return false;
        };
        let target = edited_target(fs, &self.root, &resolved, policy);
        let here = target == EditedTarget::Here;
        self.changes.push(Change::Checked(path.to_owned(), target));
        here
    }

    /// Parse `content` as what `path` now holds, with no lock held.
    pub fn upsert(&mut self, path: &str, content: &str) {
        let edit = self.prep.prepare(path, content);
        self.changes.push(Change::Upsert(edit));
    }

    /// Commit every change in order under one write lock, each as the call it stands for would; a batch with no
    /// change takes no lock. Where the index changed since the batch read it, another call's commit may hold text
    /// newer than this batch's: each changed path is made again from what `fs` holds now, with no lock held
    /// (`EditBatch::remake`), at most `MAX_COMMIT_ROUNDS` times. If contention outlasts all retries, the
    /// stale batch is skipped rather than doing backend I/O under the write lock or overwriting newer text.
    pub fn commit(mut self, fs: &dyn Fs, policy: Option<&ReadPolicy>) {
        if self.changes.is_empty() {
            return;
        }
        for _ in 0..MAX_COMMIT_ROUNDS {
            let mut index = write(self.lock);
            if index.generation() == self.generation {
                apply(&mut index, self.changes, policy);
                return;
            }
            drop(index);
            self.rebase(&read(self.lock), policy);
            self.remake(fs, policy);
        }
        let mut index = write(self.lock);
        if index.generation() == self.generation {
            apply(&mut index, self.changes, policy);
        }
    }

    /// Read again what `index` holds of each path this batch changes, in the order it first changes it.
    fn rebase(&mut self, index: &WorkspaceCodeSearch, policy: Option<&ReadPolicy>) {
        let mut paths: Vec<&str> = Vec::new();
        for change in &self.changes {
            let path = match change {
                Change::Remove(path) | Change::Forget(path) | Change::Checked(path, _) => {
                    path.as_str()
                }
                Change::Upsert(edit) => edit.path(),
            };
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        let facts = facts_of(index, paths, policy);
        (self.facts, self.generation) = (facts, index.generation());
        (self.prep, self.root) = (index.edit_prep(), index.workspace_root().to_owned());
    }

    /// Make this batch's changes again from what `fs` holds now of each path [`EditBatch::rebase`] read, as an
    /// edit the tool gave no text for is made: dropped where the batch no longer [`takes`](Self::takes) it, else
    /// asked where it leads, and read where it is still there.
    fn remake(&mut self, fs: &dyn Fs, policy: Option<&ReadPolicy>) {
        self.changes.clear();
        let paths: Vec<String> = self.facts.iter().map(|facts| facts.path.clone()).collect();
        for path in &paths {
            if !self.takes(path) {
                self.forget(path);
            } else if self.check(fs, path, policy) {
                match fs
                    .read(path)
                    .ok()
                    .and_then(|read| String::from_utf8(read.bytes).ok())
                {
                    Some(text) => self.upsert(path, &text),
                    None => self.forget(path),
                }
            }
        }
    }
}
