//! Foreground cold walk admission, deferred joins and installation.

use super::*;

/// [`answer_from`]'s cold half: [`Cold::Warm`] where the index covers `prefix`, at once or once a walk of the same
/// flight that holds it has ended; [`Cold::Refused`] where it doesn't and `how` takes no subtree walk; else the
/// answer of this caller's own walk, made while it leads the flight so no other caller walks the folder meanwhile.
/// No index lock is held while it waits, and it waits at most [`MAX_FLIGHT_WAITS`] times before walking anyway.
pub(super) fn when_cold(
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
            lock, cold, folder, prefix, ask, how,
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
            None,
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
            ask.services
                .walk_foreground(&mut walked, walk_fs, ask.policy, None, ask.is_cancelled)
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
        let root = walked.workspace_root().to_owned();
        index.install_cold_workspace_at_mutation(walked, start_mutation);
        ask.services.cache.invalidate_cold_discovery(&root);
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
    how: &Answering<'_>,
) -> Outcome {
    let mut replay_fs: Option<ReplayListFs<'_>> = None;
    if how.allow_lazy {
        let root = walked.workspace_root().to_owned();
        let max_file_bytes = walked.max_file_bytes();
        match lazy::try_lazy_search(
            &root,
            ask.under,
            Some((folder, prefix)),
            max_file_bytes,
            ask.args,
            ask.fs,
            ask.policy,
            ask.services,
            ask.selection,
            ask.is_cancelled,
        ) {
            LazyOutcome::Answered(outcome) => return outcome,
            LazyOutcome::Cancelled => return Err(Failure::Host(FsError::cancelled())),
            LazyOutcome::Error(err) => return unindexed(err),
            LazyOutcome::BelowThreshold(cached_lists) => {
                if !cached_lists.is_empty() {
                    replay_fs = Some(ReplayListFs::new(ask.fs, cached_lists));
                }
            }
        }
    }
    let walk_fs: &dyn Fs = replay_fs.as_ref().map_or(ask.fs, |replay| replay);
    let (args, limit) = (ask.args, ask.args.display_limit());
    let scope = Scope::new(Some(prefix), &[], ask.policy, ask.fs)
        .with_services(ask.services)
        .with_glob(ask.selection.glob.as_ref())
        .with_diff_source(ask.diff_source.clone());
    for walk in 1..=MAX_COLD_WALKS {
        if let Err(error) = ask.services.walk_foreground(
            &mut walked,
            walk_fs,
            ask.policy,
            Some(folder),
            ask.is_cancelled,
        ) {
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
