//! Queue admission, repository seeding and publication for session prewarm workers.

use super::*;

/// A token follows a walk from its queue entry through canonicalization to completion.
/// A cancellation can never affect a later walk of the same workspace.
struct Waiter<'a> {
    runner: &'a WalkRunner,
    token: Arc<AtomicBool>,
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        let mut state = self
            .runner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(flight) = state.flight_mut(&self.token) {
            flight.waiters -= 1;
            if flight.waiters == 0 {
                flight.cancel.store(true, Ordering::Release);
            }
        }
    }
}

struct WalkGuard<'a> {
    runner: &'a WalkRunner,
    cwd: PathBuf,
    asked: Arc<SandboxReadPolicyWire>,
    token: Arc<AtomicBool>,
    /// Once resolved, what the walk fills and the effective policy it runs under.
    target: Option<(PoolKey, Arc<ReadPolicy>)>,
    completed: bool,
    published: bool,
}

impl Drop for WalkGuard<'_> {
    fn drop(&mut self) {
        let mut state = self
            .runner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((key, _)) = self.target.take() {
            state.in_flight.remove(&key);
            if self.completed && !self.token.load(Ordering::Acquire) {
                if state.recent.len() >= self.runner.max_recent
                    && let Some(oldest) = state
                        .recent
                        .iter()
                        .min_by_key(|(_, when)| **when)
                        .map(|(p, _)| p.clone())
                {
                    state.recent.remove(&oldest);
                }
                state.recent.insert(key, Instant::now());
            }
        } else {
            state
                .pending
                .retain(|p| !Arc::ptr_eq(&p.flight.cancel, &self.token));
        }
        self.runner.idle_cv.notify_all();
    }
}

impl WalkRunner {
    pub(super) fn cancel_covering(&self, covers: &dyn Fn(&Path) -> bool) {
        // Resolve queued aliases outside the mutex. Walks promoted meanwhile
        // are checked below by their canonical in-flight root.
        let mut queued: Vec<_> = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.pending.iter().map(|p| p.cwd.clone()).collect()
        };
        queued.retain(|cwd| pool::resolve_existing_prefix(cwd).is_some_and(|real| covers(&real)));
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.pending.retain(|walk| {
            if covers(&walk.cwd) || queued.contains(&walk.cwd) {
                walk.flight.cancel.store(true, Ordering::Release);
                return false;
            }
            true
        });
        for (key, flight) in &state.in_flight {
            if covers(&key.root) {
                flight.cancel.store(true, Ordering::Release);
            }
        }
        state.recent.retain(|key, _| !covers(&key.root));
        self.idle_cv.notify_all();
    }

    pub(super) fn wait_for_walk(&self, key: &PoolKey, cancel: &dyn Fn() -> bool) -> bool {
        // Enqueue never resolves paths or policies. Only where no walk under way matches, resolve the bounded
        // snapshot of the queue outside the mutex (symlinked session cwds included).
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut queued = None;
        if !state.in_flight.contains_key(key) && !state.pending.is_empty() {
            let asked: Vec<_> = state
                .pending
                .iter()
                .map(|p| (p.cwd.clone(), Arc::clone(&p.policy)))
                .collect();
            drop(state);
            queued = asked.into_iter().find(|(cwd, policy)| {
                std::fs::canonicalize(cwd).is_ok_and(|real| real == key.root)
                    && cwd
                        .to_str()
                        .and_then(|cwd| effective_policy(policy, cwd, &key.root).ok())
                        .is_some_and(|policy| PoolKey::new(&key.root, &policy) == *key)
            });
            state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        }
        let SessionPrewarmState {
            pending, in_flight, ..
        } = &mut *state;
        let flight = if let Some(flight) = in_flight.get_mut(key) {
            flight
        } else if let Some(walk) = queued.and_then(|(cwd, policy)| {
            pending
                .iter_mut()
                .find(|p| p.cwd == cwd && *p.policy == *policy)
        }) {
            &mut walk.flight
        } else {
            return !self.shutdown.load(Ordering::Acquire);
        };
        flight.waiters += 1;
        let waiter = Waiter {
            runner: self,
            token: Arc::clone(&flight.cancel),
        };
        drop(state);
        loop {
            // Call back without the mutex: cancellation may involve the caller's own locks.
            if cancel() || self.shutdown.load(Ordering::Acquire) {
                return false;
            }
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.flight_mut(&waiter.token).is_none() {
                return true;
            }
            drop(
                self.idle_cv
                    .wait_timeout(state, Duration::from_millis(10))
                    .unwrap_or_else(PoisonError::into_inner),
            );
        }
    }

    pub(super) fn run(&self) {
        loop {
            let mut walk = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(item) = state.pending.iter_mut().find(|p| !p.resolving) else {
                    state.runners -= 1;
                    self.idle_cv.notify_all();
                    return;
                };
                item.resolving = true;
                WalkGuard {
                    runner: self,
                    cwd: item.cwd.clone(),
                    asked: Arc::clone(&item.policy),
                    token: Arc::clone(&item.flight.cancel),
                    target: None,
                    completed: false,
                    published: false,
                }
            };
            // Count the whole worker job, including early returns and panics, as active prewarm work.
            let _active = begin_prewarm_guard();
            let _ = catch_unwind(AssertUnwindSafe(|| self.process_one(&mut walk)));
            let published = (walk.published
                && !walk.token.load(Ordering::Acquire)
                && !self.shutdown.load(Ordering::Acquire))
            .then(|| walk.target.clone())
            .flatten();
            drop(walk); // Release walk waiters before git log, but keep the runner busy until it finishes.
            if let Some((key, policy)) = published {
                let _ = catch_unwind(AssertUnwindSafe(|| self.prewarm_cochange(key, &policy)));
            }
        }
    }

    pub(super) fn prewarm_cochange(&self, key: impl Into<PoolKey>, policy: &ReadPolicy) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        let Some(search) = self.pool.lookup(key) else {
            return;
        };
        let shell = {
            let Ok(guard) = search.try_read() else { return };
            guard.cochange_prewarm_shell()
        };
        let Some(shell) = shell else { return };
        // Never hold the published index lock across git I/O.
        shell.prewarm_cochange_readable(Some(policy));
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut guard) = search.try_write() {
            guard.adopt_cochange(shell);
        }
    }

    fn process_one(&self, walk: &mut WalkGuard<'_>) {
        let Ok(real) = std::fs::canonicalize(&walk.cwd) else {
            return;
        };
        let Some(root) = real.to_str() else { return };
        let Some(cwd) = walk.cwd.to_str() else { return };
        let Ok(policy) = effective_policy(&walk.asked, cwd, &real) else {
            return;
        };
        let policy = Arc::new(policy);
        let key = PoolKey::new(&real, &policy);
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if self.shutdown.load(Ordering::Acquire) || state.in_flight.contains_key(&key) {
                return;
            }
            state.recent.retain(|_, t| t.elapsed() < self.debounce);
            if state.recent.contains_key(&key) {
                return;
            }
            let Some(pos) = state
                .pending
                .iter()
                .position(|p| Arc::ptr_eq(&p.flight.cancel, &walk.token))
            else {
                return; // Invalidated while resolving; a new request may already use the same cwd.
            };
            let flight = state.pending.remove(pos).expect("pending walk").flight;
            state.in_flight.insert(key.clone(), flight);
            walk.target = Some((key.clone(), Arc::clone(&policy)));
        }
        let cancelled =
            || walk.token.load(Ordering::Acquire) || self.shutdown.load(Ordering::Acquire);
        if cancelled() {
            return;
        }
        let Ok(dir) = open_dir_nofollow(&real) else {
            return;
        };
        if !(self.eligible)(&real, &dir) || cancelled() {
            return;
        }
        if self.pool.lookup_ready(key.clone()).is_some() {
            walk.completed = true;
            return;
        }
        let Ok(built) = (self.factory)(root) else {
            return;
        };
        if cancelled() {
            return;
        }
        let seed = repo_seed::enter_walk(&built, Some(key.partition().to_owned()), &cancelled);
        if matches!(seed, Some(SeedRole::Cancelled)) || cancelled() {
            return;
        }
        if self.pool.lookup_ready(key.clone()).is_some() {
            walk.completed = true;
            return;
        }
        let reopen = built.parse_cache().is_some_and(|cache| {
            cache
                .load_manifest(&manifest_id(root, Some(key.partition())))
                .is_some()
        }) || matches!(seed, Some(SeedRole::Proceed));
        let disk = crate::disk::DiskFs::from_pinned(root, real.clone(), dir, Some(&policy))
            .with_skip_cold_stat_digest(!reopen)
            .with_background_priority();
        let max_bytes = self.max_bytes.load(Ordering::Acquire);
        let mut built = built.with_index_limits(self.max_files, max_bytes);
        self.dirty.store(true, Ordering::Release);
        let result = built.index_workspace_with_cancel(&disk, Some(&policy), &cancelled);
        drop(disk);
        // A capped walk is still expensive and earns the same cooldown, but is never published.
        if let Ok(stats) = result
            && !cancelled()
        {
            if stats.capped {
                drop(built);
            } else {
                self.pool.publish_prewarmed(key, root, built, &cancelled);
                walk.published = true;
            }
            walk.completed = !cancelled();
        } else {
            drop(built);
        }
        drop(seed);
        toshi_code_search::engine::ast::clear_thread_parsers();
        crate::notify_worker_thread_idle();
        release_allocator_memory();
    }
}
