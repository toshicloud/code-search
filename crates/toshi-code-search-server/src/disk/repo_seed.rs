//! Per-repository cold-seed single-flight gate.
//!
//! When concurrent requests hit multiple brand-new linked worktrees of the same Git repository on
//! an empty shard cache and require a full index (`trace`, `diff`, `atlas`, `slice`), only one
//! leader runs the full cold walk and seals the shared `.tshidx` shard. Concurrent peers for the
//! same `(repo_id, policy_partition)` wait cooperatively with cancellation polling and then reopen
//! the leader's immutable shard from RAM/disk instead of running duplicate full walks.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::Duration;

/// Cooperative cancellation polling cadence while waiting for an active cold-seed leader.
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SeedKey {
    repo_id: String,
    policy_partition: Option<String>,
}

struct FlightSlot {
    done: Mutex<bool>,
    cv: Condvar,
}

/// Process-wide single-flight gate for cold repository shard seeding.
#[derive(Default)]
pub(crate) struct RepoSeedGate {
    active: Mutex<HashMap<SeedKey, Arc<FlightSlot>>>,
}

/// Role assigned by [`RepoSeedGate::acquire_or_wait`].
pub(crate) enum SeedRole {
    /// Current caller is the cold-seed leader; dropping the guard wakes all waiters.
    Leader(SeedGuard),
    /// A shard already exists or the active leader finished; proceed to search/reopen.
    Proceed,
    /// Caller was cancelled while waiting for the active leader.
    Cancelled,
}

/// RAII guard held by the active cold-seed leader. Dropping it (including on panic or early
/// return) removes the active entry and notifies all waiting peers.
pub(crate) struct SeedGuard {
    gate: Arc<RepoSeedGate>,
    key: SeedKey,
    slot: Arc<FlightSlot>,
}

impl Drop for SeedGuard {
    fn drop(&mut self) {
        {
            let mut active = self
                .gate
                .active
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if active
                .get(&self.key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.slot))
            {
                active.remove(&self.key);
            }
        }
        let mut done = self
            .slot
            .done
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *done = true;
        self.slot.cv.notify_all();
    }
}

/// Shared process-wide [`RepoSeedGate`].
pub(crate) fn shared_repo_seed_gate() -> &'static Arc<RepoSeedGate> {
    static GATE: OnceLock<Arc<RepoSeedGate>> = OnceLock::new();
    GATE.get_or_init(|| Arc::new(RepoSeedGate::default()))
}

/// Check the actual store attached to the walk. After a failed or capped leader,
/// elect just one replacement; a notification alone does not mean a shard exists.
pub(crate) fn enter_walk(
    index: &crate::workspace::code_search::WorkspaceCodeSearch,
    partition: Option<String>,
    cancelled: &dyn Fn() -> bool,
) -> Option<SeedRole> {
    let store = index.shard_store()?;
    let repo = store.repo_lineage_id(index.workspace_root())?;
    let lineage =
        crate::workspace::code_search::partitioned_lineage(repo.clone(), partition.as_deref());
    let seeded = || !store.repo_shards(&lineage).is_empty();
    loop {
        if cancelled() {
            return Some(SeedRole::Cancelled);
        }
        if seeded() {
            return Some(SeedRole::Proceed);
        }
        match shared_repo_seed_gate().acquire_or_wait(
            repo.clone(),
            partition.clone(),
            false,
            cancelled,
        ) {
            SeedRole::Proceed => continue,
            // A leader might have finished between the store lookup and registration.
            SeedRole::Leader(_) if seeded() => return Some(SeedRole::Proceed),
            role => return Some(role),
        }
    }
}

impl RepoSeedGate {
    #[cfg(test)]
    pub(crate) fn has_waiter(&self, repo: &str, partition: &Option<String>) -> bool {
        let key = SeedKey {
            repo_id: repo.into(),
            policy_partition: partition.clone(),
        };
        // One owner in the active map, one in the guard, plus any waiters.
        self.active
            .lock()
            .unwrap()
            .get(&key)
            .is_some_and(|slot| Arc::strong_count(slot) > 2)
    }

    /// Either become the cold-seed leader for `(repo_id, policy_partition)`, wait cooperatively
    /// for an in-flight leader to finish, or proceed immediately when a shard already exists.
    pub(crate) fn acquire_or_wait(
        self: &Arc<Self>,
        repo_id: String,
        policy_partition: Option<String>,
        has_existing_shard: bool,
        is_cancelled: &dyn Fn() -> bool,
    ) -> SeedRole {
        if has_existing_shard {
            return SeedRole::Proceed;
        }
        if is_cancelled() {
            return SeedRole::Cancelled;
        }
        let key = SeedKey {
            repo_id,
            policy_partition,
        };
        let waiter_slot = {
            let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(slot) = active.get(&key) {
                Arc::clone(slot)
            } else {
                let slot = Arc::new(FlightSlot {
                    done: Mutex::new(false),
                    cv: Condvar::new(),
                });
                active.insert(key.clone(), Arc::clone(&slot));
                return SeedRole::Leader(SeedGuard {
                    gate: Arc::clone(self),
                    key,
                    slot,
                });
            }
        };

        let mut done = waiter_slot
            .done
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while !*done {
            if is_cancelled() {
                return SeedRole::Cancelled;
            }
            let (guard, _) = waiter_slot
                .cv
                .wait_timeout(done, CANCEL_POLL_INTERVAL)
                .unwrap_or_else(PoisonError::into_inner);
            done = guard;
        }
        if is_cancelled() {
            return SeedRole::Cancelled;
        }
        SeedRole::Proceed
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Instant;

    use super::*;

    #[test]
    fn leader_serializes_waiters_until_guard_drops() {
        let gate = Arc::new(RepoSeedGate::default());
        let leader_guard = match gate.acquire_or_wait("repo-1".into(), None, false, &|| false) {
            SeedRole::Leader(guard) => guard,
            _ => panic!("first caller must become leader"),
        };

        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let waiter_gate = Arc::clone(&gate);
        let handle = thread::spawn(move || {
            started_tx.send(()).unwrap();
            let role = waiter_gate.acquire_or_wait("repo-1".into(), None, false, &|| false);
            done_tx
                .send(matches!(role, SeedRole::Proceed))
                .expect("send waiter outcome");
        });

        started_rx.recv().unwrap();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(60)).is_err(),
            "waiter must block while leader holds SeedGuard"
        );

        drop(leader_guard);
        assert!(
            done_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            "waiter must wake and receive SeedRole::Proceed after leader drops guard"
        );
        handle.join().unwrap();

        // Different repo_id or policy_partition never contend with each other.
        let g1 = gate.acquire_or_wait("repo-a".into(), Some("p1".into()), false, &|| false);
        let g2 = gate.acquire_or_wait("repo-a".into(), Some("p2".into()), false, &|| false);
        let g3 = gate.acquire_or_wait("repo-b".into(), Some("p1".into()), false, &|| false);
        assert!(matches!(g1, SeedRole::Leader(_)));
        assert!(matches!(g2, SeedRole::Leader(_)));
        assert!(matches!(g3, SeedRole::Leader(_)));
    }

    #[test]
    fn leader_panic_releases_gate_and_wakes_waiters() {
        let gate = Arc::new(RepoSeedGate::default());
        let (ready_tx, ready_rx) = mpsc::channel();
        let (panic_tx, panic_rx) = mpsc::channel();

        let leader_gate = Arc::clone(&gate);
        let leader = thread::spawn(move || {
            let _guard =
                match leader_gate.acquire_or_wait("repo-panic".into(), None, false, &|| false) {
                    SeedRole::Leader(guard) => guard,
                    _ => panic!("expected leader"),
                };
            ready_tx.send(()).unwrap();
            panic_rx.recv().unwrap();
            panic!("simulated leader failure");
        });

        ready_rx.recv().unwrap();

        let (waiter_done_tx, waiter_done_rx) = mpsc::channel();
        let waiter_gate = Arc::clone(&gate);
        let waiter = thread::spawn(move || {
            let role = waiter_gate.acquire_or_wait("repo-panic".into(), None, false, &|| false);
            waiter_done_tx
                .send(matches!(role, SeedRole::Proceed))
                .unwrap();
        });

        assert!(
            waiter_done_rx
                .recv_timeout(Duration::from_millis(50))
                .is_err()
        );
        panic_tx.send(()).unwrap();
        assert!(leader.join().is_err());

        assert!(
            waiter_done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("waiter must wake after leader panic")
        );
        waiter.join().unwrap();

        // Gate entry must be cleaned up so a subsequent caller can lead if needed.
        assert!(matches!(
            gate.acquire_or_wait("repo-panic".into(), None, false, &|| false),
            SeedRole::Leader(_)
        ));
    }

    #[test]
    fn waiter_wakes_promptly_on_cancellation() {
        let gate = Arc::new(RepoSeedGate::default());
        let _leader = match gate.acquire_or_wait("repo-cancel".into(), None, false, &|| false) {
            SeedRole::Leader(guard) => guard,
            _ => panic!("expected leader"),
        };

        let cancelled = Arc::new(AtomicBool::new(false));
        let waiter_cancelled = Arc::clone(&cancelled);
        let waiter_gate = Arc::clone(&gate);
        let (done_tx, done_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let start = Instant::now();
            let role = waiter_gate.acquire_or_wait("repo-cancel".into(), None, false, &|| {
                waiter_cancelled.load(Ordering::Relaxed)
            });
            done_tx
                .send((matches!(role, SeedRole::Cancelled), start.elapsed()))
                .unwrap();
        });

        thread::sleep(Duration::from_millis(40));
        cancelled.store(true, Ordering::Relaxed);

        let (was_cancelled, elapsed) = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("cancelled waiter must return promptly");
        assert!(was_cancelled);
        assert!(
            elapsed < Duration::from_secs(1),
            "cancellation should wake within poll interval, took {elapsed:?}"
        );
        handle.join().unwrap();
    }

    #[test]
    fn existing_shard_returns_proceed_without_waiting() {
        let gate = Arc::new(RepoSeedGate::default());
        let _leader = match gate.acquire_or_wait("repo-existing".into(), None, false, &|| false) {
            SeedRole::Leader(guard) => guard,
            _ => panic!("expected leader"),
        };

        let start = Instant::now();
        let role = gate.acquire_or_wait("repo-existing".into(), None, true, &|| false);
        assert!(matches!(role, SeedRole::Proceed));
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "has_existing_shard=true must never block on an active leader"
        );
    }
}
