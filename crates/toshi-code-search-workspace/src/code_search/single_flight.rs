//! Cold walks share a flight only within the same session, index, policy and folded workspace root.

use std::sync::{MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::ReadPolicy;

use super::{CacheEntry, CodeSearchCache, evict_for_incoming_walk_locked};
use crate::code_search::is_same_or_descendant;
use crate::pack::path;

pub(crate) const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum FlightTarget {
    Session(String),
    Shared(String),
}

pub(crate) struct Flight {
    pub(crate) id: u64,
    pub(crate) target: FlightTarget,
    pub(crate) policy: Option<ReadPolicy>,
    pub(crate) root: String,
    pub(crate) prefix: String,
}

impl Flight {
    pub(super) fn fills(&self, entry: &CacheEntry) -> bool {
        matches!(&self.target, FlightTarget::Session(session) if session == &entry.session)
            && self.policy == entry.policy
            && self.root == entry.root
    }
}

#[derive(Default)]
pub(crate) struct Flights {
    pub(crate) next: u64,
    pub(crate) active: Vec<Flight>,
    pub(crate) waiting: usize,
}

pub(crate) enum ColdWalkFlight<'a> {
    Lead(ColdWalkGuard<'a>),
    Waited,
    Cancelled,
}

pub(crate) enum CoveringWait {
    Waited,
    NoCoveringFlight,
    Cancelled,
}

/// Retain the lock so nobody can lead between the coverage check and registration.
enum Admission<'a> {
    Vacant(MutexGuard<'a, Flights>),
    Waited,
    Cancelled,
}

pub(super) struct Request<'a> {
    target: FlightTarget,
    policy: Option<&'a ReadPolicy>,
    root: String,
    prefix: &'a str,
}

impl<'a> Request<'a> {
    pub(super) fn new(
        target: FlightTarget,
        policy: Option<&'a ReadPolicy>,
        root: &str,
        prefix: Option<&'a str>,
    ) -> Self {
        Self {
            target,
            policy,
            root: path::absolute(root).unwrap_or_else(|_| root.to_owned()),
            prefix: prefix.unwrap_or_default().trim_matches('/'),
        }
    }

    fn admission<'c>(
        &self,
        cache: &'c CodeSearchCache,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Admission<'c> {
        let covered = |flight: &Flight| {
            flight.target == self.target
                && flight.policy.as_ref() == self.policy
                && flight.root == self.root
                && subsumes(&flight.prefix, self.prefix)
        };
        let flights = cache.flights.lock().unwrap_or_else(PoisonError::into_inner);
        if !flights.active.iter().any(&covered) {
            return Admission::Vacant(flights);
        }
        let mut waiter = WaiterGuard::new(cache, flights);
        loop {
            if !waiter.flights().active.iter().any(&covered) {
                return Admission::Waited;
            }
            if is_cancelled() {
                return Admission::Cancelled;
            }
            waiter.wait();
        }
    }

    pub(super) fn wait(
        self,
        cache: &CodeSearchCache,
        is_cancelled: &dyn Fn() -> bool,
    ) -> CoveringWait {
        match self.admission(cache, is_cancelled) {
            Admission::Vacant(_) => CoveringWait::NoCoveringFlight,
            Admission::Waited => CoveringWait::Waited,
            Admission::Cancelled => CoveringWait::Cancelled,
        }
    }

    pub(super) fn begin<'c>(
        self,
        cache: &'c CodeSearchCache,
        is_cancelled: &dyn Fn() -> bool,
    ) -> ColdWalkFlight<'c> {
        let mut flights = match self.admission(cache, is_cancelled) {
            Admission::Vacant(flights) => flights,
            Admission::Waited => return ColdWalkFlight::Waited,
            Admission::Cancelled => return ColdWalkFlight::Cancelled,
        };
        let id = flights.next;
        flights.next += 1;
        let session = matches!(self.target, FlightTarget::Session(_));
        flights.active.push(Flight {
            id,
            target: self.target,
            policy: self.policy.cloned(),
            root: self.root,
            prefix: self.prefix.to_owned(),
        });
        // The new flight already protects its own entry. Shared walks don't allocate in this cache.
        if session {
            let mut entries = cache.entries.lock().unwrap_or_else(PoisonError::into_inner);
            evict_for_incoming_walk_locked(&mut entries, &flights.active, cache.max_bytes);
        }
        ColdWalkFlight::Lead(ColdWalkGuard { cache, id })
    }
}

/// Keep accounting balanced even if the cancellation callback unwinds.
struct WaiterGuard<'a> {
    cache: &'a CodeSearchCache,
    locked: Option<MutexGuard<'a, Flights>>,
}

impl<'a> WaiterGuard<'a> {
    fn new(cache: &'a CodeSearchCache, mut flights: MutexGuard<'a, Flights>) -> Self {
        flights.waiting += 1;
        // Let concurrency tests observe registration before releasing a paused leader.
        #[cfg(test)]
        cache.landed.notify_all();
        Self {
            cache,
            locked: Some(flights),
        }
    }

    fn flights(&self) -> &Flights {
        self.locked.as_deref().expect("locked between waits")
    }

    fn wait(&mut self) {
        let flights = self.locked.take().expect("locked before waiting");
        let (flights, _) = self
            .cache
            .landed
            .wait_timeout(flights, CANCEL_POLL_INTERVAL)
            .unwrap_or_else(PoisonError::into_inner);
        self.locked = Some(flights);
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        let mut flights = self.locked.take().unwrap_or_else(|| {
            self.cache
                .flights
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        });
        flights.waiting -= 1;
    }
}

/// A cold walk under way; dropping it, on success, error or panic, ends it and wakes every caller waiting on it.
pub(crate) struct ColdWalkGuard<'a> {
    cache: &'a CodeSearchCache,
    id: u64,
}

impl Drop for ColdWalkGuard<'_> {
    fn drop(&mut self) {
        CodeSearchCache::record_activity();
        let mut flights = self
            .cache
            .flights
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let at = flights
            .active
            .iter()
            .position(|flight| flight.id == self.id);
        let ended = at.map(|at| flights.active.remove(at));
        if let Some(flight) = ended.filter(|f| matches!(f.target, FlightTarget::Session(_))) {
            // Still holding `flights`, so no sweep sees the walk gone and its index not yet touched.
            let mut entries = self
                .cache
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for entry in entries.iter_mut() {
                if flight.fills(entry) {
                    entry.last_used = Instant::now();
                }
            }
        }
        drop(flights);
        self.cache.landed.notify_all();
        // The walk this guard covered has filled its index by now, so the byte budget is held again.
        self.cache.evict_over_budget();
    }
}

/// Whether a walk of the folder `active` covers the folder `wanted`, both relative to the same root, `""` for the
/// root: the root covers everything, any other folder itself and what lies below it.
fn subsumes(active: &str, wanted: &str) -> bool {
    active.is_empty() || (!wanted.is_empty() && is_same_or_descendant(wanted, active))
}

#[cfg(test)]
#[path = "single_flight_tests.rs"]
mod tests;
