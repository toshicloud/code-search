//! Single-flight and scoped cold walk regressions. Each call owns its backend; only the indexes are shared.

use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, RwLock, mpsc};
use std::thread;

use crate::FsError;

use super::*;
use crate::code_search::WorkspaceCodeSearch;
use crate::pack::code_search::{CodeSearchArgs, run_code_search_with_cancel};
use crate::pack::fs::test_fs::MemFs;
use crate::pack::fs::{Contents, Fs, Stat};
use crate::pack::{CodeSearchServices, Failure, Outcome};

const TIMEOUT: Duration = Duration::from_secs(3);
const ROOT: &str = "/w";
const FILES: &[(&str, &str)] = &[
    ("/w/root.rs", "fn needle() {}\n"),
    ("/w/pkg/lib.rs", "fn needle() {}\n"),
    ("/w/kernel/mod.rs", "fn needle() {}\n"),
    ("/w/a/a.rs", "fn needle() {}\n"),
    ("/w/b/b.rs", "fn needle() {}\n"),
    ("/w/secret/private.rs", "fn needle() {}\n"),
];

struct Fixture {
    shared: RwLock<WorkspaceCodeSearch>,
    cache: CodeSearchCache,
    walks: AtomicUsize,
    root_reads: AtomicUsize,
}

impl Fixture {
    fn new(shared_root: &str) -> Self {
        Self {
            shared: RwLock::new(WorkspaceCodeSearch::new(shared_root).unwrap()),
            cache: CodeSearchCache::default(),
            walks: AtomicUsize::new(0),
            root_reads: AtomicUsize::new(0),
        }
    }

    fn run(
        &self,
        prefix: Option<&str>,
        policy: Option<&ReadPolicy>,
        cancelled: &dyn Fn() -> bool,
        on_list: impl FnOnce() -> Result<(), FsError>,
    ) -> Outcome {
        let fs = WalkFs {
            mem: MemFs::new(FILES),
            start: prefix.map_or_else(|| ROOT.to_owned(), |path| format!("{ROOT}/{path}")),
            fixture: self,
            on_list: RefCell::new(Some(on_list)),
        };
        self.run_on("s", &fs, prefix, policy, cancelled)
    }

    fn run_on(
        &self,
        session: &str,
        fs: &dyn Fs,
        prefix: Option<&str>,
        policy: Option<&ReadPolicy>,
        cancelled: &dyn Fn() -> bool,
    ) -> Outcome {
        let args = CodeSearchArgs {
            query: "needle".into(),
            mode: Some("search".into()),
            path_prefix: prefix.map(str::to_owned),
            ..Default::default()
        };
        run_code_search_with_cancel(
            CodeSearchServices::indexes(&self.shared, &self.cache),
            &args,
            fs,
            session,
            policy,
            Some(ROOT),
            cancelled,
        )
    }

    fn ask(&self, prefix: Option<&str>) -> String {
        self.run(prefix, None, &|| false, || Ok(())).unwrap().text
    }

    fn wait_for_waiter(&self) {
        let flights = self.cache.flights.lock().unwrap();
        let (flights, _) = self
            .cache
            .landed
            .wait_timeout_while(flights, TIMEOUT, |f| f.waiting == 0)
            .unwrap();
        assert_eq!(flights.waiting, 1, "caller did not join the paused flight");
    }

    fn assert_finished(&self, count: usize) {
        assert_eq!(self.walks.load(Ordering::SeqCst), count);
        assert_eq!(self.cache.cold_walk_waiters(), 0);
        assert!(self.cache.flights.lock().unwrap().active.is_empty());
    }
}

/// Count every walk (including retries), not the nested listings made by one root walk.
struct WalkFs<'a, F> {
    mem: MemFs,
    start: String,
    fixture: &'a Fixture,
    on_list: RefCell<Option<F>>,
}

impl<F: FnOnce() -> Result<(), FsError>> Fs for WalkFs<'_, F> {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        self.mem.stat(path)
    }

    fn read(&self, path: &str) -> Result<Contents, FsError> {
        if path == "/w/root.rs" {
            self.fixture.root_reads.fetch_add(1, Ordering::SeqCst);
        }
        self.mem.read(path)
    }

    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        if path == self.start {
            self.fixture.walks.fetch_add(1, Ordering::SeqCst);
            if let Some(hook) = self.on_list.take() {
                hook()?;
            }
        }
        self.mem.list(path)
    }

    fn write(&self, _: &str, _: &[u8], _: &str) -> Result<String, FsError> {
        unreachable!("search never writes")
    }

    fn delete(&self, _: &str, _: &str) -> Result<(), FsError> {
        unreachable!("search never deletes")
    }
}

/// A bounded rendezvous at the first list, released explicitly by the test.
fn pause() -> (
    mpsc::Receiver<()>,
    mpsc::Sender<()>,
    impl FnOnce() -> Result<(), FsError>,
) {
    let (entered, ready) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    (ready, release, move || {
        entered.send(()).unwrap();
        resume.recv_timeout(TIMEOUT).expect("walk not released");
        Ok(())
    })
}

fn root_first(shared_root: &str, prefix: Option<&str>) {
    let f = Fixture::new(shared_root);
    let (ready, release, pause) = pause();
    thread::scope(|s| {
        let leader = s.spawn(|| f.run(None, None, &|| false, pause).unwrap().text);
        ready.recv_timeout(TIMEOUT).unwrap();
        let waiter = s.spawn(|| f.ask(prefix));
        f.wait_for_waiter();
        release.send(()).unwrap();
        let all = leader.join().unwrap();
        let hits = waiter.join().unwrap();
        assert!(
            all.contains("root.rs") && all.contains("pkg/lib.rs"),
            "{all}"
        );
        if prefix.is_some() {
            assert!(
                hits.contains("pkg/lib.rs") && !hits.contains("root.rs"),
                "{hits}"
            );
        } else {
            assert_eq!(all, hits);
        }
    });
    f.assert_finished(1);
    if shared_root == ROOT {
        assert!(f.shared.read().unwrap().is_workspace_indexed());
        assert!(f.cache.roots().is_empty());
    } else {
        assert!(
            f.cache
                .workspace("s", None, ROOT)
                .unwrap()
                .read()
                .unwrap()
                .is_workspace_indexed()
        );
    }
}

#[test]
fn one_session_walk_answers_two_root_calls() {
    root_first("/elsewhere", None);
}

#[test]
fn one_shared_walk_answers_two_root_calls() {
    root_first(ROOT, None);
}

#[test]
fn scoped_call_joins_a_covering_root_without_listing_its_subtree() {
    for root in [ROOT, "/elsewhere"] {
        root_first(root, Some("pkg"));
    }
}

#[test]
fn scoped_call_does_not_join_another_sessions_shared_root_walk() {
    let f = Fixture::new(ROOT);
    let (ready, release, pause) = pause();
    thread::scope(|s| {
        let leader = s.spawn(|| f.run(None, None, &|| false, pause).unwrap());
        ready.recv_timeout(TIMEOUT).unwrap();
        let fs = WalkFs {
            mem: MemFs::new(&[("/w/src/needle.rs", "fn needle() {}\n")]),
            start: "/w/src".into(),
            fixture: &f,
            on_list: RefCell::new(Some(|| Ok(()))),
        };
        let hits = f
            .run_on("other", &fs, Some("src"), None, &|| false)
            .unwrap()
            .text;
        assert!(hits.contains("src/needle.rs"), "{hits}");
        let index = f.cache.workspace("other", None, ROOT).unwrap();
        assert!(index.read().unwrap().covers_indexed_prefix(Some("src")));
        release.send(()).unwrap();
        assert!(leader.join().unwrap().text.contains("root.rs"));
    });
    f.assert_finished(2);
}

#[test]
fn cancelling_a_waiter_does_not_cancel_or_wait_for_the_leader() {
    for (root, prefix) in [("/elsewhere", None), (ROOT, Some("pkg"))] {
        let f = Fixture::new(root);
        let (ready, release, pause) = pause();
        let cancel = AtomicBool::new(false);
        let (done, result) = mpsc::channel();
        thread::scope(|s| {
            let leader = s.spawn(|| f.run(None, None, &|| false, pause));
            ready.recv_timeout(TIMEOUT).unwrap();
            s.spawn(|| {
                let out = f.run(
                    prefix,
                    None,
                    &|| cancel.load(Ordering::SeqCst),
                    || unreachable!(),
                );
                done.send(out).unwrap();
            });
            f.wait_for_waiter();
            let start = Instant::now();
            cancel.store(true, Ordering::SeqCst);
            let out = result
                .recv_timeout(Duration::from_millis(500))
                .expect("waiter did not cancel");
            assert!(start.elapsed() < Duration::from_millis(500));
            assert_eq!(out, Err(Failure::Host(FsError::cancelled())));
            assert_eq!(f.cache.cold_walk_waiters(), 0);
            assert!(!leader.is_finished());
            release.send(()).unwrap();
            assert!(leader.join().unwrap().unwrap().text.contains("root.rs"));
        });
        assert!(f.ask(None).contains("root.rs"));
        f.assert_finished(1);
    }
}

#[derive(Clone, Copy)]
enum Stop {
    Panic,
    Cancel,
    Error,
}

fn interrupted_leader(stop: Stop) {
    let f = Fixture::new(ROOT);
    let (ready, release, pause) = pause();
    let cancel = AtomicBool::new(false);
    thread::scope(|s| {
        let leader = s.spawn(|| {
            catch_unwind(AssertUnwindSafe(|| {
                f.run(None, None, &|| cancel.load(Ordering::SeqCst), || {
                    pause()?;
                    match stop {
                        Stop::Panic => panic!("injected walk panic"),
                        Stop::Cancel => cancel.store(true, Ordering::SeqCst),
                        Stop::Error => return Err(FsError::internal("injected list error")),
                    }
                    Ok(())
                })
            }))
        });
        ready.recv_timeout(TIMEOUT).unwrap();
        let waiter = s.spawn(|| f.ask(None));
        f.wait_for_waiter();
        release.send(()).unwrap();
        let out = leader.join().unwrap();
        match stop {
            Stop::Panic => assert!(out.is_err()),
            Stop::Cancel => assert_eq!(out.unwrap(), Err(Failure::Host(FsError::cancelled()))),
            Stop::Error => assert!(out.unwrap().is_err()),
        }
        assert!(waiter.join().unwrap().contains("root.rs"));
    });
    assert!(f.shared.read().unwrap().is_workspace_indexed());
    f.assert_finished(2);
}

#[test]
fn waiter_takes_over_after_leader_panics() {
    interrupted_leader(Stop::Panic);
}

#[test]
fn waiter_takes_over_after_leader_cancels() {
    interrupted_leader(Stop::Cancel);
}

#[test]
fn waiter_takes_over_after_leader_error() {
    interrupted_leader(Stop::Error);
}

#[test]
fn panicking_waiter_does_not_leak_accounting_or_lose_the_leader() {
    let cache = CodeSearchCache::default();
    let ColdWalkFlight::Lead(guard) = cache.begin_cold_walk("s", None, ROOT, None) else {
        panic!()
    };
    let panic = catch_unwind(AssertUnwindSafe(|| {
        cache.begin_cold_walk_with_cancel(
            FlightTarget::Session("s".into()),
            None,
            ROOT,
            None,
            &|| panic!("cancel probe"),
        );
    }));
    assert!(panic.is_err());
    assert_eq!(cache.cold_walk_waiters(), 0);
    drop(guard);
    assert!(matches!(
        cache.begin_cold_walk("s", None, ROOT, None),
        ColdWalkFlight::Lead(_)
    ));
}

#[test]
fn policies_walk_concurrently_and_answer_only_their_own_hits() {
    for root in [ROOT, "/elsewhere"] {
        let f = Fixture::new(root);
        let listed = Barrier::new(2);
        let denied = ReadPolicy {
            read_denies: vec!["/w/secret".into()],
            ..Default::default()
        };
        let allowed = ReadPolicy::default();
        let run = |policy| {
            f.run(None, Some(policy), &|| false, || {
                listed.wait();
                Ok(())
            })
            .unwrap()
            .text
        };
        thread::scope(|s| {
            let restricted = s.spawn(|| run(&denied));
            let open = run(&allowed);
            let limited = restricted.join().unwrap();
            assert!(
                limited.contains("root.rs") && !limited.contains("secret/"),
                "{limited}"
            );
            assert!(open.contains("secret/private.rs"), "{open}");
        });
        f.assert_finished(2);
    }
}

/// Both walks have started before the first merge. The second may land across that merge without retrying.
fn subtree_first(first: &str, second: Option<&str>) {
    let f = Fixture::new("/elsewhere");
    let index = f.cache.workspace("s", None, ROOT).unwrap();
    let (started_a, finish_a, pause_a) = pause();
    let (started_b, finish_b, pause_b) = pause();
    thread::scope(|s| {
        let a = s.spawn(|| f.run(Some(first), None, &|| false, pause_a).unwrap());
        started_a.recv_timeout(TIMEOUT).unwrap();
        let b = s.spawn(|| f.run(second, None, &|| false, pause_b).unwrap());
        started_b.recv_timeout(TIMEOUT).unwrap();
        finish_a.send(()).unwrap();
        assert!(a.join().unwrap().text.contains(&format!("{first}/")));
        {
            let index = index.read().unwrap();
            assert!(index.covers_indexed_prefix(Some(first)));
            assert!(!index.covers_indexed_prefix(second));
            assert!(index.generation() > 0);
            assert_eq!(index.mutation_generation(), 0);
        }
        finish_b.send(()).unwrap();
        let hits = b.join().unwrap().text;
        assert!(
            hits.contains(if second.is_some() {
                "b/b.rs"
            } else {
                "root.rs"
            }),
            "{hits}"
        );
    });
    f.assert_finished(2);
    let index = index.read().unwrap();
    assert!(index.covers_indexed_prefix(Some(first)));
    assert!(index.covers_indexed_prefix(second));
    assert_eq!(index.is_workspace_indexed(), second.is_none());
    assert_eq!(
        f.root_reads.load(Ordering::SeqCst),
        usize::from(second.is_none())
    );
}

#[test]
fn kernel_subtree_merge_does_not_restart_the_root_walk() {
    subtree_first("kernel", None);
}

#[test]
fn sibling_subtree_merge_does_not_restart_a_disjoint_walk() {
    subtree_first("a", Some("b"));
}

#[test]
fn new_root_ignore_prevents_a_stale_root_walk_from_restoring_dropped_files() {
    let f = Fixture::new("/elsewhere");
    let fs = MemFs::new(&[
        ("/w/a/visible.rs", "fn needle() {}\n"),
        ("/w/b/b.rs", "fn needle() {}\n"),
    ]);
    let ask = |prefix| {
        f.run_on("s", &fs, Some(prefix), None, &|| false)
            .unwrap()
            .text
    };
    assert!(ask("a").contains("a/visible.rs"));
    let index = f.cache.workspace("s", None, ROOT).unwrap();
    let (mut stale, before) = {
        let index = index.read().unwrap();
        assert!(index.has_file("a/visible.rs"));
        (index.fresh_for_cold_walk(), index.mutation_generation())
    };
    stale.index_workspace(&fs, None).unwrap();
    assert!(stale.has_file("a/visible.rs"));

    fs.write("/w/.gitignore", b"a/visible.rs\n", "").unwrap();
    assert!(ask("b").contains("b/b.rs"));
    let mut index = index.write().unwrap();
    assert!(!index.has_file("a/visible.rs"));
    assert_eq!(index.mutation_generation(), before + 1);
    assert!(!index.install_cold_workspace_at_mutation(stale, before));
    assert!(!index.has_file("a/visible.rs"));
}

#[test]
fn disappearing_root_ignore_invalidates_concurrent_walks() {
    let mut index = WorkspaceCodeSearch::new(ROOT).unwrap();
    let fs = MemFs::new(&[
        ("/w/.gitignore", "hidden.rs\n"),
        ("/w/a/a.rs", "fn needle() {}"),
    ]);
    let mut first = index.fresh_for_cold_walk();
    first.index_subtree(&fs, None, "/w/a").unwrap();
    assert!(index.merge_cold_subtree_at_mutation(first, "a", 0));
    let before = index.mutation_generation();
    let mut stale = index.fresh_for_cold_walk();
    stale.index_workspace(&fs, None).unwrap();
    let mut second = index.fresh_for_cold_walk();
    second
        .index_subtree(&MemFs::new(FILES), None, "/w/b")
        .unwrap();
    assert!(index.merge_cold_subtree_at_mutation(second, "b", before));
    assert!(!index.covers_indexed_prefix(Some("a")));
    assert!(!index.install_cold_workspace_at_mutation(stale, before));
}
