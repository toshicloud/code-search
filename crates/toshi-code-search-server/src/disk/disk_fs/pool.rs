//! Lazily scaled worker pool for `DiskFs` batch I/O with idle retirement and per-thread cleanup hooks.

use std::cell::Cell;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, mpsc};
use std::time::Duration;

use super::PoolPriority;

/// Idle duration after which excess worker threads above `core_threads` flush caches and exit.
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(12);

/// Core foreground workers kept warm permanently before lazy burst scaling up to [`fg_pool_threads`].
const FG_CORE_THREADS: usize = 2;

/// Core background workers kept warm permanently before lazy burst scaling up to [`bg_pool_threads`].
const BG_CORE_THREADS: usize = 1;

thread_local! {
    pub(super) static IN_BATCH: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn fg_pool_threads() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(4, 16)
}

pub(super) fn bg_pool_threads() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .div_ceil(4)
        .clamp(2, 4)
}

struct BatchTask {
    run: &'static (dyn Fn() + Sync),
    done: mpsc::Sender<Infallible>,
}

struct PoolState {
    tasks: VecDeque<BatchTask>,
    live_workers: usize,
    busy_workers: usize,
    next_worker_id: usize,
    stopping: bool,
}

struct PoolInner {
    name_prefix: String,
    core_threads: usize,
    max_threads: usize,
    idle_timeout: Duration,
    state: Mutex<PoolState>,
    ready: Condvar,
}

pub(super) struct BatchPool {
    inner: Arc<PoolInner>,
}

/// No messages are ever sent: disconnection means every thread has released its borrow.
struct JoinBatch(mpsc::Receiver<Infallible>);

impl Drop for JoinBatch {
    fn drop(&mut self) {
        let _ = self.0.recv();
    }
}

impl PoolInner {
    fn spawn_worker(self: &Arc<Self>, worker_id: usize) -> std::io::Result<()> {
        let inner = Arc::clone(self);
        std::thread::Builder::new()
            .name(format!("{}-{worker_id}", self.name_prefix))
            .spawn(move || {
                IN_BATCH.set(true);
                let mut did_work = false;
                let mut pending_done: Option<mpsc::Sender<Infallible>> = None;
                loop {
                    let task = {
                        let mut state = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                        if did_work {
                            state.busy_workers = state.busy_workers.saturating_sub(1);
                        }
                        // Signal batch completion only after busy_workers reflects idle so an
                        // immediate subsequent burst never over-counts a just-finished worker.
                        drop(pending_done.take());
                        loop {
                            if !state.tasks.is_empty() || state.stopping {
                                break;
                            }
                            if did_work {
                                // Transitioning busy -> idle: flush thread-local parsers and host tcache
                                // outside the pool mutex so callers are never stalled.
                                did_work = false;
                                drop(state);
                                toshi_code_search::engine::ast::clear_thread_parsers();
                                super::pinned::clear_scan_read_scratch();
                                crate::workspace::pack::code_search::clear_lazy_scan_scratch();
                                crate::notify_worker_thread_idle();
                                state = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                                continue;
                            }
                            if state.live_workers > inner.core_threads {
                                let (guard, timeout) = inner
                                    .ready
                                    .wait_timeout(state, inner.idle_timeout)
                                    .unwrap_or_else(PoisonError::into_inner);
                                state = guard;
                                if timeout.timed_out()
                                    && state.tasks.is_empty()
                                    && state.live_workers > inner.core_threads
                                {
                                    state.live_workers -= 1;
                                    drop(state);
                                    toshi_code_search::engine::ast::clear_thread_parsers();
                                    super::pinned::clear_scan_read_scratch();
                                    crate::workspace::pack::code_search::clear_lazy_scan_scratch();
                                    crate::notify_worker_thread_idle();
                                    return;
                                }
                            } else {
                                state = inner
                                    .ready
                                    .wait(state)
                                    .unwrap_or_else(PoisonError::into_inner);
                            }
                        }
                        if let Some(task) = state.tasks.pop_front() {
                            state.busy_workers += 1;
                            Some(task)
                        } else {
                            state.live_workers -= 1;
                            None
                        }
                    };
                    let Some(task) = task else {
                        break;
                    };
                    (task.run)();
                    pending_done = Some(task.done);
                    did_work = true;
                }
                if did_work {
                    toshi_code_search::engine::ast::clear_thread_parsers();
                    super::pinned::clear_scan_read_scratch();
                    crate::workspace::pack::code_search::clear_lazy_scan_scratch();
                }
                crate::notify_worker_thread_idle();
            })
            .map(|_| ())
    }
}

impl BatchPool {
    pub(super) fn new(name_prefix: &str, core_threads: usize, max_threads: usize) -> Self {
        Self::with_idle_timeout(name_prefix, core_threads, max_threads, WORKER_IDLE_TIMEOUT)
    }

    fn with_idle_timeout(
        name_prefix: &str,
        core_threads: usize,
        max_threads: usize,
        idle_timeout: Duration,
    ) -> Self {
        let max_threads = max_threads.max(1);
        let core_threads = core_threads.clamp(1, max_threads);
        let inner = Arc::new(PoolInner {
            name_prefix: name_prefix.to_owned(),
            core_threads,
            max_threads,
            idle_timeout,
            state: Mutex::new(PoolState {
                tasks: VecDeque::new(),
                live_workers: 0,
                busy_workers: 0,
                next_worker_id: 0,
                stopping: false,
            }),
            ready: Condvar::new(),
        });
        for idx in 0..core_threads {
            {
                let mut state = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.live_workers += 1;
                state.next_worker_id = idx + 1;
            }
            if let Err(err) = inner.spawn_worker(idx) {
                let mut state = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.live_workers -= 1;
                if state.live_workers == 0 {
                    panic!("spawn batch pool worker: {err}");
                }
            }
        }
        Self { inner }
    }

    pub(super) fn max_threads(&self) -> usize {
        self.inner.max_threads
    }

    #[cfg(test)]
    fn live_workers(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .live_workers
    }

    pub(super) fn run(&self, count: usize, run: &(dyn Fn() + Sync)) {
        if count == 0 {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        let join = JoinBatch(receiver);
        // Move the original sender after the guard so unwinding drops it before joining.
        let done = sender;
        // SAFETY: the queue holds a borrow only until each task finishes. Even on a partial
        // enqueue or unwind, join waits for every task's sender to drop before run can return.
        let run =
            unsafe { std::mem::transmute::<&(dyn Fn() + Sync), &'static (dyn Fn() + Sync)>(run) };
        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for _ in 0..count {
                state.tasks.push_back(BatchTask {
                    run,
                    done: done.clone(),
                });
            }
            // Immediately burst-spawn all missing workers up to target before releasing
            // the mutex and waking waiters so cold batches start at full parallelism.
            let target = state
                .busy_workers
                .saturating_add(state.tasks.len())
                .min(self.inner.max_threads);
            let spawn_count = target.saturating_sub(state.live_workers);
            for _ in 0..spawn_count {
                let id = state.next_worker_id;
                state.next_worker_id = state.next_worker_id.wrapping_add(1);
                state.live_workers += 1;
                if let Err(err) = self.inner.spawn_worker(id) {
                    state.live_workers -= 1;
                    if state.live_workers == 0 {
                        panic!("spawn burst batch pool worker: {err}");
                    }
                }
            }
            self.inner.ready.notify_all();
        }
        drop(done);
        drop(join);
    }
}

impl Drop for BatchPool {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.stopping = true;
        self.inner.ready.notify_all();
    }
}

pub(super) fn pool_for(priority: PoolPriority) -> &'static BatchPool {
    static FG_POOL: OnceLock<BatchPool> = OnceLock::new();
    static BG_POOL: OnceLock<BatchPool> = OnceLock::new();
    match priority {
        PoolPriority::Foreground => FG_POOL.get_or_init(|| {
            let max = fg_pool_threads();
            BatchPool::new("disk-fs-fg", FG_CORE_THREADS.min(max), max)
        }),
        PoolPriority::Background => BG_POOL.get_or_init(|| {
            let max = bg_pool_threads();
            BatchPool::new("disk-fs-bg", BG_CORE_THREADS.min(max), max)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn lazy_pool_scales_under_burst_retires_excess_and_calls_idle_hook() {
        let _guard = crate::THREAD_IDLE_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        static IDLE_CALLS: AtomicUsize = AtomicUsize::new(0);
        IDLE_CALLS.store(0, Ordering::Relaxed);
        crate::set_thread_idle_hook(|| {
            IDLE_CALLS.fetch_add(1, Ordering::Relaxed);
        });

        let pool = BatchPool::with_idle_timeout("test-lazy", 2, 6, Duration::from_millis(40));
        assert_eq!(pool.live_workers(), 2);

        // Small batch stays within core workers.
        let small = AtomicUsize::new(0);
        pool.run(2, &|| {
            small.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(small.load(Ordering::Relaxed), 2);
        assert_eq!(pool.live_workers(), 2);

        // Burst of 5 concurrent tasks scales live workers up to 5.
        let barrier = Arc::new(Barrier::new(5));
        pool.run(5, &|| {
            barrier.wait();
        });
        assert_eq!(pool.live_workers(), 5);

        // After idle timeout, the 3 excess workers retire back down to core=2.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while pool.live_workers() > 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(pool.live_workers(), 2);
        assert!(IDLE_CALLS.load(Ordering::Relaxed) >= 3);
        *crate::THREAD_IDLE_HOOK.write().unwrap() = None;
    }

    #[test]
    fn burst_scales_immediately_to_max_threads_and_retires_to_lower_cores() {
        assert_eq!(FG_CORE_THREADS, 2);
        assert_eq!(BG_CORE_THREADS, 1);

        let pool = BatchPool::with_idle_timeout("test-burst", 1, 6, Duration::from_millis(40));
        assert_eq!(pool.live_workers(), 1);

        // Submitting more chunks than max_threads spawns all missing workers in one burst
        // and runs max_threads tasks concurrently without waiting for lazy catch-up.
        let barrier = Arc::new(Barrier::new(6));
        let done = AtomicUsize::new(0);
        pool.run(8, &|| {
            if done.fetch_add(1, Ordering::Relaxed) < 6 {
                barrier.wait();
            }
        });
        assert_eq!(done.load(Ordering::Relaxed), 8);
        assert_eq!(pool.live_workers(), 6);

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while pool.live_workers() > 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(pool.live_workers(), 1);
    }
}