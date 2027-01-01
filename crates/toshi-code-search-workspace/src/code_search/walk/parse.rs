//! Batched parse preparation for [`super::WorkspaceCodeSearch`] walks: the parse-thread pool and per-file
//! preparation helpers extracted from `walk.rs`.

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use super::super::denied_cache::{PreparedWalkFile, prepare_walk_file_with_sha256_mode};
use super::super::engine::ast::last_parse_timed_out;
use crate::parse_cache::ParseBlobStore;

/// The most threads that parse the batches of reads of one walk.
pub(super) const MAX_PARSE_THREADS: usize = 8;

/// Effective parse-thread cap for a host with `cpus` logical cores: at most [`MAX_PARSE_THREADS`], scaled to half
/// the host's parallelism (minimum 1) to cap simultaneous Tree-sitter parser heap during cold walks.
pub(super) fn parse_thread_cap_for(cpus: usize) -> usize {
    MAX_PARSE_THREADS.min((cpus / 2).max(1))
}

pub(super) fn parse_thread_cap() -> usize {
    thread::available_parallelism()
        .map(|cpus| parse_thread_cap_for(cpus.get()))
        .unwrap_or(MAX_PARSE_THREADS)
}

/// A readable file's UTF-8 text and optional validated precomputed SHA-256 bytes.
pub(super) type ReadableFile = (String, Option<[u8; 32]>);
/// One queued file for batched parsing: its relative path, text, and optional precomputed SHA-256 bytes.
pub(super) type ParseInput = (String, Arc<str>, Option<[u8; 32]>);
/// A file for the pool to prepare: its place in the batch, its relative path, its text, and optional SHA-256 bytes.
pub(super) type ParseItem = (usize, String, Arc<str>, Option<[u8; 32]>);
/// A [`ParseItem`]'s place and its prepared file, none after a panic.
pub(super) type Answer = (usize, Option<PreparedWalkFile>);

/// Prepare `item`, raising `timed_out` where its parse ran past its time limit.
pub(super) fn prepare_item(
    store: Option<&Arc<dyn ParseBlobStore>>,
    max_file_bytes: usize,
    drop_content: bool,
    item: ParseItem,
    timed_out: &AtomicBool,
) -> Answer {
    let prepared =
        prepare_walk_file_with_sha256_mode(store, max_file_bytes, item.1, item.2, item.3, drop_content);
    // The flag is this thread's, set by the parse this file made; a parse taken from the store sets none.
    if prepared.doc.is_some() && !prepared.cache_hit && last_parse_timed_out() {
        timed_out.store(true, Ordering::Relaxed);
    }
    (item.0, Some(prepared))
}

/// The threads that parse every batch of one walk, joined on drop; their thread-local parsers go as they end.
pub(super) struct ParsePool {
    items: Option<Sender<ParseItem>>,
    pub(super) queue: Arc<Mutex<Receiver<ParseItem>>>,
    answers: (Sender<Answer>, Receiver<Answer>),
    store: Option<Arc<dyn ParseBlobStore>>,
    max_file_bytes: usize,
    drop_content: bool,
    /// Raised by any thread whose parse ran past its time limit.
    timed_out: Arc<AtomicBool>,
    pub(super) threads: Vec<JoinHandle<()>>,
}

impl ParsePool {
    pub(super) fn new(
        store: Option<Arc<dyn ParseBlobStore>>,
        max_file_bytes: usize,
        drop_content: bool,
    ) -> Self {
        let (items, queue) = mpsc::channel();
        Self {
            items: Some(items),
            queue: Arc::new(Mutex::new(queue)),
            answers: mpsc::channel(),
            store,
            max_file_bytes,
            drop_content,
            timed_out: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
        }
    }

    /// Start threads until there are `want` of them; a thread that can't be started leaves the pool smaller.
    fn grow(&mut self, want: usize) {
        while self.threads.len() < want {
            let (queue, answers) = (Arc::clone(&self.queue), self.answers.0.clone());
            let (store, max_file_bytes, drop_content) =
                (self.store.clone(), self.max_file_bytes, self.drop_content);
            let timed_out = Arc::clone(&self.timed_out);
            let spawned = thread::Builder::new()
                .name("code-search-parse".to_owned())
                .spawn(move || {
                    loop {
                        // The guard ends with this statement: only the wait holds the lock, never the parse.
                        let received = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
                        let Ok(item) = received else { break }; // a closed queue ends the thread
                        let at = item.0;
                        let answer = catch_unwind(AssertUnwindSafe(|| {
                            prepare_item(store.as_ref(), max_file_bytes, drop_content, item, &timed_out)
                        }));
                        let _ = answers.send(answer.unwrap_or((at, None)));
                    }
                });
            let Ok(handle) = spawned else { break };
            self.threads.push(handle);
        }
    }

    /// Prepare `work` on the pool's threads, or here where none could be started, and answer once all are done.
    pub(super) fn run(&mut self, work: Vec<ParseItem>) -> Vec<Answer> {
        self.grow(work.len().min(parse_thread_cap()));
        let Some(items) = self.items.as_ref().filter(|_| !self.threads.is_empty()) else {
            return work
                .into_iter()
                .map(|item| {
                    prepare_item(
                        self.store.as_ref(),
                        self.max_file_bytes,
                        self.drop_content,
                        item,
                        &self.timed_out,
                    )
                })
                .collect();
        };
        let sent = work
            .into_iter()
            .map(|item| items.send(item).is_ok())
            .filter(|&sent| sent)
            .count();
        (0..sent)
            .filter_map(|_| self.answers.1.recv().ok())
            .collect()
    }
}

impl Drop for ParsePool {
    fn drop(&mut self) {
        self.items = None;
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Prepare each `(relative path, text)` of `files`, answering in their order, on the walk's [`ParsePool`], made
/// here when a batch has several files to parse. A file whose text an earlier one holds is prepared after the
/// others, so it finds that parse stored, and the cache hits and misses never depend on which thread ran first.
pub(super) fn prepare_all(
    pool: &mut Option<ParsePool>,
    store: Option<&Arc<dyn ParseBlobStore>>,
    max_file_bytes: usize,
    drop_content: bool,
    files: &[ParseInput],
    parse_timed_out: &mut bool,
) -> Result<Vec<PreparedWalkFile>, String> {
    let timed_out = AtomicBool::new(false);
    let mut texts = HashSet::new();
    let (firsts, repeats): (Vec<_>, Vec<_>) = files
        .iter()
        .enumerate()
        .map(|(at, (rel, text, sha))| (at, rel.clone(), Arc::clone(text), *sha))
        .partition(|(_, _, text, _)| texts.insert(Arc::clone(text)));
    let mut slots: Vec<Option<PreparedWalkFile>> = files.iter().map(|_| None).collect();
    let answers = if firsts.len() > 1 {
        pool.get_or_insert_with(|| ParsePool::new(store.cloned(), max_file_bytes, drop_content))
            .run(firsts)
    } else {
        firsts
            .into_iter()
            .map(|item| prepare_item(store, max_file_bytes, drop_content, item, &timed_out))
            .collect()
    };
    let repeated: Vec<Answer> = repeats
        .into_iter()
        .map(|item| prepare_item(store, max_file_bytes, drop_content, item, &timed_out))
        .collect();
    *parse_timed_out |= timed_out.load(Ordering::Relaxed)
        || pool
            .as_ref()
            .is_some_and(|pool| pool.timed_out.load(Ordering::Relaxed));
    for (at, prepared) in answers.into_iter().chain(repeated) {
        if let Some(slot) = slots.get_mut(at) {
            *slot = prepared;
        }
    }
    slots
        .into_iter()
        .map(|prepared| prepared.ok_or_else(|| "a batched parse gave no answer".to_owned()))
        .collect()
}
