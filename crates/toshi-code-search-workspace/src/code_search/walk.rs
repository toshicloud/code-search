//! Workspace walking for [`WorkspaceCodeSearch`]: indexing the workspace or a subtree and reading the root
//! `.gitignore`. A walk goes breadth first and batches its listings, stats and reads across folders, parses each batch
//! of reads on several threads, and indexes the files on its own thread in the order they were listed.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::FsError;
use crate::ReadPolicy;

use super::denied_cache::prepare_walk_file_with_sha256;
use super::engine::ast::clear_thread_parsers;
use super::engine::{CodeSearchConfig, CodeSearchIndex, is_denied_secret_path};
use super::walk_ignore::{
    load_nested_gitignore, load_nested_ignore, load_root_git_exclude, load_root_ignore,
};
use super::walk_reopen::{ReopenPlan, SHARD_MIN_FILES, hex32};
use super::{WorkspaceCodeSearch, check_target_contained};
use crate::pack::fs::{Contents, Fs, Stat, is_denied, is_not_found};
use crate::pack::{path, sandbox_fs};
use crate::parse_cache::is_valid_hex64;

/// How many folders deep a walk goes below the root, so that a loop of links a backend doesn't report ends.
pub(super) const MAX_DEPTH: usize = 64;
/// How many files, of any folders, are read in one batch.
pub(super) const READ_CHUNK: usize = 32;
/// How many folders are listed in one batch.
const LIST_BATCH: usize = 32;
/// How many entries are stated in one batch.
const STAT_CHUNK: usize = 64;
mod discover;
mod parse;
use parse::{ParseInput, ParsePool, ReadableFile, prepare_all};

pub(super) const GITIGNORE: &str = ".gitignore";
pub(super) const IGNORE: &str = ".ignore";
pub(super) const GIT_DIR: &str = ".git";

/// Error message returned when a walk stops cooperatively because its caller was cancelled.
pub const WALK_CANCELLED: &str = "walk cancelled";

/// Whether `error` indicates a walk stopped cooperatively due to cancellation.
pub fn is_walk_cancelled(error: &str) -> bool {
    error == WALK_CANCELLED
}

/// Folders of dependencies, build output and tool caches that no walk descends into, whatever the `.gitignore` says.
/// An explicit [`WorkspaceCodeSearch::index_subtree`] of one still walks it, since only its children are asked.
const JUNK_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".cache",
    ".cargo",
    ".rustup",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".tox",
    ".gradle",
    "bazel-out",
    "bazel-bin",
    ".bazel",
    "dist",
    "build",
    "coverage",
];

/// Whether the root-relative folder `rel` is named as one of [`JUNK_DIRS`].
pub(crate) fn is_junk_dir(rel: &str) -> bool {
    rel.rsplit('/')
        .next()
        .is_some_and(|name| JUNK_DIRS.contains(&name))
}

/// Whether root-relative `rel` has an extension that is always binary, so a walk skips it before reading it.
pub(crate) fn is_obvious_binary_ext(rel: &str) -> bool {
    let Some(ext) = rel
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext)
    else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "binpb"
            | "wasm"
            | "woff2"
            | "woff"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "ico"
            | "pdf"
            | "zip"
            | "gz"
            | "tar"
            | "so"
            | "dylib"
            | "dll"
            | "exe"
            | "o"
            | "a"
    )
}

/// What one [`WorkspaceCodeSearch::index_workspace`] did. A skipped folder counts once, whatever it holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexStats {
    /// Files now in the index.
    pub indexed: usize,
    /// Entries left out as `.git` or by the `.gitignore` rules.
    pub skipped_ignored: usize,
    /// Files left out for holding a NUL byte.
    pub skipped_binary: usize,
    /// Files left out for their size.
    pub skipped_oversized: usize,
    /// Entries the sandbox policy or the Gate keeps from being read.
    pub skipped_denied: usize,
    /// Entries whose reported path or target is not the place they were listed at.
    pub skipped_escaped: usize,
    /// Entries gone between the listing and the read, or deeper than a walk goes.
    pub skipped_other: usize,
    /// Parses taken from the [`crate::parse_cache::ParseBlobStore`] by content instead of being made.
    pub cache_hits: usize,
    /// Parses made because the [`crate::parse_cache::ParseBlobStore`] held none for the content, and stored there unless they ran past
    /// their time limit.
    pub cache_misses: usize,
    /// The walk stopped at the file or byte limit ([`WorkspaceCodeSearch::with_index_limits`]) with work left, so the
    /// index holds only part of what it was asked to walk.
    pub capped: bool,
}

/// State shared across the steps of one walk of [`WorkspaceCodeSearch::index_from`].
struct WalkState<'a> {
    fs: &'a dyn Fs,
    policy: Option<&'a ReadPolicy>,
    /// The folders still to list, each with its depth below the root, nearest the start first.
    folders: VecDeque<(String, usize)>,
    /// The files still to read, as `(relative, absolute)` paths in the order they were listed.
    files: Vec<(String, String)>,
    /// The bytes of text the walk has indexed so far.
    indexed_bytes: usize,
    stats: IndexStats,
    /// The threads that parse the walk's batches, joined with their parsers when the walk ends.
    parse_pool: Option<ParsePool>,
    /// A parse ran past its time limit, so some file's symbols are missing and that parse is not cached.
    parse_timed_out: bool,
    /// Candidate shard partial-reopen accumulator while stat digests are available; `None` streams reads directly.
    reopen: Option<ReopenPlan>,
    /// Cooperative cancellation predicate checked between walk waves.
    is_cancelled: &'a dyn Fn() -> bool,
}

impl WalkState<'_> {
    fn check_cancelled(&self) -> Result<(), String> {
        if (self.is_cancelled)() {
            Err(WALK_CANCELLED.to_owned())
        } else {
            Ok(())
        }
    }
}

impl Drop for WalkState<'_> {
    /// However the walk ends, the pool drops after this and joins its threads; the parsers here go now.
    fn drop(&mut self) {
        clear_thread_parsers();
    }
}

/// A listed entry that passed every check made before its stat.
struct Candidate {
    rel: String,
    at: String,
    listed_dir: bool,
    /// The depth of the folder that lists it.
    depth: usize,
}

impl WorkspaceCodeSearch {
    /// Index the workspace afresh: whatever was indexed before is dropped first. The root `.gitignore`, where
    /// there is one, replaces the ignore rules; where it can't be read, nothing is indexed.
    ///
    /// A folder `policy` keeps from being read is not walked, so a read exception below it is left out too. The
    /// policy is asked before each listing, stat and read, so a refused path is never reached at all; a root it
    /// refuses indexes nothing.
    pub fn index_workspace(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
    ) -> Result<IndexStats, String> {
        self.index_workspace_with_cancel(fs, policy, &|| false)
    }

    /// [`Self::index_workspace`] with a cooperative cancellation check polled between walk waves.
    pub fn index_workspace_with_cancel(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<IndexStats, String> {
        let root = self.workspace_root.clone();
        self.partition = sandbox_fs::policy_partition(policy);
        let (stats, _) = self.index_from(fs, policy, &root, true, is_cancelled)?;
        // A capped walk still counts as the workspace's index, so a search answers from the bounded index; only a
        // whole one is saved as a manifest.
        self.workspace_indexed = true;
        if !stats.capped {
            self.save_manifest();
            // A timed-out parse leaves one file's symbols out, but does not stop the walk sealing its base shard.
            let has_lineage = self
                .shard_store
                .as_ref()
                .and_then(|s| self.lineage_id(s.as_ref()))
                .is_some();
            // A successful seal drops the live index; compact only a retained index.
            if self.index.len() >= SHARD_MIN_FILES && self.index.needs_reseal(has_lineage) {
                self.seal_base_shard();
            }
            if !self.index.is_sealed() {
                self.index.shrink_to_fit();
            }
        }
        Ok(stats)
    }

    /// Index `target` alone, a folder or a file at or below the root, afresh: whatever was indexed before is dropped
    /// first. The root `.gitignore` is read as [`WorkspaceCodeSearch::index_workspace`] reads it and its rules held
    /// to paths relative to the root, but no other folder outside `target` is listed or read. A `target` the rules
    /// ignore, or one that leads elsewhere, indexes nothing; a file is indexed alone. Paths in hits stay relative to
    /// the root, and the index is not counted as a full walk ([`WorkspaceCodeSearch::is_workspace_indexed`]).
    pub fn index_subtree(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        target: &str,
    ) -> Result<IndexStats, String> {
        self.index_subtree_with_cancel(fs, policy, target, &|| false)
    }

    /// Walk the full workspace or just the requested subtree, without joining a prewarm.
    pub fn walk_cold(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        subtree: Option<&str>,
        cancel: &dyn Fn() -> bool,
    ) -> Result<IndexStats, String> {
        match subtree {
            Some(target) => self.index_subtree_with_cancel(fs, policy, target, cancel),
            None => self.index_workspace_with_cancel(fs, policy, cancel),
        }
    }

    /// [`Self::index_subtree`] with a cooperative cancellation check polled between walk waves.
    pub fn index_subtree_with_cancel(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        target: &str,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<IndexStats, String> {
        let target = path::resolve(target, Some(&self.workspace_root))?;
        if target != self.workspace_root {
            check_target_contained(&self.workspace_root, &target)?;
        }
        self.index_from(fs, policy, &target, false, is_cancelled)
            .map(|(stats, _)| stats)
    }

    fn reset_empty(&mut self) {
        self.index = empty_index(self.max_file_bytes);
        self.escaped.clear();
        self.gitignore.clear_nested();
        self.workspace_indexed = false;
        self.last_walk_capped = false;
        self.last_manifest = None;
        self.bump();
    }

    /// Drop what is indexed, read the root `.gitignore`, and walk `start`, the root or a folded path below it. Also
    /// whether any parse of the walk ran past its time limit. With `reopen`, a walk whose every file matches the
    /// saved manifest reopens the shard kept for them instead of reading them; every listing and stat is still made.
    fn index_from(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        start: &str,
        reopen: bool,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<(IndexStats, bool), String> {
        self.reset_empty();
        if reopen
            && let Some(store) = self.shard_store.as_ref()
            && store.content_backing().is_some()
        {
            self.index
                .set_external_content_store(store.as_ref(), &self.workspace_root);
        }
        if is_cancelled() {
            return Err(WALK_CANCELLED.to_owned());
        }
        sandbox_fs::check_read(policy, start).map_err(|error| error.to_string())?;
        let rules = self.read_gitignore(fs, policy);
        self.gitignore_unreadable = rules.is_err();
        rules?;

        let mut stats = IndexStats::default();
        let mut depth = 0;
        if start != self.workspace_root {
            let rel = self.relative(start)?;
            depth = rel.split('/').count();
            // Asked of the start alone: a folder that holds it was never listed, so its ignore rules and links are
            // asked here as a walk from the root would have asked them on the way down.
            let stat = fs.stat(start).map_err(fs_error)?;
            if let Some(stat) = stat {
                if path::absolute(&stat.path).ok().as_deref() != Some(start) {
                    stats.skipped_escaped += 1;
                    self.escaped.insert(rel);
                    return Ok((stats, false));
                }
                if self.ignored(&rel, stat.dir) {
                    stats.skipped_ignored += 1;
                    return Ok((stats, false));
                }
                if !stat.dir {
                    if is_denied_secret_path(&rel) {
                        stats.skipped_denied += 1;
                        return Ok((stats, false));
                    }
                    if stat.size > self.max_file_bytes as u64 {
                        stats.skipped_oversized += 1;
                    } else if self.max_indexed_files == 0
                        || stat.size > self.max_indexed_bytes as u64
                    {
                        stats.capped = true;
                    } else {
                        if is_cancelled() {
                            return Err(WALK_CANCELLED.to_owned());
                        }
                        let read = fs.read(start);
                        self.take_read(&rel, read, &mut stats)?;
                        if is_cancelled() {
                            self.reset_empty();
                            return Err(WALK_CANCELLED.to_owned());
                        }
                    }
                    stats.indexed = self.index.len();
                    self.last_walk_capped = stats.capped;
                    return Ok((stats, false));
                }
            }
        }
        let mut walk = WalkState {
            fs,
            policy,
            folders: VecDeque::from([(start.to_owned(), depth)]),
            files: Vec::new(),
            indexed_bytes: 0,
            stats,
            parse_pool: None,
            parse_timed_out: false,
            reopen: if reopen {
                self.start_reopen_plan()
            } else {
                None
            },
            is_cancelled,
        };
        let outcome: Result<(), String> = (|| {
            while !walk.folders.is_empty() && !walk.stats.capped {
                walk.check_cancelled()?;
                let candidates = self.list_wave(&mut walk, start)?;
                self.stat_wave(&mut walk, candidates)?;
            }
            walk.check_cancelled()?;
            if let Some(plan) = walk.reopen.take().filter(|_| !walk.stats.capped)
                && let Some(base_bytes) = self.apply_nearest_shard(plan, &mut walk.files)
            {
                walk.indexed_bytes = walk.indexed_bytes.saturating_add(base_bytes);
            }
            // Files queued within the limits before the walk stopped (or delta files after partial reopen) are read.
            self.flush_files(&mut walk, true)?;
            walk.check_cancelled()
        })();
        if let Err(error) = outcome {
            if is_walk_cancelled(&error) {
                self.reset_empty();
            }
            return Err(error);
        }
        let parse_timed_out = walk.parse_timed_out;
        let mut stats = walk.stats;
        stats.indexed = self.index.len();
        self.last_walk_capped = stats.capped;
        Ok((stats, parse_timed_out))
    }

    fn read_gitignore(&mut self, fs: &dyn Fs, policy: Option<&ReadPolicy>) -> Result<(), String> {
        // Asked before the stat: a refused file is never reached.
        let at = self.validate_path(GITIGNORE, policy)?;
        let Some(stat) = fs.stat(&at).map_err(fs_error)? else {
            if self.gitignore_from_file {
                self.gitignore.clear_root();
                self.gitignore_from_file = false;
            }
            return Ok(());
        };
        if stat.dir {
            return Ok(());
        }
        if path::absolute(&stat.path)? != at {
            return Err(format!("{at}: a link that leads elsewhere"));
        }
        if stat.size > self.max_file_bytes as u64 {
            return Err(format!("{at}: larger than {} bytes", self.max_file_bytes));
        }
        let contents = fs.read(&at).map_err(fs_error)?;
        self.load_gitignore(&String::from_utf8_lossy(&contents.bytes))?;
        self.gitignore_from_file = true;
        Ok(())
    }

    /// List the next folders of the queue, at most [`LIST_BATCH`] the policy lets be read, in one batch, and answer
    /// their entries that pass every check made before a stat, in the folders' order and then by path.
    fn list_wave(
        &mut self,
        walk: &mut WalkState<'_>,
        start: &str,
    ) -> Result<Vec<Candidate>, String> {
        walk.check_cancelled()?;
        let mut wave = Vec::new();
        while wave.len() < LIST_BATCH
            && let Some((folder, depth)) = walk.folders.pop_front()
        {
            if sandbox_fs::check_read(walk.policy, &folder).is_err() {
                walk.stats.skipped_denied += 1;
            } else {
                wave.push((folder, depth));
            }
        }
        if wave.is_empty() {
            return Ok(Vec::new());
        }
        let paths: Vec<&str> = wave.iter().map(|(folder, _)| folder.as_str()).collect();
        let listings = answered(walk.fs.list_batch(&paths), paths.len())?;
        let mut candidates = Vec::new();
        for ((folder, depth), listing) in wave.iter().zip(listings) {
            let mut entries = match listing {
                Ok(entries) => entries,
                Err(error) if folder != start => {
                    skip(&mut walk.stats, error)?;
                    continue;
                }
                Err(error) => return Err(fs_error(error)),
            };
            entries.sort_by(|a, b| a.path.cmp(&b.path));
            // Load scoped ignore files before filtering this folder's siblings.
            let named = |name: &str, is_dir: bool| {
                entries
                    .iter()
                    .filter(|e| e.dir == is_dir)
                    .filter_map(|e| child(folder, &e.path))
                    .find(|at| at.rsplit('/').next() == Some(name))
            };
            if folder == &self.workspace_root {
                if named(GIT_DIR, true).is_some() {
                    load_root_git_exclude(self, walk.fs, walk.policy, &mut walk.stats)?;
                }
                if let Some(ignore_at) = named(IGNORE, false) {
                    load_root_ignore(self, walk.fs, walk.policy, &ignore_at, &mut walk.stats)?;
                }
            } else if let Ok(folder_rel) = self.relative(folder) {
                if let Some(gi_at) = named(GITIGNORE, false) {
                    load_nested_gitignore(
                        self,
                        walk.fs,
                        walk.policy,
                        &folder_rel,
                        &gi_at,
                        &mut walk.stats,
                    )?;
                }
                if let Some(ignore_at) = named(IGNORE, false) {
                    load_nested_ignore(
                        self,
                        walk.fs,
                        walk.policy,
                        &folder_rel,
                        &ignore_at,
                        &mut walk.stats,
                    )?;
                }
            }
            for entry in &entries {
                // A listing that names anything but a child of the folder has followed a link out of it.
                let Some(at) = child(folder, &entry.path) else {
                    walk.stats.skipped_escaped += 1;
                    continue;
                };
                let rel = self.relative(&at)?;
                if self.ignored(&rel, entry.dir) || (entry.dir && is_junk_dir(&rel)) {
                    walk.stats.skipped_ignored += 1;
                } else if sandbox_fs::check_read(walk.policy, &at).is_err()
                    || (!entry.dir && is_denied_secret_path(&rel))
                {
                    // Before its stat, which may read the file for a digest.
                    walk.stats.skipped_denied += 1;
                } else {
                    candidates.push(Candidate {
                        rel,
                        at,
                        listed_dir: entry.dir,
                        depth: *depth,
                    });
                }
            }
        }
        Ok(candidates)
    }

    /// Whether queuing one more file or folder would pass a limit: `walk` holds as many files as may still be
    /// indexed, or has indexed as many bytes.
    fn at_limit(&self, walk: &WalkState<'_>) -> bool {
        self.index.len() + walk.files.len() >= self.max_indexed_files
            || walk.indexed_bytes >= self.max_indexed_bytes
    }

    /// Stat `candidates` in batches: queue each folder to be listed and each file to be read, or count why not. A
    /// batch of reads goes out as soon as it is full, and the walk stops, `capped`, at the first file or folder it
    /// has no room left for.
    fn stat_wave(
        &mut self,
        walk: &mut WalkState<'_>,
        candidates: Vec<Candidate>,
    ) -> Result<(), String> {
        let mut rest = candidates.into_iter();
        loop {
            walk.check_cancelled()?;
            let chunk: Vec<Candidate> = rest.by_ref().take(STAT_CHUNK).collect();
            if chunk.is_empty() {
                return Ok(());
            }
            let paths: Vec<&str> = chunk
                .iter()
                .map(|candidate| candidate.at.as_str())
                .collect();
            let results = answered(walk.fs.stat_batch(&paths), paths.len())?;
            for (candidate, result) in chunk.into_iter().zip(results) {
                if !self.take_stat(walk, candidate, result)? {
                    return Ok(());
                }
            }
        }
    }

    /// Queue what the stat `result` of `candidate` shows, or count why not. `false` once the walk is capped.
    fn take_stat(
        &mut self,
        walk: &mut WalkState<'_>,
        candidate: Candidate,
        result: Result<Option<Stat>, FsError>,
    ) -> Result<bool, String> {
        let Candidate {
            rel,
            at,
            listed_dir,
            depth,
        } = candidate;
        let stat = match result {
            Ok(Some(stat)) => stat,
            Ok(None) => {
                walk.stats.skipped_other += 1;
                return Ok(true);
            }
            Err(error) => {
                skip(&mut walk.stats, error)?;
                return Ok(true);
            }
        };
        if path::absolute(&stat.path).ok().as_deref() != Some(at.as_str()) {
            walk.stats.skipped_escaped += 1;
            self.escaped.insert(rel);
        } else if stat.dir {
            // The listing's `dir` was asked of the ignore rules already, and the stat agrees where it says a folder.
            if listed_dir != stat.dir && (self.ignored(&rel, true) || is_junk_dir(&rel)) {
                walk.stats.skipped_ignored += 1;
            } else if depth >= MAX_DEPTH {
                walk.stats.skipped_other += 1;
            } else if self.at_limit(walk) {
                walk.stats.capped = true;
                return Ok(false);
            } else {
                walk.folders.push_back((at, depth + 1));
            }
        } else if stat.size > self.max_file_bytes as u64 {
            walk.stats.skipped_oversized += 1;
        } else if is_obvious_binary_ext(&rel) {
            walk.stats.skipped_binary += 1;
        } else if self.at_limit(walk) {
            walk.stats.capped = true;
            return Ok(false);
        } else {
            let waits = walk
                .reopen
                .as_mut()
                .is_some_and(|r| r.record(&rel, &stat.digest, stat.size, self.max_indexed_bytes));
            walk.files.push((rel, at));
            if !waits {
                // Backend omits digests or walk exceeds reopen budget: stream queued reads now.
                walk.reopen = None;
                self.flush_files(walk, false)?;
            }
            return Ok(!walk.stats.capped);
        }
        Ok(true)
    }

    /// Read the queued files in batches of [`READ_CHUNK`], or fewer where fewer may still be indexed; with `all`,
    /// the last, shorter batch too.
    fn flush_files(&mut self, walk: &mut WalkState<'_>, all: bool) -> Result<(), String> {
        while walk.files.len() >= READ_CHUNK || (all && !walk.files.is_empty()) {
            walk.check_cancelled()?;
            if walk.indexed_bytes >= self.max_indexed_bytes {
                walk.stats.capped = true;
                walk.files.clear();
                break;
            }
            let room = self
                .max_indexed_files
                .saturating_sub(self.index.len())
                .max(1);
            let take = READ_CHUNK.min(room).min(walk.files.len());
            let chunk = walk.files.drain(..take).collect();
            self.flush_read_chunk(walk, chunk)?;
        }
        Ok(())
    }

    /// Read the files of `chunk` in one batch, parse them on several threads, and index them in `chunk`'s order,
    /// until one would pass a limit: that one and the rest are left out, the queue is dropped and the walk is capped.
    fn flush_read_chunk(
        &mut self,
        walk: &mut WalkState<'_>,
        chunk: Vec<(String, String)>,
    ) -> Result<(), String> {
        walk.check_cancelled()?;
        let paths: Vec<&str> = chunk.iter().map(|(_, at)| at.as_str()).collect();
        let results = answered(walk.fs.read_batch(&paths), paths.len())?;
        let mut to_parse: Vec<ParseInput> = Vec::with_capacity(chunk.len());
        for ((rel, _), result) in chunk.into_iter().zip(results) {
            if let Some((text, sha)) = self.readable_text(result, &mut walk.stats)? {
                to_parse.push((rel, Arc::from(text), sha));
            }
        }
        walk.check_cancelled()?;
        let lens: Vec<usize> = to_parse.iter().map(|(_, text, _)| text.len()).collect();
        let prepared = prepare_all(
            &mut walk.parse_pool,
            self.parse_cache.as_ref(),
            self.max_file_bytes,
            self.index.has_external_content(),
            &to_parse,
            &mut walk.parse_timed_out,
        )?;
        walk.check_cancelled()?;
        for (prepared, text_len) in prepared.into_iter().zip(lens) {
            if self.index.len() >= self.max_indexed_files
                || walk.indexed_bytes.saturating_add(text_len) > self.max_indexed_bytes
            {
                walk.stats.capped = true;
                walk.files.clear();
                break;
            }
            if self.insert_walk_prepared(prepared, &mut walk.stats) {
                walk.indexed_bytes += text_len;
            } else {
                // Bytes that aren't UTF-8 can grow past the limit once replaced.
                walk.stats.skipped_oversized += 1;
            }
        }
        Ok(())
    }

    /// The text (and validated precomputed SHA-256 bytes, when UTF-8 and valid) one read gave, or none once why it
    /// is left out is counted.
    fn readable_text(
        &self,
        result: Result<Contents, FsError>,
        stats: &mut IndexStats,
    ) -> Result<Option<ReadableFile>, String> {
        let contents = match result {
            Ok(contents) => contents,
            Err(error) => return skip(stats, error).map(|()| None),
        };
        if contents.bytes.len() > self.max_file_bytes {
            stats.skipped_oversized += 1;
        } else if contents.bytes.contains(&0) {
            stats.skipped_binary += 1;
        } else {
            let sha = parse_sha256_digest(&contents.digest);
            return Ok(Some(match String::from_utf8(contents.bytes) {
                Ok(text) => (text, sha),
                Err(error) => (String::from_utf8_lossy(error.as_bytes()).into_owned(), None),
            }));
        }
        Ok(None)
    }

    /// Index what one read of the file `rel` gave, parsing it here, or count why it is left out.
    fn take_read(
        &mut self,
        rel: &str,
        result: Result<Contents, FsError>,
        stats: &mut IndexStats,
    ) -> Result<(), String> {
        let Some((text, sha)) = self.readable_text(result, stats)? else {
            return Ok(());
        };
        if text.len() > self.max_indexed_bytes {
            stats.capped = true;
        } else {
            let prepared = prepare_walk_file_with_sha256(
                self.parse_cache.as_ref(),
                self.max_file_bytes,
                rel.to_owned(),
                Arc::from(text),
                sha,
            );
            if !self.insert_walk_prepared(prepared, stats) {
                // Bytes that aren't UTF-8 can grow past the limit once replaced.
                stats.skipped_oversized += 1;
            }
        }
        Ok(())
    }
}

/// Parse a `"sha256:<hex64>"` content digest into its raw 32 bytes.
pub(crate) fn parse_sha256_digest(digest: &str) -> Option<[u8; 32]> {
    digest
        .strip_prefix("sha256:")
        .filter(|hex| is_valid_hex64(hex))
        .and_then(hex32)
}

/// `results`, where a batch answered once for each of the `asked` paths; any other count fails the walk, since no
/// answer can then be told to be its path's.
fn answered<T>(results: Vec<T>, asked: usize) -> Result<Vec<T>, String> {
    if results.len() != asked {
        return Err(format!(
            "a batch of {asked} paths gave {} answers",
            results.len()
        ));
    }
    Ok(results)
}

pub(super) fn empty_index(max_file_bytes: usize) -> CodeSearchIndex {
    CodeSearchIndex::with_config(CodeSearchConfig {
        max_file_bytes,
        ..CodeSearchConfig::default()
    })
}

/// `listed` folded, where it is a direct child of `folder`.
fn child(folder: &str, listed: &str) -> Option<String> {
    let folded = path::absolute(listed).ok()?;
    let name = path::below(folder, &folded)?;
    (!name.is_empty() && !name.contains('/')).then_some(folded)
}

/// Convert a backend `FsError` into a walk error string, normalizing cancellation to [`WALK_CANCELLED`].
fn fs_error(error: FsError) -> String {
    if error.kind == crate::FsErrorKind::Cancelled {
        WALK_CANCELLED.to_owned()
    } else {
        error.to_string()
    }
}

/// Count an entry a walk passes over; an error other than a refusal or a vanished entry ends the walk.
pub(super) fn skip(stats: &mut IndexStats, error: FsError) -> Result<(), String> {
    if is_denied(&error) {
        stats.skipped_denied += 1;
    } else if is_not_found(&error) {
        stats.skipped_other += 1;
    } else {
        return Err(fs_error(error));
    }
    Ok(())
}

#[cfg(test)]
#[path = "walk_tests.rs"]
mod tests;
