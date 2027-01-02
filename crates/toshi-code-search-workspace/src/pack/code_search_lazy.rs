//! Zero-wait cold-start Lazy-AST search for large unindexed workspaces.
//!
//! When a whole-workspace `Search` or `Auto` query arrives on a cold repository with at least
//! [`LAZY_COLD_MIN_FILES`] files, this module avoids stalling behind a full-repo tree-sitter build:
//! 1. Discovers candidate file paths via `fs.list_batch` using the exact same `.gitignore`,
//!    `.ignore`, `.git/info/exclude`, junk-directory, secret-path, and `ReadPolicy` filters as
//!    [`WorkspaceCodeSearch::index_workspace`].
//! 2. Streams candidate files in parallel waves via `fs.scan_raw_batch` and prefilters raw bytes
//!    in memory without running tree-sitter or hashing non-matching files, selecting at most
//!    [`LAZY_MAX_MATCHED_FILES`] files.
//! 3. Verifies matched files via `fs.stat_batch` (symlink / size guard), parses ONLY those matched
//!    files in parallel into an ephemeral partial [`WorkspaceCodeSearch`], and renders through the
//!    standard `Mode::Search` ranking, formatting, and provenance pipeline (never certifying
//!    `caller_check: complete` on a partial subset).
//! 4. Triggers an asynchronous background prewarm on [`crate::code_search::PrewarmCoordinator`]
//!    when a `ReadPolicy` is present so subsequent queries hit a warm full index.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use crate::{FsError, FsErrorKind, ReadPolicy};

use super::super::fs::{Contents, DigestStatus, Fs, Stat};
use super::super::path;
use super::super::provenance::Answer;
use super::format::{answer_hits, looks_like_regex_or_code_syntax, no_hits, sanitize_owned};
use super::trace::{self, Scope};
use super::{CodeSearchArgs, CodeSearchServices, GlobFilter, Outcome, done, lock};
use crate::code_search::{
    AstLang, DEFAULT_MAX_INDEXED_FILES, WorkspaceCodeSearch, is_test_path, is_walk_cancelled,
};
use toshi_code_search::engine::{SearchHit, tokenize_code};

/// Minimum discovered workspace file count required before activating cold Lazy-AST.
/// Smaller repositories fall through to standard full indexing (< 30 ms).
pub(crate) const LAZY_COLD_MIN_FILES: usize = 512;

/// Maximum matched files passed into on-demand tree-sitter indexing during a cold Lazy-AST query.
pub(crate) const LAZY_MAX_MATCHED_FILES: usize = 32;

/// Files scanned per `fs.scan_raw_batch` wave during Lazy-AST prefiltering.
const LAZY_SCAN_CHUNK: usize = 1024;

/// Maximum compiled NFA/DFA size for Lazy-AST prefilter regular expressions.
const LAZY_REGEX_SIZE_LIMIT: usize = 1024 * 1024;

/// Oversized files above this threshold drop the thread-local lowercase scratch buffer after scan.
const LAZY_SCRATCH_MAX_BYTES: usize = 128 * 1024;

thread_local! {
    static ASCII_LOWER_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Drop the calling thread's reusable ASCII lowercase scratch buffer on idle.
pub fn clear_lazy_scan_scratch() {
    ASCII_LOWER_SCRATCH.with(|cell| {
        if let Ok(mut buf) = cell.try_borrow_mut() {
            *buf = Vec::new();
        }
    });
}

/// Branchless ASCII lowercasing into `dst` so case-sensitive byte regexes keep SIMD fast paths.
#[inline]
fn fold_ascii_lowercase(src: &[u8], dst: &mut Vec<u8>) {
    dst.clear();
    dst.reserve(src.len());
    dst.extend(src.iter().map(|&b| {
        let is_upper = u8::from(b.wrapping_sub(b'A') < 26);
        b | (is_upper << 5)
    }));
}

fn is_safe_ascii_lower_regex(pattern: &str) -> bool {
    pattern.is_ascii()
        && !pattern.contains('\\')
        && !pattern.contains('[')
        && !pattern.contains("(?")
}

/// Maximum exact identifier chunks and sub-tokens included in the prefilter pattern set.
const LAZY_MAX_EXACT_CHUNKS: usize = 8;
const LAZY_MAX_SUBTOKENS: usize = 16;
const LAZY_MAX_DEF_PATTERNS: usize = 4;

/// Prose stopwords dropped from long natural-language queries (matching engine scoring).
const PROSE_STOPWORDS: &[&str] = &[
    "the", "a", "an", "to", "of", "in", "on", "for", "with", "by", "at", "is", "are", "was",
    "were", "be", "been", "as", "or", "and", "into", "from", "after", "before", "when", "where",
    "how", "what", "why", "does", "do", "did", "that", "this", "these", "those", "it", "its",
    "already", "not", "only", "than", "then", "about", "over", "under", "through", "between",
    "without",
];

#[cfg(test)]
thread_local! {
    static MIN_FILES_OVERRIDE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

fn effective_min_files() -> usize {
    #[cfg(test)]
    if let Some(min_files) = MIN_FILES_OVERRIDE.with(std::cell::Cell::get) {
        return min_files;
    }
    LAZY_COLD_MIN_FILES
}

/// Test-only thread-local RAII override for [`LAZY_COLD_MIN_FILES`].
#[cfg(test)]
pub(crate) struct LazyMinFilesGuard(Option<usize>);

#[cfg(test)]
impl LazyMinFilesGuard {
    pub(crate) fn set(min_files: usize) -> Self {
        let prev = MIN_FILES_OVERRIDE.with(|cell| cell.replace(Some(min_files)));
        Self(prev)
    }
}

#[cfg(test)]
impl Drop for LazyMinFilesGuard {
    fn drop(&mut self) {
        MIN_FILES_OVERRIDE.with(|cell| cell.set(self.0));
    }
}

/// Outcome of attempting the cold-start Lazy-AST search fast path.
pub(super) enum LazyOutcome {
    /// Answered directly from the on-demand subset without waiting for a full index.
    Answered(Outcome),
    /// Workspace fell below the lazy threshold; replay the captured directory listings in the
    /// standard full walk to avoid redundant `list()` calls.
    BelowThreshold(HashMap<String, Vec<Stat>>),
    /// Discovery failed with a hard walk error (e.g., unreadable root or `.gitignore`).
    Error(String),
    /// Cooperatively cancelled mid-walk or mid-read.
    Cancelled,
}

/// Thin [`Fs`] wrapper that replays one-shot cached directory listings captured during a
/// below-threshold discovery pass so the fallback full walk does not repeat `list()` calls.
pub(super) struct ReplayListFs<'a> {
    inner: &'a dyn Fs,
    cached: RefCell<HashMap<String, Vec<Stat>>>,
}

impl<'a> ReplayListFs<'a> {
    pub(super) fn new(inner: &'a dyn Fs, cached: HashMap<String, Vec<Stat>>) -> Self {
        Self {
            inner,
            cached: RefCell::new(cached),
        }
    }
}

impl Fs for ReplayListFs<'_> {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        self.inner.stat(path)
    }

    fn read(&self, path: &str) -> Result<Contents, FsError> {
        self.inner.read(path)
    }

    fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
        self.inner.read_batch(paths)
    }

    fn scan_raw_batch(
        &self,
        paths: &[&str],
        max_bytes: usize,
        predicate: &(dyn Fn(usize, &[u8]) -> bool + Sync),
    ) -> Vec<Result<Option<Vec<u8>>, FsError>> {
        self.inner.scan_raw_batch(paths, max_bytes, predicate)
    }

    fn stat_batch(&self, paths: &[&str]) -> Vec<Result<Option<Stat>, FsError>> {
        self.inner.stat_batch(paths)
    }

    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        if let Some(entries) = self.cached.borrow_mut().remove(path) {
            return Ok(entries);
        }
        self.inner.list(path)
    }

    fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut slots: Vec<Option<Result<Vec<Stat>, FsError>>> =
            (0..paths.len()).map(|_| None).collect();
        let mut misses: Vec<(usize, &str)> = Vec::new();
        {
            let mut cached = self.cached.borrow_mut();
            for (idx, &p) in paths.iter().enumerate() {
                if let Some(entries) = cached.remove(p) {
                    slots[idx] = Some(Ok(entries));
                } else {
                    misses.push((idx, p));
                }
            }
        }
        if !misses.is_empty() {
            let miss_paths: Vec<&str> = misses.iter().map(|&(_, p)| p).collect();
            let results = self.inner.list_batch(&miss_paths);
            for ((idx, _), res) in misses.into_iter().zip(results) {
                slots[idx] = Some(res);
            }
        }
        slots
            .into_iter()
            .map(|slot| slot.unwrap_or_else(|| Err(FsError::internal("missing list_batch slot"))))
            .collect()
    }

    fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
        self.inner.verify_digests(checks)
    }

    fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
        self.inner.write(path, bytes, if_digest)
    }

    fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
        self.inner.delete(path, if_digest)
    }
}

/// Attempt zero-wait cold Lazy-AST search for an unindexed whole-workspace or subtree `Search`/`Auto` query.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_lazy_search(
    workspace: &str,
    under: &str,
    subtree: Option<(&str, &str)>,
    max_file_bytes: usize,
    args: &CodeSearchArgs,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    services: &CodeSearchServices<'_>,
    selection: &lock::Selection,
    is_cancelled: &dyn Fn() -> bool,
) -> LazyOutcome {
    if is_cancelled() {
        return LazyOutcome::Cancelled;
    }
    let min_files = effective_min_files();
    let mut ephemeral = match WorkspaceCodeSearch::with_max_file_bytes(workspace, max_file_bytes) {
        Ok(ws) => ws,
        Err(err) => return LazyOutcome::Error(err),
    };
    if let Some(store) = services.cache.parse_cache() {
        ephemeral = ephemeral.with_parse_cache(store);
    }
    if let Some(provider) = services.cache.git_history() {
        ephemeral = ephemeral.with_git_history(provider);
    }

    let scope_prefix = subtree.map(|(_, prefix)| prefix);
    let cached_discovery = if subtree.is_none() {
        services
            .cache
            .get_cold_discovery(workspace, policy, DEFAULT_MAX_INDEXED_FILES)
            .filter(|files| files.len() >= min_files)
    } else {
        None
    };
    let discovered_files: Arc<Vec<(String, String)>> = match cached_discovery {
        Some(cached) => cached,
        None => {
            let discovered = match subtree {
                Some((folder, _)) => ephemeral.discover_subtree_files_with_cancel(
                    fs,
                    policy,
                    folder,
                    DEFAULT_MAX_INDEXED_FILES,
                    min_files,
                    is_cancelled,
                ),
                None => ephemeral.discover_files_with_cancel(
                    fs,
                    policy,
                    DEFAULT_MAX_INDEXED_FILES,
                    min_files,
                    is_cancelled,
                ),
            };
            let discovered = match discovered {
                Ok(discovered) => discovered,
                Err(err) if is_walk_cancelled(&err) => return LazyOutcome::Cancelled,
                Err(err) => return LazyOutcome::Error(err),
            };
            if discovered.files.len() < min_files {
                return LazyOutcome::BelowThreshold(discovered.cached_lists);
            }
            let files = Arc::new(discovered.files);
            if subtree.is_none() {
                services.cache.put_cold_discovery(
                    workspace,
                    policy,
                    DEFAULT_MAX_INDEXED_FILES,
                    Arc::clone(&files),
                );
            }
            files
        }
    };

    let candidates: Vec<&(String, String)> = match selection.glob.as_ref() {
        Some(glob) => discovered_files
            .iter()
            .filter(|(rel, _)| glob.matches(rel))
            .collect(),
        None => discovered_files.iter().collect(),
    };
    let in_scope_count = candidates.len();

    let prefilter = QueryPrefilter::compile(&args.query);
    let wants_tests =
        SearchHit::query_wants_tests(&args.query) || glob_wants_tests(args.glob.as_ref());
    let mut matched = match scan_and_prefilter(
        &candidates,
        fs,
        &prefilter,
        wants_tests,
        max_file_bytes,
        is_cancelled,
    ) {
        Ok(matched) => matched,
        Err(()) => return LazyOutcome::Cancelled,
    };

    // Verify matched candidates against stat_batch (catches symlink escapes and oversized files)
    // without paying a stat/read per file across the full repository.
    let verified = match verify_matched_files(
        workspace,
        &mut matched,
        fs,
        max_file_bytes,
        is_cancelled,
    ) {
        Ok(verified) => verified,
        Err(()) => return LazyOutcome::Cancelled,
    };

    let search_args = CodeSearchArgs {
        query: args.query.clone(),
        to: None,
        limit: args.limit,
        max_bytes: args.max_bytes,
        path_prefix: args.path_prefix.clone(),
        mode: Some("search".to_owned()),
        glob: args.glob.clone(),
        diff: None,
        depth: None,
        direction: None,
    };

    let answer = if verified.is_empty() {
        if in_scope_count == 0 {
            let scope = Scope::new(scope_prefix, &[], policy, fs)
                .with_services(services)
                .with_glob(selection.glob.as_ref());
            answer_hits(&ephemeral, &search_args, &[], under, &scope)
        } else {
            let base_msg = no_hits(&args.query);
            let text = if looks_like_regex_or_code_syntax(&args.query) {
                format!(
                    "{base_msg}\nuncertainty: query uses regex or literal code syntax; code_search is token-based — use grep for exact patterns"
                )
            } else {
                base_msg
            };
            let mut answer = Answer::plain(text);
            answer.sanitize(sanitize_owned);
            answer.enforce(args.max_bytes);
            answer
        }
    } else {
        let indexed_rels: Vec<String> = verified.iter().map(|m| m.rel.clone()).collect();
        let parse_inputs = verified
            .into_iter()
            .map(|m| (m.rel, m.text, None))
            .collect();
        if let Err(err) = ephemeral.index_prepared_files_with_cancel(parse_inputs, is_cancelled) {
            if is_walk_cancelled(&err) {
                return LazyOutcome::Cancelled;
            }
            return LazyOutcome::BelowThreshold(HashMap::new());
        }
        if is_cancelled() {
            return LazyOutcome::Cancelled;
        }
        let scope = Scope::new(scope_prefix, &[], policy, fs)
            .with_services(services)
            .with_glob(selection.glob.as_ref());
        {
            let mut known = scope.read_back.borrow_mut();
            for rel in indexed_rels {
                known.insert(rel, true);
            }
        }
        let hits = trace::ranked(
            &ephemeral,
            &search_args,
            search_args.display_limit(),
            &scope,
        );
        answer_hits(&ephemeral, &search_args, &hits, under, &scope)
    };

    // Subtree cold queries never allocate or enqueue a shared whole-workspace prewarm.
    if subtree.is_none()
        && let Some(coord) = services.cache.prewarm_coordinator()
        && policy.is_some()
    {
        coord.start_background_prewarm(workspace, policy);
    }

    LazyOutcome::Answered(Ok(done(answer)))
}

fn glob_wants_tests(glob: Option<&GlobFilter>) -> bool {
    let has_test_word = |p: &str| {
        let p = p.trim();
        !p.starts_with('!')
            && p.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|seg| matches!(seg.to_ascii_lowercase().as_str(), "test" | "tests" | "spec" | "specs"))
    };
    match glob {
        Some(GlobFilter::One(p)) => has_test_word(p),
        Some(GlobFilter::Many(ps)) => ps.iter().any(|p| has_test_word(p)),
        None => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MatchRank {
    regex_hit: bool,
    all_exact: bool,
    all_terms: bool,
    distinct_terms: usize,
    preferred: bool,
    def_hit: bool,
    path_hits: usize,
    exact_hits: usize,
    term_hits: usize,
}

impl MatchRank {
    fn sort_key(&self) -> impl Ord {
        (
            Reverse(self.regex_hit),
            Reverse(self.all_exact),
            Reverse(self.all_terms),
            Reverse(self.distinct_terms + self.path_hits.min(3)),
            Reverse(self.preferred),
            Reverse(self.def_hit),
            Reverse(self.path_hits),
            Reverse(self.exact_hits),
            Reverse(self.term_hits),
        )
    }
}

struct MatchedFile {
    rank: MatchRank,
    rel: String,
    abs: String,
    text: Arc<str>,
}

fn scan_and_prefilter(
    candidates: &[&(String, String)],
    fs: &dyn Fs,
    prefilter: &QueryPrefilter,
    wants_tests: bool,
    max_file_bytes: usize,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<Vec<MatchedFile>, ()> {
    let mut matched: Vec<MatchedFile> = Vec::new();
    for chunk in candidates.chunks(LAZY_SCAN_CHUNK) {
        if is_cancelled() {
            return Err(());
        }
        let paths: Vec<&str> = chunk.iter().map(|(_, abs)| abs.as_str()).collect();
        let predicate = |local_idx: usize, bytes: &[u8]| -> bool {
            if bytes.len() > max_file_bytes || bytes.contains(&0) {
                return false;
            }
            let rel = chunk[local_idx].0.as_str();
            if prefilter.matches_path(rel) {
                return true;
            }
            if let Some(hit) = prefilter.matches_ascii_bytes(bytes) {
                return hit;
            }
            match std::str::from_utf8(bytes) {
                Ok(text) => prefilter.matches_text(text),
                Err(_) => {
                    let lossy = String::from_utf8_lossy(bytes);
                    lossy.len() <= max_file_bytes && prefilter.matches_text(&lossy)
                }
            }
        };
        let scans = fs.scan_raw_batch(&paths, max_file_bytes, &predicate);
        if is_cancelled() {
            return Err(());
        }
        for ((rel, abs), scan_res) in chunk.iter().copied().zip(scans) {
            let Some(bytes) = (match scan_res {
                Ok(maybe_bytes) => maybe_bytes,
                Err(err) if err.kind == FsErrorKind::Cancelled => return Err(()),
                Err(_) => continue,
            }) else {
                continue;
            };
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
            };
            if text.len() > max_file_bytes {
                continue;
            }
            if let Some(rank) = prefilter.score_file(rel, &text, wants_tests) {
                matched.push(MatchedFile {
                    rank,
                    rel: rel.clone(),
                    abs: abs.clone(),
                    text: Arc::from(text),
                });
            }
        }
        // Keep peak RAM strictly bounded even on broad queries that match thousands of files.
        if matched.len() >= LAZY_MAX_MATCHED_FILES * 2 {
            truncate_top_matched(&mut matched, LAZY_MAX_MATCHED_FILES);
        }
    }
    truncate_top_matched(&mut matched, LAZY_MAX_MATCHED_FILES);
    Ok(matched)
}

fn truncate_top_matched(matched: &mut Vec<MatchedFile>, limit: usize) {
    matched.sort_by(|a, b| {
        a.rank
            .sort_key()
            .cmp(&b.rank.sort_key())
            .then_with(|| a.rel.cmp(&b.rel))
    });
    matched.truncate(limit);
}

fn verify_matched_files(
    workspace: &str,
    matched: &mut Vec<MatchedFile>,
    fs: &dyn Fs,
    max_file_bytes: usize,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<Vec<MatchedFile>, ()> {
    if matched.is_empty() {
        return Ok(Vec::new());
    }
    if is_cancelled() {
        return Err(());
    }
    let abs_refs: Vec<&str> = matched.iter().map(|m| m.abs.as_str()).collect();
    let stats = fs.stat_batch(&abs_refs);
    if is_cancelled() {
        return Err(());
    }
    if stats.len() != matched.len() {
        return Ok(Vec::new());
    }
    let mut verified = Vec::with_capacity(matched.len());
    for (file, stat_res) in matched.drain(..).zip(stats) {
        match stat_res {
            Ok(Some(stat)) => {
                if stat.dir || stat.size > max_file_bytes as u64 {
                    continue;
                }
                let Ok(stat_abs) = path::absolute(&stat.path) else {
                    continue;
                };
                if stat_abs == file.abs && path::below(workspace, &stat_abs).is_some() {
                    verified.push(file);
                }
            }
            Err(err) if err.kind == FsErrorKind::Cancelled => return Err(()),
            Ok(None) | Err(_) => {}
        }
    }
    Ok(verified)
}

struct QueryPrefilter {
    exact_count: usize,
    term_count: usize,
    def_start: usize,
    /// Pure literal/stem set without definition regexes so raw byte streaming stays on the SIMD
    /// multi-literal fast path across non-matching files.
    literal_set: Option<RegexSet>,
    /// Case-sensitive lowercase ASCII byte set with `unicode(false)` so pure-ASCII files run
    /// `regex`'s AVX2 Teddy / `memmem` SIMD fast paths over a branchless ASCII-lowercased buffer.
    ascii_lower_set: Option<regex::bytes::RegexSet>,
    /// Case-sensitive lowercase ASCII byte regex for simple patterns without escapes/classes.
    ascii_lower_regex: Option<regex::bytes::Regex>,
    /// Case-insensitive ASCII byte regex fallback for patterns containing escapes, classes, or flags.
    ascii_byte_regex: Option<regex::bytes::Regex>,
    set: Option<RegexSet>,
    fallback_terms: Vec<String>,
    regex: Option<Regex>,
}

impl QueryPrefilter {
    fn compile(query: &str) -> Self {
        let trimmed = query.trim();
        let words = extract_content_words(trimmed);
        let mut exact_chunks: Vec<String> = Vec::new();
        let mut seen_exact: HashSet<String> = HashSet::new();
        let mut terms: Vec<String> = Vec::new();
        let mut seen_terms: HashSet<String> = HashSet::new();

        for word in &words {
            for chunk in split_raw_chunks(word) {
                let lower = chunk.to_ascii_lowercase();
                if lower.len() >= 2
                    && seen_exact.insert(lower.clone())
                    && exact_chunks.len() < LAZY_MAX_EXACT_CHUNKS
                {
                    exact_chunks.push(lower.clone());
                }
                let has_sep = chunk.contains(['_', '-']);
                let sub = tokenize_code(chunk);
                let skip_compound = has_sep && sub.len() >= 3;
                for (idx, tok) in sub.into_iter().enumerate() {
                    if skip_compound && idx == 0 {
                        continue;
                    }
                    if seen_terms.insert(tok.clone()) && terms.len() < LAZY_MAX_SUBTOKENS {
                        terms.push(tok);
                    }
                }
            }
        }
        if exact_chunks.is_empty() && terms.is_empty() && !trimmed.is_empty() {
            let lower = trimmed.to_ascii_lowercase();
            exact_chunks.push(lower.clone());
            terms.push(lower);
        }

        let regex = looks_like_regex_or_code_syntax(trimmed)
            .then(|| {
                RegexBuilder::new(trimmed)
                    .case_insensitive(true)
                    .size_limit(LAZY_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(LAZY_REGEX_SIZE_LIMIT)
                    .build()
                    .ok()
            })
            .flatten();

        let exact_count = exact_chunks.len();
        let term_count = terms.len();
        let def_start = exact_count + term_count;

        let mut patterns: Vec<String> = Vec::with_capacity(def_start + LAZY_MAX_DEF_PATTERNS);
        for chunk in &exact_chunks {
            patterns.push(regex::escape(chunk));
        }
        for term in &terms {
            if let Some(stem) = stem_prefix(term) {
                patterns.push(format!(
                    "(?:{}|{})",
                    regex::escape(term),
                    regex::escape(&stem)
                ));
            } else {
                patterns.push(regex::escape(term));
            }
        }
        for chunk in exact_chunks.iter().take(LAZY_MAX_DEF_PATTERNS) {
            patterns.push(format!(
                r"\b(?:fn|struct|enum|trait|type|const|class|interface|def|func|function|message|service|rpc)\s+[A-Za-z0-9_]*{}",
                regex::escape(chunk)
            ));
        }

        let literal_set = if def_start == 0 {
            None
        } else {
            RegexSetBuilder::new(&patterns[..def_start])
                .case_insensitive(true)
                .size_limit(LAZY_REGEX_SIZE_LIMIT)
                .dfa_size_limit(LAZY_REGEX_SIZE_LIMIT)
                .build()
                .ok()
        };

        let all_literals_ascii = def_start > 0 && patterns[..def_start].iter().all(|p| p.is_ascii());
        let ascii_lower_set = all_literals_ascii
            .then(|| {
                let lower_patterns: Vec<String> = patterns[..def_start]
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect();
                regex::bytes::RegexSetBuilder::new(&lower_patterns)
                    .case_insensitive(false)
                    .unicode(false)
                    .size_limit(LAZY_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(LAZY_REGEX_SIZE_LIMIT)
                    .build()
                    .ok()
            })
            .flatten();
        let ascii_lower_regex = (regex.is_some() && is_safe_ascii_lower_regex(trimmed))
            .then(|| {
                regex::bytes::RegexBuilder::new(&trimmed.to_ascii_lowercase())
                    .case_insensitive(false)
                    .unicode(false)
                    .size_limit(LAZY_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(LAZY_REGEX_SIZE_LIMIT)
                    .build()
                    .ok()
            })
            .flatten();
        let ascii_byte_regex =
            (regex.is_some() && ascii_lower_regex.is_none() && trimmed.is_ascii())
                .then(|| {
                    regex::bytes::RegexBuilder::new(trimmed)
                        .case_insensitive(true)
                        .unicode(false)
                        .size_limit(LAZY_REGEX_SIZE_LIMIT)
                        .dfa_size_limit(LAZY_REGEX_SIZE_LIMIT)
                        .build()
                        .ok()
                })
                .flatten();

        let set = if patterns.is_empty() {
            None
        } else {
            RegexSetBuilder::new(&patterns)
                .case_insensitive(true)
                .size_limit(LAZY_REGEX_SIZE_LIMIT)
                .dfa_size_limit(LAZY_REGEX_SIZE_LIMIT)
                .build()
                .ok()
        };

        let mut fallback_terms = exact_chunks;
        for term in terms {
            if !fallback_terms.contains(&term) {
                fallback_terms.push(term);
            }
        }

        Self {
            exact_count,
            term_count,
            def_start,
            literal_set,
            ascii_lower_set,
            ascii_lower_regex,
            ascii_byte_regex,
            set,
            fallback_terms,
            regex,
        }
    }

    /// Fast path for pure-ASCII files: bypasses UTF-8 validation and Unicode case-folding.
    /// Returns `None` when the file contains non-ASCII bytes or the query cannot be evaluated
    /// purely in ASCII byte mode, so the caller falls back to exact UTF-8 matching.
    fn matches_ascii_bytes(&self, bytes: &[u8]) -> Option<bool> {
        let set = self.ascii_lower_set.as_ref()?;
        if !bytes.is_ascii() {
            return None;
        }
        let lowered_hit = ASCII_LOWER_SCRATCH.with(|cell| {
            let mut buf = cell.borrow_mut();
            fold_ascii_lowercase(bytes, &mut buf);
            let hit = set.is_match(&buf)
                || self
                    .ascii_lower_regex
                    .as_ref()
                    .is_some_and(|re| re.is_match(&buf));
            if bytes.len() > LAZY_SCRATCH_MAX_BYTES {
                *buf = Vec::new();
            }
            hit
        });
        if lowered_hit {
            return Some(true);
        }
        if self.regex.is_some() && self.ascii_lower_regex.is_none() {
            let re = self.ascii_byte_regex.as_ref()?;
            return Some(re.is_match(bytes));
        }
        Some(false)
    }

    fn matches_path(&self, rel: &str) -> bool {
        if let Some(set) = &self.literal_set {
            set.is_match(rel)
        } else {
            let lower = rel.to_ascii_lowercase();
            self.fallback_terms.iter().any(|term| lower.contains(term))
        }
    }

    fn matches_text(&self, text: &str) -> bool {
        if let Some(set) = &self.literal_set
            && set.is_match(text)
        {
            return true;
        }
        if let Some(re) = &self.regex
            && re.is_match(text)
        {
            return true;
        }
        if self.literal_set.is_none() {
            let lower = text.to_ascii_lowercase();
            if self.fallback_terms.iter().any(|term| lower.contains(term)) {
                return true;
            }
        }
        false
    }

    fn score_file(&self, rel: &str, text: &str, wants_tests: bool) -> Option<MatchRank> {
        let regex_hit = self.regex.as_ref().is_some_and(|re| re.is_match(text));
        let (exact_hits, term_hits, path_hits, def_hit) = if let Some(set) = &self.set {
            let text_matches = set.matches(text);
            let path_matches = set.matches(rel);
            let mut exact_hits = 0usize;
            let mut term_hits = 0usize;
            let mut path_hits = 0usize;
            let mut def_hit = false;

            for i in 0..self.exact_count {
                let in_path = path_matches.matched(i);
                if in_path {
                    path_hits += 1;
                }
                if in_path || text_matches.matched(i) {
                    exact_hits += 1;
                }
            }
            for offset in 0..self.term_count {
                let idx = self.exact_count + offset;
                let in_path = path_matches.matched(idx);
                if in_path {
                    path_hits += 1;
                }
                if in_path || text_matches.matched(idx) {
                    term_hits += 1;
                }
            }
            for idx in self.def_start..set.len() {
                if text_matches.matched(idx) {
                    def_hit = true;
                    break;
                }
            }
            (exact_hits, term_hits, path_hits, def_hit)
        } else {
            let lower_text = text.to_ascii_lowercase();
            let lower_path = rel.to_ascii_lowercase();
            let mut hits = 0usize;
            let mut path_hits = 0usize;
            for term in &self.fallback_terms {
                let in_path = lower_path.contains(term);
                if in_path {
                    path_hits += 1;
                }
                if in_path || lower_text.contains(term) {
                    hits += 1;
                }
            }
            (hits.min(self.exact_count), hits, path_hits, false)
        };

        if !regex_hit && exact_hits == 0 && term_hits == 0 && path_hits == 0 {
            return None;
        }
        let all_exact = self.exact_count > 0 && exact_hits >= self.exact_count;
        let all_terms = self.term_count > 0 && term_hits >= self.term_count;
        let is_test = AstLang::from_path(rel).is_some_and(|lang| is_test_path(lang, rel));
        let preferred = wants_tests || !is_test;
        Some(MatchRank {
            regex_hit,
            all_exact,
            all_terms,
            distinct_terms: term_hits.max(exact_hits),
            preferred,
            def_hit,
            path_hits,
            exact_hits,
            term_hits,
        })
    }
}

fn extract_content_words(query: &str) -> Vec<&str> {
    let words: Vec<&str> = query.split_whitespace().collect();
    let content: Vec<&str> = words
        .iter()
        .copied()
        .filter(|word| {
            let bare = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
            !PROSE_STOPWORDS
                .iter()
                .any(|stop| bare.eq_ignore_ascii_case(stop))
        })
        .collect();
    if words.len() >= 4 && content.len() >= 2 {
        content
    } else {
        words
    }
}

fn split_raw_chunks(word: &str) -> Vec<&str> {
    let mut chunks = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, ch) in word.char_indices() {
        let in_chunk = ch.is_alphanumeric() || ch == '_' || ch == '-';
        if in_chunk {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(from) = start.take() {
            let trimmed = word[from..idx].trim_matches(['_', '-']);
            if !trimmed.is_empty() {
                chunks.push(trimmed);
            }
        }
    }
    if let Some(from) = start {
        let trimmed = word[from..].trim_matches(['_', '-']);
        if !trimmed.is_empty() {
            chunks.push(trimmed);
        }
    }
    chunks
}

/// Lightweight inflection stem matching `toshi-code-search`'s stemmer so inflected query words
/// (`commands`, `collapsing`) match base identifiers (`command`, `collapse`) in prefiltering.
fn stem_prefix(tok: &str) -> Option<String> {
    if tok.len() < 5 || !tok.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    let n = tok.len();
    let deplural = if n >= 5 && tok.ends_with("ies") {
        format!("{}y", &tok[..n - 3])
    } else if n >= 6
        && ["sses", "shes", "ches", "xes"]
            .iter()
            .any(|e| tok.ends_with(e))
    {
        tok[..n - 2].to_owned()
    } else if tok.ends_with('s') && !["ss", "us", "is"].iter().any(|e| tok.ends_with(e)) {
        tok[..n - 1].to_owned()
    } else {
        tok.to_owned()
    };
    const SUFFIXES: &[(&str, usize, &str, bool)] = &[
        ("ility", 7, "le", false),
        ("ity", 6, "", false),
        ("ation", 7, "", false),
        ("tion", 6, "t", false),
        ("tor", 7, "t", false),
        ("sor", 7, "s", false),
        ("ing", 6, "", true),
        ("ed", 5, "", true),
    ];
    let dn = deplural.len();
    let mut stem = SUFFIXES
        .iter()
        .find(|(end, min, ..)| dn >= *min && deplural.ends_with(end))
        .map(|&(end, _, with, undo)| {
            let mut base = &deplural[..dn - end.len()];
            if undo
                && let [.., x, y] = base.as_bytes()
                && x == y
                && !b"aeiouslzf".contains(x)
            {
                base = &base[..base.len() - 1];
            }
            format!("{base}{with}")
        })
        .filter(|s| s.len() >= 3 && s.bytes().any(|b| b"aeiouy".contains(&b)))
        .unwrap_or(deplural);
    if stem.len() >= 5
        && stem.ends_with('e')
        && !["ee", "ie", "ye"].iter().any(|e| stem.ends_with(e))
    {
        stem.pop();
    }
    (stem != tok && stem.len() >= 3).then_some(stem)
}

#[cfg(test)]
#[path = "code_search_lazy_tests.rs"]
mod tests;
