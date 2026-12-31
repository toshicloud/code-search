//! Bounded structural outlines, only for files confirmed through the requesting session.

use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::{FsError, FsErrorKind, ReadPolicy};

use super::super::fs::{DigestStatus, Fs};
use super::super::{path, sandbox_fs};
use super::{
    CodeSearchArgs, CodeSearchServices, Failure, LINE_BYTES, Outcome, SEARCH_CANDIDATES, Scope,
    WorkspaceCodeSearch, below_prefix, diff, done, format, lock, relative_prefix, within,
};
use crate::code_search::{
    AstLang, SymbolDef, SymbolKind, is_junk_dir, is_obvious_binary_ext, is_walk_cancelled,
    parse_sha256_digest,
};
use crate::pack::provenance::{Answer, PathRole};
use crate::parse_cache::{BlobKey, ParseBlobStore, content_hash, content_hash_hex};
use toshi_code_search::engine::{ast, is_denied_secret_path};

#[path = "code_search_enoent.rs"]
pub(super) mod enoent;

pub(crate) const SKELETON_MAX_BYTES: usize = 10_000;
const MAX_CONFIRM: usize = 128;
/// Maximum file outlines retained in the process-wide indexless skeleton LRU cache.
const SKELETON_CACHE_MAX_ENTRIES: usize = 256;
/// Maximum estimated heap bytes retained in the process-wide indexless skeleton LRU cache.
const SKELETON_CACHE_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum absolute-path-to-digest hints retained for zero-read `verify_digests` checks.
const SKELETON_PATH_CACHE_MAX_ENTRIES: usize = 256;

#[cfg(test)]
thread_local! {
    static TEST_SKELETON_CACHE_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_SKELETON_CACHE_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn skeleton_cache_counters() -> (usize, usize) {
    (
        TEST_SKELETON_CACHE_HITS.with(std::cell::Cell::get),
        TEST_SKELETON_CACHE_PARSES.with(std::cell::Cell::get),
    )
}

/// Cached structural outline for one `(rel_path, raw_content_sha256)` pair.
pub(super) struct CachedFileOutline {
    pub(super) raw_len: usize,
    pub(super) text_len: usize,
    pub(super) total_lines: usize,
    /// Pre-sorted, pre-clipped (`LINE_BYTES`) symbol lines without trailing `\n`.
    pub(super) symbol_lines: Vec<String>,
    pub(super) approx_bytes: usize,
}

struct CachedOutlineEntry {
    outline: Arc<CachedFileOutline>,
    last_used: u64,
}

struct CachedPathEntry {
    rel: String,
    digest: String,
    sha256: [u8; 32],
    last_used: u64,
}

pub(super) struct SkeletonFileCache {
    outlines: HashMap<(String, [u8; 32]), CachedOutlineEntry>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
    path_digests: HashMap<String, CachedPathEntry>,
    max_path_entries: usize,
    clock: u64,
}

impl SkeletonFileCache {
    pub(super) fn new(max_entries: usize, max_bytes: usize, max_path_entries: usize) -> Self {
        Self {
            outlines: HashMap::new(),
            total_bytes: 0,
            max_entries,
            max_bytes,
            path_digests: HashMap::new(),
            max_path_entries,
            clock: 0,
        }
    }

    pub(super) fn get_outline(
        &mut self,
        rel: &str,
        sha256: &[u8; 32],
    ) -> Option<Arc<CachedFileOutline>> {
        let key = (rel.to_owned(), *sha256);
        let entry = self.outlines.get_mut(&key)?;
        self.clock += 1;
        entry.last_used = self.clock;
        Some(Arc::clone(&entry.outline))
    }

    fn lookup_path_outline(
        &mut self,
        abs: &str,
        rel: &str,
    ) -> Option<(String, Arc<CachedFileOutline>)> {
        let (digest, sha256) = {
            let path_entry = self.path_digests.get_mut(abs)?;
            if path_entry.rel != rel {
                return None;
            }
            self.clock += 1;
            path_entry.last_used = self.clock;
            (path_entry.digest.clone(), path_entry.sha256)
        };
        let outline = self.get_outline(rel, &sha256)?;
        Some((digest, outline))
    }

    pub(super) fn insert_outline(
        &mut self,
        rel: String,
        sha256: [u8; 32],
        outline: Arc<CachedFileOutline>,
    ) {
        if self.max_entries == 0 || outline.approx_bytes > self.max_bytes {
            return;
        }
        let key = (rel, sha256);
        if let Some(existing) = self.outlines.get_mut(&key) {
            self.total_bytes = self
                .total_bytes
                .saturating_sub(existing.outline.approx_bytes)
                .saturating_add(outline.approx_bytes);
            self.clock += 1;
            existing.outline = outline;
            existing.last_used = self.clock;
            return;
        }
        while self.outlines.len() >= self.max_entries
            || self.total_bytes.saturating_add(outline.approx_bytes) > self.max_bytes
        {
            let Some(victim) = self
                .outlines
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.outlines.remove(&victim) {
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(removed.outline.approx_bytes);
            }
        }
        self.clock += 1;
        self.total_bytes = self.total_bytes.saturating_add(outline.approx_bytes);
        self.outlines.insert(
            key,
            CachedOutlineEntry {
                outline,
                last_used: self.clock,
            },
        );
    }

    fn record_path_digest(&mut self, abs: String, rel: String, sha256: [u8; 32]) {
        if self.max_path_entries == 0 {
            return;
        }
        let digest = format!("sha256:{}", hex_encode_32(&sha256));
        if let Some(existing) = self.path_digests.get_mut(&abs) {
            self.clock += 1;
            existing.rel = rel;
            existing.digest = digest;
            existing.sha256 = sha256;
            existing.last_used = self.clock;
            return;
        }
        while self.path_digests.len() >= self.max_path_entries {
            let Some(victim) = self
                .path_digests
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.path_digests.remove(&victim);
        }
        self.clock += 1;
        self.path_digests.insert(
            abs,
            CachedPathEntry {
                rel,
                digest,
                sha256,
                last_used: self.clock,
            },
        );
    }
}

static SKELETON_FILE_CACHE: OnceLock<Mutex<SkeletonFileCache>> = OnceLock::new();

fn skeleton_file_cache() -> &'static Mutex<SkeletonFileCache> {
    SKELETON_FILE_CACHE.get_or_init(|| {
        Mutex::new(SkeletonFileCache::new(
            SKELETON_CACHE_MAX_ENTRIES,
            SKELETON_CACHE_MAX_BYTES,
            SKELETON_PATH_CACHE_MAX_ENTRIES,
        ))
    })
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn build_cached_outline(
    rel: &str,
    text: &str,
    raw_len: usize,
    valid_utf8: bool,
    raw_sha256: [u8; 32],
    parse_cache: Option<Arc<dyn ParseBlobStore>>,
) -> Option<Arc<CachedFileOutline>> {
    let mut symbols: Vec<SymbolDef> = if ast::is_parseable_path(rel) {
        let from_store = parse_cache.as_ref().and_then(|store| {
            let lang = AstLang::from_path(rel)?;
            let text_hex = if valid_utf8 {
                hex_encode_32(&raw_sha256)
            } else {
                content_hash_hex(text.as_bytes())
            };
            let key = BlobKey::for_path(rel, lang, text_hex);
            store.get_blob(&key)
        });
        if let Some(analysis) = from_store {
            analysis.symbols.into_iter().map(|s| s.def).collect()
        } else {
            #[cfg(test)]
            TEST_SKELETON_CACHE_PARSES.with(|c| c.set(c.get() + 1));
            let analysis = ast::analyze_file(rel, text);
            if ast::last_parse_timed_out() {
                return None;
            }
            if let (Some(store), Some(lang)) = (parse_cache.as_ref(), AstLang::from_path(rel)) {
                let text_hex = if valid_utf8 {
                    hex_encode_32(&raw_sha256)
                } else {
                    content_hash_hex(text.as_bytes())
                };
                let key = BlobKey::for_path(rel, lang, text_hex);
                store.put_blob(&key, &analysis);
            }
            analysis.symbols.into_iter().map(|s| s.def).collect()
        }
    } else {
        Vec::new()
    };

    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    symbols.sort_unstable_by(|a, b| {
        (a.start_line, a.end_line, &a.name).cmp(&(b.start_line, b.end_line, &b.name))
    });
    let symbol_lines: Vec<String> = symbols
        .iter()
        .map(|sym| format_symbol_line(rel, sym, &lines))
        .collect();
    let approx_bytes = rel.len()
        + std::mem::size_of::<CachedFileOutline>()
        + symbol_lines
            .iter()
            .map(|line| line.len() + std::mem::size_of::<String>())
            .sum::<usize>();
    Some(Arc::new(CachedFileOutline {
        raw_len,
        text_len: text.len(),
        total_lines,
        symbol_lines,
        approx_bytes,
    }))
}

fn render_cached_outline(
    outline: &CachedFileOutline,
    under: &str,
    rel: &str,
    scope: &Scope<'_>,
    budget: usize,
) -> String {
    let mut out = String::new();
    let shown = scope.shown(PathRole::Primary, under, rel);
    if outline.symbol_lines.is_empty() {
        let _ = writeln!(
            out,
            "{shown} ({} lines, no indexed symbols)",
            outline.total_lines
        );
        return out;
    }
    let _ = writeln!(out, "{shown} ({} lines)", outline.total_lines);
    for line in &outline.symbol_lines {
        if out.len() > budget {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Zero-walk fast path for cold `mode="skeleton"` when the caller names explicit regular file
/// path(s) via `query` or `path_prefix`. Returns `None` to fall through to the standard indexed
/// path whenever any candidate is missing, a directory, glob/wildcard, denied, gitignored,
/// oversized, binary, or symlink-escaped.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_indexless_skeleton(
    workspace: &str,
    folder: &str,
    base: &str,
    has_prefix: bool,
    max_file_bytes: usize,
    args: &CodeSearchArgs,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    services: &CodeSearchServices<'_>,
    selection: &lock::Selection,
    is_cancelled: &dyn Fn() -> bool,
) -> Option<Outcome> {
    if is_cancelled() {
        return Some(Err(Failure::Host(FsError::cancelled())));
    }
    let candidates = collect_explicit_file_candidates(workspace, folder, has_prefix, &args.query)?;
    for (rel, abs) in &candidates {
        if sandbox_fs::check_read(policy, abs).is_err() || is_denied_secret_path(rel) {
            return None;
        }
        if selection
            .glob
            .as_ref()
            .is_some_and(|glob| !glob.matches(rel))
        {
            return None;
        }
        if rel.split('/').any(|part| part.eq_ignore_ascii_case(".git")) {
            return None;
        }
        if !has_prefix && (has_junk_ancestor(rel) || is_obvious_binary_ext(rel)) {
            return None;
        }
    }

    let mut ephemeral = WorkspaceCodeSearch::with_max_file_bytes(workspace, max_file_bytes).ok()?;
    let rel_paths: Vec<String> = candidates.iter().map(|(rel, _)| rel.clone()).collect();
    let prefix = relative_prefix(folder, workspace);
    let leased_prefix = has_prefix
        .then_some(prefix.as_str())
        .filter(|p| !p.is_empty());
    if let Err(err) =
        ephemeral.load_ignore_files_for_paths(fs, policy, &rel_paths, leased_prefix, is_cancelled)
    {
        return is_walk_cancelled(&err).then(|| Err(Failure::Host(FsError::cancelled())));
    }
    if candidates
        .iter()
        .any(|(rel, _)| ephemeral.is_ignored_path(rel, false))
    {
        return None;
    }

    if is_cancelled() {
        return Some(Err(Failure::Host(FsError::cancelled())));
    }
    let abs_refs: Vec<&str> = candidates.iter().map(|(_, abs)| abs.as_str()).collect();
    let stats = fs.stat_batch(&abs_refs);
    if stats.len() != candidates.len() {
        return None;
    }
    let mut stat_digests: Vec<Option<[u8; 32]>> = Vec::with_capacity(candidates.len());
    for ((_, abs), stat_res) in candidates.iter().zip(stats) {
        match stat_res {
            Ok(Some(stat)) => {
                if stat.dir || stat.size > max_file_bytes as u64 {
                    return None;
                }
                let Ok(stat_abs) = path::absolute(&stat.path) else {
                    return None;
                };
                if stat_abs != *abs || !within(workspace, &stat_abs) || !within(folder, &stat_abs) {
                    return None;
                }
                stat_digests.push(parse_sha256_digest(&stat.digest));
            }
            Err(err) if err.kind == FsErrorKind::Cancelled => {
                return Some(Err(Failure::Host(FsError::cancelled())));
            }
            Ok(None) | Err(_) => return None,
        }
    }

    let limit = args.display_limit();
    let shown_count = limit.min(candidates.len());
    let mut outlines: Vec<Option<Arc<CachedFileOutline>>> = vec![None; candidates.len()];
    let mut to_verify: Vec<(usize, String, Arc<CachedFileOutline>)> = Vec::new();
    let mut to_read: Vec<usize> = Vec::new();

    {
        let mut cache = skeleton_file_cache()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (idx, ((rel, abs), stat_sha)) in candidates.iter().zip(&stat_digests).enumerate() {
            if let Some(sha) = stat_sha {
                if let Some(cached) = cache.get_outline(rel, sha)
                    && cached.raw_len <= max_file_bytes
                    && cached.text_len <= max_file_bytes
                {
                    cache.record_path_digest(abs.clone(), rel.clone(), *sha);
                    outlines[idx] = Some(cached);
                    #[cfg(test)]
                    TEST_SKELETON_CACHE_HITS.with(|c| c.set(c.get() + 1));
                } else {
                    to_read.push(idx);
                }
            } else if let Some((digest, cached)) = cache.lookup_path_outline(abs, rel)
                && cached.raw_len <= max_file_bytes
                && cached.text_len <= max_file_bytes
            {
                to_verify.push((idx, digest, cached));
            } else {
                to_read.push(idx);
            }
        }
    }

    if !to_verify.is_empty() {
        if is_cancelled() {
            return Some(Err(Failure::Host(FsError::cancelled())));
        }
        let checks: Vec<(&str, &str)> = to_verify
            .iter()
            .map(|(idx, digest, _)| (candidates[*idx].1.as_str(), digest.as_str()))
            .collect();
        let statuses = fs.verify_digests(&checks);
        if is_cancelled() {
            return Some(Err(Failure::Host(FsError::cancelled())));
        }
        if statuses.len() != to_verify.len() {
            return None;
        }
        for ((idx, _, cached), status) in to_verify.into_iter().zip(statuses) {
            match status {
                DigestStatus::Same => {
                    outlines[idx] = Some(cached);
                    #[cfg(test)]
                    TEST_SKELETON_CACHE_HITS.with(|c| c.set(c.get() + 1));
                }
                DigestStatus::Missing | DigestStatus::Denied => return None,
                DigestStatus::Drifted => to_read.push(idx),
            }
        }
    }

    if !to_read.is_empty() {
        if is_cancelled() {
            return Some(Err(Failure::Host(FsError::cancelled())));
        }
        to_read.sort_unstable();
        let read_refs: Vec<&str> = to_read
            .iter()
            .map(|&idx| candidates[idx].1.as_str())
            .collect();
        let reads = fs.read_batch(&read_refs);
        if is_cancelled() {
            return Some(Err(Failure::Host(FsError::cancelled())));
        }
        if reads.len() != to_read.len() {
            return None;
        }
        let parse_cache = services.cache.parse_cache();
        for (idx, read_res) in to_read.into_iter().zip(reads) {
            let (rel, abs) = &candidates[idx];
            let contents = match read_res {
                Ok(contents) => contents,
                Err(err) if err.kind == FsErrorKind::Cancelled => {
                    return Some(Err(Failure::Host(FsError::cancelled())));
                }
                Err(_) => return None,
            };
            if contents.bytes.len() > max_file_bytes || contents.bytes.contains(&0) {
                return None;
            }
            let raw_len = contents.bytes.len();
            let raw_sha256 = parse_sha256_digest(&contents.digest)
                .unwrap_or_else(|| content_hash(&contents.bytes));
            if let Some(cached) = {
                let mut cache = skeleton_file_cache()
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let hit = cache.get_outline(rel, &raw_sha256);
                if hit.is_some() {
                    cache.record_path_digest(abs.clone(), rel.clone(), raw_sha256);
                }
                hit
            } {
                if cached.raw_len > max_file_bytes || cached.text_len > max_file_bytes {
                    return None;
                }
                outlines[idx] = Some(cached);
                #[cfg(test)]
                TEST_SKELETON_CACHE_HITS.with(|c| c.set(c.get() + 1));
                continue;
            }
            let (text, valid_utf8) = match String::from_utf8(contents.bytes) {
                Ok(text) => (text, true),
                Err(err) => (String::from_utf8_lossy(err.as_bytes()).into_owned(), false),
            };
            if text.len() > max_file_bytes {
                return None;
            }
            if idx < shown_count {
                let outline = build_cached_outline(
                    rel,
                    &text,
                    raw_len,
                    valid_utf8,
                    raw_sha256,
                    parse_cache.clone(),
                )?;
                {
                    let mut cache = skeleton_file_cache()
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    cache.insert_outline(rel.clone(), raw_sha256, Arc::clone(&outline));
                    cache.record_path_digest(abs.clone(), rel.clone(), raw_sha256);
                }
                outlines[idx] = Some(outline);
            }
        }
    }

    if is_cancelled() {
        return Some(Err(Failure::Host(FsError::cancelled())));
    }

    let scope = Scope::new(
        Some(prefix.as_str()).filter(|prefix| !prefix.is_empty()),
        &[],
        policy,
        fs,
    )
    .with_services(services)
    .with_glob(selection.glob.as_ref());
    let under = if workspace == base {
        ""
    } else {
        path::below(base, workspace).unwrap_or(workspace)
    };
    let omitted = candidates.len().saturating_sub(limit);
    let mut out = Answer::default();
    let note = if omitted > 0 {
        format!("... ({omitted} more files omitted by limit)\n")
    } else {
        String::new()
    };
    let budget = SKELETON_MAX_BYTES - note.len();
    for ((rel, _), maybe_outline) in candidates.iter().zip(outlines).take(shown_count) {
        let outline = maybe_outline?;
        let room = budget.saturating_sub(out.len());
        let (file, provenance) =
            scope.capture(|| render_cached_outline(&outline, under, rel, &scope, room));
        out.push(file, provenance);
        if out.len() > budget {
            let trailer = format!("... (truncated at {SKELETON_MAX_BYTES} bytes)\n");
            out.cut_to_lines(budget - trailer.len());
            out.push_str(&trailer);
            break;
        }
    }
    out.push_str(&note);
    out.sanitize(format::sanitize_owned);
    out.enforce(args.max_bytes);
    Some(Ok(done(out)))
}

fn has_junk_ancestor(rel: &str) -> bool {
    rel.rsplit_once('/').is_some_and(|(parent, _)| {
        parent
            .split('/')
            .any(|seg| !seg.is_empty() && is_junk_dir(seg))
    })
}

fn collect_explicit_file_candidates(
    workspace: &str,
    folder: &str,
    has_prefix: bool,
    query: &str,
) -> Option<Vec<(String, String)>> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        if !has_prefix || folder == workspace {
            return None;
        }
        let rel = path::below(workspace, folder)?;
        return Some(vec![(rel.to_owned(), folder.to_owned())]);
    }
    let ws_root = workspace.trim_end_matches('/');
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for raw_token in trimmed.split(|c: char| c.is_whitespace() || c == ',') {
        if raw_token.is_empty() {
            continue;
        }
        if raw_token.contains(['*', '?', '[', ']', '{', '}', '\0']) {
            return None;
        }
        let normalized = raw_token.replace('\\', "/");
        if normalized.starts_with('/')
            || normalized.starts_with('~')
            || normalized.contains("://")
            || normalized.ends_with('/')
        {
            return None;
        }
        if normalized.split('/').any(|part| part == "..") {
            return None;
        }
        let mut rel_tok = normalized.as_str();
        while let Some(rest) = rel_tok.strip_prefix("./") {
            rel_tok = rest;
        }
        if rel_tok.is_empty() || rel_tok == "." {
            return None;
        }
        let abs = path::absolute(&format!("{ws_root}/{rel_tok}")).ok()?;
        if abs == workspace || !within(workspace, &abs) || !within(folder, &abs) {
            return None;
        }
        let rel = path::below(workspace, &abs)?.to_owned();
        if rel_tok != rel {
            return None;
        }
        if seen.insert(abs.clone()) {
            candidates.push((rel, abs));
        }
    }
    if candidates.is_empty() {
        return None;
    }
    candidates.truncate(MAX_CONFIRM);
    Some(candidates)
}

fn indexed_candidates<'a>(
    search: &WorkspaceCodeSearch,
    query: &str,
    under: &str,
    scope: &'a Scope<'_>,
) -> Vec<&'a str> {
    let admitted = scope.admitted_paths(search);
    if query.is_empty() {
        admitted.iter().map(String::as_str).collect()
    } else {
        select_paths(admitted, query, under)
    }
}

pub(super) fn refresh_candidate_paths(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    scope: &Scope<'_>,
) -> Vec<String> {
    let query = args.query.trim();
    let under = scope.prefix.unwrap_or_default();
    if let Ok(Some(kind)) = args.diff_kind() {
        let tokens = query_paths(query, under);
        return diff::refresh_candidate_paths(search, kind, scope)
            .into_iter()
            .filter(|path| query.is_empty() || tokens.iter().any(|token| token.matches(path)))
            .take(SEARCH_CANDIDATES)
            .collect();
    }
    indexed_candidates(search, query, under, scope)
        .into_iter()
        .take(SEARCH_CANDIDATES)
        .map(str::to_owned)
        .collect()
}

pub(crate) fn skeleton(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    under: &str,
    scope: &Scope<'_>,
) -> Answer {
    let query = args.query.trim();
    let changed;
    let mut candidates: Vec<&str> = if let Ok(Some(kind)) = args.diff_kind() {
        let text = match diff::resolve_diff(search, kind, scope) {
            Ok(text) => text,
            Err(msg) => return Answer::plain(msg),
        };
        changed = diff::diff_changed_paths(search, &text, scope);
        if changed.is_empty() {
            return Answer::plain(format!("No in-scope {} changed files found.", kind.label()));
        }
        // A query narrows the diff without reordering it.
        let tokens = query_paths(query, under);
        changed
            .iter()
            .map(String::as_str)
            .filter(|path| query.is_empty() || tokens.iter().any(|token| token.matches(path)))
            .collect()
    } else {
        indexed_candidates(search, query, under, scope)
    };

    let limit = args.display_limit();
    // Keep the display batch in the answer cache. Check additional candidates in
    // a bounded scratch cache so only readable files can contribute to the count.
    candidates.truncate(MAX_CONFIRM);
    let (first, rest) = candidates.split_at(limit.min(candidates.len()));
    scope.confirm(search, first.iter().copied());
    let extra = Scope::new(scope.prefix, scope.gone, scope.policy, scope.fs).with_glob(scope.glob);
    let known = scope.read_back.borrow();
    extra.confirm(
        search,
        rest.iter()
            .copied()
            .filter(|path| !known.contains_key(*path)),
    );
    candidates.retain(|path| {
        scope.allows(search, path) && (scope.read_back_ok(path) || extra.read_back_ok(path))
    });
    let omitted = candidates.len().saturating_sub(limit);
    candidates.truncate(limit);
    if candidates.is_empty() {
        let (text, provenance) =
            scope.capture(|| enoent::skeleton_no_match(search, args, under, scope));
        return Answer::of(text, provenance);
    }

    let mut out = Answer::default();
    let note = if omitted > 0 {
        format!("... ({omitted} more files omitted by limit)\n")
    } else {
        String::new()
    };
    let budget = SKELETON_MAX_BYTES - note.len();
    for path in candidates {
        let room = budget.saturating_sub(out.len());
        let (file, provenance) = scope.capture(|| render_file(search, under, path, scope, room));
        out.push(file, provenance);
        if out.len() > budget {
            let trailer = format!("... (truncated at {SKELETON_MAX_BYTES} bytes)\n");
            out.cut_to_lines(budget - trailer.len());
            out.push_str(&trailer);
            break;
        }
    }
    out.push_str(&note);
    out
}

struct QueryPath {
    raw: String,
    under: Option<String>,
}

impl QueryPath {
    fn matches(&self, path: &str) -> bool {
        below_prefix(path, &self.raw)
            || self.under.as_deref().is_some_and(|p| below_prefix(path, p))
    }
}

fn query_paths(query: &str, under: &str) -> Vec<QueryPath> {
    let under = under.trim_end_matches('/');
    query
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter_map(|token| {
            let normalized = token.replace('\\', "/");
            let raw = normalized.trim_start_matches("./").trim_end_matches('/');
            (!raw.is_empty()).then(|| QueryPath {
                raw: raw.to_owned(),
                under: (!under.is_empty()).then(|| format!("{under}/{raw}")),
            })
        })
        .collect()
}

/// Exact files take precedence over directories. Resolve only against the sorted,
/// admitted paths, keeping the first occurrence across overlapping selections.
fn select_paths<'a>(admitted: &'a [String], query: &str, under: &str) -> Vec<&'a str> {
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    let exact = |name: &str| {
        admitted
            .binary_search_by(|p| p.as_str().cmp(name))
            .ok()
            .map(|i| &admitted[i])
    };
    for token in query_paths(query, under) {
        if let Some(path) = exact(&token.raw).or_else(|| token.under.as_deref().and_then(exact)) {
            if seen.insert(path) {
                paths.push(path.as_str());
            }
        } else {
            for path in admitted {
                if token.matches(path) && seen.insert(path) {
                    paths.push(path.as_str());
                }
            }
        }
    }
    paths
}

fn symbol_signature(path: &str, sym: &SymbolDef, lines: &[&str]) -> Option<String> {
    let start = sym.start_line.saturating_sub(1);
    let first = lines
        .get(start)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())?;
    let ext = path.rsplit('.').next().unwrap_or_default();
    let stacked = ext.eq_ignore_ascii_case("wgsl") && first.starts_with('@');
    let rpc = ext.eq_ignore_ascii_case("proto")
        && sym.kind == SymbolKind::Rpc
        && !first.contains([';', '{']);
    if sym.start_line >= sym.end_line || !(stacked || rpc) {
        return Some(first.to_owned());
    }
    let mut parts = Vec::new();
    for line in lines[start..sym.end_line.min(lines.len())]
        .iter()
        .map(|s| s.trim())
        .take_while(|s| !s.is_empty())
        .take(if stacked { 6 } else { 4 })
    {
        if let Some(end) = line.find(['{', ';']) {
            parts.push(&line[..=end]);
            break;
        }
        parts.push(line);
        if stacked
            && (!line.starts_with('@')
                || line.split_whitespace().any(|word| {
                    matches!(
                        word,
                        "fn" | "struct" | "alias" | "const" | "override" | "var"
                    ) || word.starts_with("var<")
                }))
        {
            break;
        }
    }
    Some(
        parts
            .iter()
            .flat_map(|line| line.split_whitespace())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn format_symbol_line(path: &str, sym: &SymbolDef, lines: &[&str]) -> String {
    let mut line = format!("  L{}", sym.start_line);
    if sym.start_line != sym.end_line {
        let _ = write!(line, "-{}", sym.end_line);
    }
    let _ = write!(line, " {} {}", kind_label(sym.kind), sym.name);
    if let Some(sig) = symbol_signature(path, sym, lines) {
        line.push_str(": ");
        line.push_str(&sig);
    }
    format::clip(&line, LINE_BYTES).into_owned()
}

/// The outline of `path`, given up once past `budget` bytes for the caller to cut.
fn render_file(
    search: &WorkspaceCodeSearch,
    under: &str,
    path: &str,
    scope: &Scope<'_>,
    budget: usize,
) -> String {
    let mut out = String::new();
    let content = search.file_content(path);
    let lines: Vec<_> = content.as_deref().unwrap_or_default().lines().collect();
    let shown = scope.shown(PathRole::Primary, under, path);
    let mut symbols = search.symbols_in(path).into_owned();
    if symbols.is_empty() {
        let _ = writeln!(out, "{shown} ({} lines, no indexed symbols)", lines.len());
        return out;
    }
    let _ = writeln!(out, "{shown} ({} lines)", lines.len());
    symbols.sort_unstable_by(|a, b| {
        (a.start_line, a.end_line, &a.name).cmp(&(b.start_line, b.end_line, &b.name))
    });
    for sym in symbols {
        if out.len() > budget {
            break;
        }
        let _ = writeln!(out, "{}", format_symbol_line(path, &sym, &lines));
    }
    out
}

fn kind_label(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Function => "fn",
        SymbolKind::Struct => "struct",
        SymbolKind::Enum => "enum",
        SymbolKind::Trait => "trait",
        SymbolKind::Impl => "impl",
        SymbolKind::Type => "type",
        SymbolKind::Const => "const",
        SymbolKind::Module => "mod",
        SymbolKind::Class => "class",
        SymbolKind::Interface => "interface",
        SymbolKind::Message => "message",
        SymbolKind::Service => "service",
        SymbolKind::Rpc => "rpc",
        SymbolKind::Variant => "variant",
    }
}
