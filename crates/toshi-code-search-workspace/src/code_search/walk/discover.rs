//! Listing-only workspace discovery, zero-list ignore loading, and parallel selective indexing
//! shared by cold-start fast paths.

use std::collections::{BTreeSet, HashMap, VecDeque};

use crate::ReadPolicy;

use super::super::{WorkspaceCodeSearch, is_same_or_descendant};
use super::super::engine::ast::clear_thread_parsers;
use super::super::engine::is_denied_secret_path;
use super::super::walk_ignore::{
    load_nested_gitignore, load_nested_ignore, load_root_git_exclude, load_root_ignore,
};
use super::parse::{ParseInput, ParsePool, prepare_all};
use super::{
    GIT_DIR, GITIGNORE, IGNORE, IndexStats, LIST_BATCH, MAX_DEPTH, WALK_CANCELLED, answered, child,
    fs_error, is_junk_dir, is_obvious_binary_ext, skip,
};
use crate::pack::fs::{Fs, Stat};
use crate::pack::{path, sandbox_fs};

/// Result of a listing-only workspace discovery pass ([`WorkspaceCodeSearch::discover_files_with_cancel`]).
pub(crate) struct DiscoveredWorkspace {
    /// Non-ignored, policy-allowed, non-secret, non-obvious-binary regular file candidates as
    /// `(workspace_relative_path, absolute_path)` in deterministic breadth-first listing order.
    pub(crate) files: Vec<(String, String)>,
    /// Cached `list_batch` responses keyed by directory path while discovered file count remained
    /// below the lazy-search threshold, so a below-threshold fallback avoids duplicate `list()` calls.
    pub(crate) cached_lists: HashMap<String, Vec<Stat>>,
}

struct ParserCleanupGuard;

impl Drop for ParserCleanupGuard {
    fn drop(&mut self) {
        clear_thread_parsers();
    }
}

impl WorkspaceCodeSearch {
    /// Walk directory names breadth-first via `fs.list_batch`, applying the same root/nested ignore
    /// files, junk-dir filters, secret-path denials, obvious-binary skips, and `ReadPolicy` checks
    /// as [`WorkspaceCodeSearch::index_workspace`], without calling `stat` or `read` on source files.
    ///
    /// Stops once `max_files` candidates have been discovered or when `is_cancelled()` returns true.
    pub(crate) fn discover_files_with_cancel(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        max_files: usize,
        cache_listings_below: usize,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<DiscoveredWorkspace, String> {
        let root = self.workspace_root.clone();
        self.discover_from(
            fs,
            policy,
            &root,
            false,
            max_files,
            cache_listings_below,
            is_cancelled,
        )
    }

    /// Subtree-scoped sibling of [`Self::discover_files_with_cancel`]: reads only the workspace
    /// root `.gitignore` (matching [`WorkspaceCodeSearch::index_subtree`]) and walks exclusively
    /// `folder`, never listing the workspace root, sibling directories, or `.git/` metadata.
    /// Returned paths are workspace-relative.
    pub(crate) fn discover_subtree_files_with_cancel(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        folder: &str,
        max_files: usize,
        cache_listings_below: usize,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<DiscoveredWorkspace, String> {
        self.discover_from(
            fs,
            policy,
            folder,
            true,
            max_files,
            cache_listings_below,
            is_cancelled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn discover_from(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        start_folder: &str,
        subtree_only: bool,
        max_files: usize,
        cache_listings_below: usize,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<DiscoveredWorkspace, String> {
        self.reset_empty();
        if is_cancelled() {
            return Err(WALK_CANCELLED.to_owned());
        }
        sandbox_fs::check_read(policy, start_folder).map_err(|error| error.to_string())?;
        let rules = self.read_gitignore(fs, policy);
        self.gitignore_unreadable = rules.is_err();
        rules?;

        let mut folders: VecDeque<(String, usize)> =
            VecDeque::from([(start_folder.to_owned(), 0usize)]);
        let mut files: Vec<(String, String)> = Vec::new();
        let mut cached_lists: HashMap<String, Vec<Stat>> = HashMap::new();
        let mut caching = cache_listings_below > 0;
        let mut stats = IndexStats::default();

        while !folders.is_empty() && files.len() < max_files {
            if is_cancelled() {
                return Err(WALK_CANCELLED.to_owned());
            }
            let mut wave = Vec::new();
            while wave.len() < LIST_BATCH
                && let Some((folder, depth)) = folders.pop_front()
            {
                if sandbox_fs::check_read(policy, &folder).is_ok() {
                    wave.push((folder, depth));
                }
            }
            if wave.is_empty() {
                continue;
            }
            let paths: Vec<&str> = wave.iter().map(|(folder, _)| folder.as_str()).collect();
            let listings = answered(fs.list_batch(&paths), paths.len())?;
            if is_cancelled() {
                return Err(WALK_CANCELLED.to_owned());
            }
            for ((folder, depth), listing) in wave.iter().zip(listings) {
                if is_cancelled() {
                    return Err(WALK_CANCELLED.to_owned());
                }
                let mut entries = match listing {
                    Ok(entries) => {
                        if caching {
                            cached_lists.insert(folder.clone(), entries.clone());
                        }
                        entries
                    }
                    Err(error) if folder != start_folder => {
                        skip(&mut stats, error)?;
                        continue;
                    }
                    Err(_error)
                        if subtree_only
                            && fs
                                .stat(start_folder)
                                .is_ok_and(|st| st.is_some_and(|e| !e.dir)) =>
                    {
                        // Single-file path_prefix: let cold_subtree_answer index the file directly.
                        return Ok(DiscoveredWorkspace {
                            files: Vec::new(),
                            cached_lists: HashMap::new(),
                        });
                    }
                    Err(error) => return Err(fs_error(error)),
                };
                entries.sort_by(|a, b| a.path.cmp(&b.path));
                let named = |name: &str, is_dir: bool| {
                    entries
                        .iter()
                        .filter(|e| e.dir == is_dir)
                        .filter_map(|e| child(folder, &e.path))
                        .find(|at| at.rsplit('/').next() == Some(name))
                };
                if !subtree_only && folder == &self.workspace_root {
                    if named(GIT_DIR, true).is_some() {
                        load_root_git_exclude(self, fs, policy, &mut stats)?;
                    }
                    if let Some(ignore_at) = named(IGNORE, false) {
                        load_root_ignore(self, fs, policy, &ignore_at, &mut stats)?;
                    }
                } else if let Ok(folder_rel) = self.relative(folder) {
                    if let Some(gi_at) = named(GITIGNORE, false) {
                        load_nested_gitignore(self, fs, policy, &folder_rel, &gi_at, &mut stats)?;
                    }
                    if let Some(ignore_at) = named(IGNORE, false) {
                        load_nested_ignore(self, fs, policy, &folder_rel, &ignore_at, &mut stats)?;
                    }
                }
                for entry in &entries {
                    let Some(at) = child(folder, &entry.path) else {
                        continue;
                    };
                    let rel = self.relative(&at)?;
                    if self.ignored(&rel, entry.dir) || (entry.dir && is_junk_dir(&rel)) {
                        continue;
                    }
                    if sandbox_fs::check_read(policy, &at).is_err()
                        || (!entry.dir && is_denied_secret_path(&rel))
                    {
                        continue;
                    }
                    if entry.dir {
                        if *depth < MAX_DEPTH {
                            folders.push_back((at, depth + 1));
                        }
                    } else {
                        if is_obvious_binary_ext(&rel) || entry.size > self.max_file_bytes as u64 {
                            continue;
                        }
                        files.push((rel, at));
                        if caching && files.len() >= cache_listings_below {
                            caching = false;
                            cached_lists.clear();
                        }
                        if files.len() >= max_files {
                            break;
                        }
                    }
                }
                if files.len() >= max_files {
                    break;
                }
            }
        }
        if is_cancelled() {
            return Err(WALK_CANCELLED.to_owned());
        }
        Ok(DiscoveredWorkspace {
            files,
            cached_lists,
        })
    }

    /// Load root `.gitignore`, plus in-lease ignore files along ancestor directories of `rel_paths`,
    /// using only `stat`/`read` probes — zero `list()` calls.
    ///
    /// When `leased_prefix` is `None` (whole workspace leased), root `.ignore`, `.git/info/exclude`,
    /// and all ancestor nested `.gitignore`/`.ignore` files are probed. When `leased_prefix` is
    /// `Some(prefix)`, only nested `.gitignore`/`.ignore` files at or below `prefix` are probed so
    /// no sibling or parent outside the caller's lease is ever touched.
    pub(crate) fn load_ignore_files_for_paths(
        &mut self,
        fs: &dyn Fs,
        policy: Option<&ReadPolicy>,
        rel_paths: &[String],
        leased_prefix: Option<&str>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        if is_cancelled() {
            return Err(WALK_CANCELLED.to_owned());
        }
        let rules = self.read_gitignore(fs, policy);
        self.gitignore_unreadable = rules.is_err();
        rules?;

        enum ProbeKind {
            RootExclude,
            RootIgnore,
            NestedGitignore(String),
            NestedIgnore(String),
        }

        let root = self.workspace_root.trim_end_matches('/').to_owned();
        let mut probes: Vec<(ProbeKind, String)> = Vec::new();
        let mut maybe_push = |kind: ProbeKind, at: String| {
            if sandbox_fs::check_read(policy, &at).is_ok() {
                probes.push((kind, at));
            }
        };
        if leased_prefix.is_none() {
            maybe_push(
                ProbeKind::RootExclude,
                format!("{root}/{GIT_DIR}/info/exclude"),
            );
            maybe_push(ProbeKind::RootIgnore, format!("{root}/{IGNORE}"));
        }

        let mut ancestor_dirs: BTreeSet<&str> = BTreeSet::new();
        for rel in rel_paths {
            for (slash, _) in rel.match_indices('/') {
                if slash > 0 {
                    let dir = &rel[..slash];
                    if leased_prefix.is_none_or(|prefix| is_same_or_descendant(dir, prefix)) {
                        ancestor_dirs.insert(dir);
                    }
                }
            }
        }
        for dir in ancestor_dirs {
            maybe_push(
                ProbeKind::NestedGitignore(dir.to_owned()),
                format!("{root}/{dir}/{GITIGNORE}"),
            );
            maybe_push(
                ProbeKind::NestedIgnore(dir.to_owned()),
                format!("{root}/{dir}/{IGNORE}"),
            );
        }
        if probes.is_empty() {
            return Ok(());
        }
        if is_cancelled() {
            return Err(WALK_CANCELLED.to_owned());
        }
        let probe_refs: Vec<&str> = probes.iter().map(|(_, at)| at.as_str()).collect();
        let stat_results = answered(fs.stat_batch(&probe_refs), probe_refs.len())?;
        if is_cancelled() {
            return Err(WALK_CANCELLED.to_owned());
        }
        let mut stats = IndexStats::default();
        for ((kind, at), stat_res) in probes.into_iter().zip(stat_results) {
            if is_cancelled() {
                return Err(WALK_CANCELLED.to_owned());
            }
            let Ok(Some(stat)) = stat_res else {
                if let Err(err) = stat_res
                    && err.kind == crate::FsErrorKind::Cancelled
                {
                    return Err(WALK_CANCELLED.to_owned());
                }
                continue;
            };
            if stat.dir || path::absolute(&stat.path).ok().as_deref() != Some(at.as_str()) {
                continue;
            }
            match kind {
                ProbeKind::RootExclude => load_root_git_exclude(self, fs, policy, &mut stats)?,
                ProbeKind::RootIgnore => load_root_ignore(self, fs, policy, &at, &mut stats)?,
                ProbeKind::NestedGitignore(dir) => {
                    load_nested_gitignore(self, fs, policy, &dir, &at, &mut stats)?
                }
                ProbeKind::NestedIgnore(dir) => {
                    load_nested_ignore(self, fs, policy, &dir, &at, &mut stats)?
                }
            }
        }
        Ok(())
    }

    /// Parse and insert an explicit subset of already-read files in parallel using the shared
    /// [`ParsePool`] and parse cache, marking this workspace as partial (`last_walk_capped = true`)
    /// so caller checks never certify completeness over a partial subset.
    pub(crate) fn index_prepared_files_with_cancel(
        &mut self,
        files: Vec<ParseInput>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<usize, String> {
        let _cleanup = ParserCleanupGuard;
        if is_cancelled() {
            return Err(WALK_CANCELLED.to_owned());
        }
        let mut pool: Option<ParsePool> = None;
        let mut timed_out = false;
        let prepared = prepare_all(
            &mut pool,
            self.parse_cache.as_ref(),
            self.max_file_bytes,
            super::WalkMode::Ephemeral,
            &files,
            &mut timed_out,
        )?;
        if is_cancelled() {
            return Err(WALK_CANCELLED.to_owned());
        }
        let mut stats = IndexStats::default();
        for item in prepared {
            self.insert_walk_prepared(item, &mut stats);
        }
        self.last_walk_capped = true;
        Ok(self.index.len())
    }
}
