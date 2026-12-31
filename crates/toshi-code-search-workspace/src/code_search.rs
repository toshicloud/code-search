//! A live [`CodeSearchIndex`] held to a workspace root, the session's `ReadPolicy` and the root `.gitignore`.
//!
//! Walks use only [`Fs`] and skip paths outside the root, denied by policy or reported elsewhere.
//! A [`crate::pack::fs::Stat`] or listing exposes a link only if it reports the target path. Otherwise the kernel
//! enforces confinement by canonicalizing every effect's path ([`crate::pack::fs`]).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Arc;

#[cfg(test)]
use crate::FsError;
use crate::ReadPolicy;
pub use engine::graph::{
    MAX_TRANSITIVE_DEPTH, TRANSITIVE_CALLEES_NOTE, TRANSITIVE_CALLERS_NOTE, TransitiveCalleeEdge,
    TransitiveCalleesReport,
};
pub use engine::{
    AstFileAnalysis, AstLang, CallerCheckReport, CallerResolve, CallerTarget, CompilerEdge,
    CompilerEdgeKind, ConfidenceTier, DEFAULT_MAX_SITES_PER_SYMBOL, DependentFile, DirGroupCount,
    DocClass, EdgeSource, FileDiff, FileImpactReport, FrontierReason, FrontierSite, GraphCaps,
    GraphEdge, Implementer, LevelOpen, MAX_SCIP_BYTES, MultiLevelCallerCheck, ReachingTest,
    ReachingTests, RemovedSymbolImpact, RemovedSymbolsReport, SearchHit, ShapedSearch, StoppedHub,
    SurvivingSite, SurvivingSiteKind, SymbolDef, SymbolGraph, SymbolKind, SymbolLocation, TestHop,
    TraitDispatch, TransitiveCallerEdge, TransitiveCallersReport, classify_search, is_docs_path,
    run_multilevel, verify_call_line_fresh,
};
pub use engine::{
    CodeSearchIndex, analyze_file,
    ast::{ImportEntry, IndexedSymbol, RefSite},
    is_c_header, is_test_path,
};
use toshi_code_search::engine::{self, PreparedDoc};

use crate::pack::fs::Fs;
#[cfg(test)]
use crate::pack::fs::Stat;
use crate::pack::{path, sandbox_fs};
use crate::parse_cache::{MerkleManifest, ParseBlobStore, content_hash_hex};

mod cache;
mod cochange;
mod denied_cache;
pub mod trigram_grep;
mod walk;
mod walk_ignore;
mod walk_reopen;
pub use cache::{
    CODE_SEARCH_CACHE_MAX_BYTES, CODE_SEARCH_CACHE_WORKSPACES, CodeSearchCache, PrewarmCoordinator,
};
pub(crate) use cache::{ColdWalkFlight, ColdWalkGuard, CoveringWait, FlightTarget};
pub use cochange::{
    CochangeIndex, CochangePeer, CommitIntentHit, MAX_ALSO_CHANGED, MIN_CO_COUNT, MIN_JACCARD,
};
use denied_cache::Lead;
pub use denied_cache::{EditPrep, PreparedChange, PreparedEdit};
#[cfg(test)]
use walk::READ_CHUNK;
use walk::{GITIGNORE, empty_index};
pub use walk::{IndexStats, WALK_CANCELLED, is_walk_cancelled};
pub(crate) use walk::{is_junk_dir, is_obvious_binary_ext, parse_sha256_digest};

/// The largest file indexed unless [`WorkspaceCodeSearch::with_max_file_bytes`] says otherwise.
pub const DEFAULT_MAX_FILE_BYTES: usize = 1024 * 1024;

/// The most files a walk indexes unless [`WorkspaceCodeSearch::with_index_limits`] says otherwise.
pub const DEFAULT_MAX_INDEXED_FILES: usize = 25_000;

/// The most bytes of text a walk indexes unless [`WorkspaceCodeSearch::with_index_limits`] says otherwise.
pub const DEFAULT_MAX_INDEXED_BYTES: usize = 128 * 1024 * 1024;

/// The id a workspace's manifest is saved under: its root's hash for a walk no policy scoped, else one of the root and
/// the policy's [`sandbox_fs::policy_partition`].
pub fn manifest_id(workspace_root: &str, partition: Option<&str>) -> String {
    match partition {
        None => content_hash_hex(workspace_root.as_bytes()),
        Some(partition) => {
            content_hash_hex(format!("policy\0{partition}\0{workspace_root}").as_bytes())
        }
    }
}

/// The shard lineage of the repository `repo_id` for one policy partition, so a walk only ever finds shards sealed
/// under its own policy.
pub fn partitioned_lineage(repo_id: String, partition: Option<&str>) -> String {
    match partition {
        None => repo_id,
        Some(partition) => content_hash_hex(format!("lineage\0{partition}\0{repo_id}").as_bytes()),
    }
}

/// `Ok` where `target`, the path a backend reports for an entry, folds to a place below `root`.
pub fn check_target_contained(root: &str, target: &str) -> Result<(), String> {
    let folded = path::absolute(target)?;
    match path::below(root, &folded) {
        Some(rel) if !rel.is_empty() => Ok(()),
        _ => Err(format!("{target}: outside the workspace {root}")),
    }
}

/// Whether the root-relative `path` is `ancestor` or lies below it, a whole path segment at a time: `agent/ker`
/// is never below `agent/kernel`.
pub(crate) fn is_same_or_descendant(path: &str, ancestor: &str) -> bool {
    path == ancestor
        || path
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// A root-relative folder without leading or trailing slashes, `""` for the root.
fn normalize_prefix(prefix: &str) -> &str {
    prefix.trim_matches('/')
}

/// Where an edited file leads now, as [`edited_target`] finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditedTarget {
    /// The backend reports it at its own path, below the root, and the policy lets it be read.
    Here,
    /// It is gone.
    Gone,
    /// The backend reports it somewhere else (outside the root, or a link to another place below it), or the
    /// policy refuses the place it reports.
    Elsewhere(String),
    /// The backend could not say.
    Unknown(String),
}

/// Ask `fs` where the edited file at `resolved`, a folded path below `root`, leads now, before its text is read
/// or shown to anyone: one `stat`, its reported path held to `root` ([`check_target_contained`]), to `resolved`
/// itself and to `policy`.
pub fn edited_target(
    fs: &dyn Fs,
    root: &str,
    resolved: &str,
    policy: Option<&ReadPolicy>,
) -> EditedTarget {
    let stat = match fs.stat(resolved) {
        Ok(Some(stat)) => stat,
        Ok(None) => return EditedTarget::Gone,
        Err(error) => return EditedTarget::Unknown(error.to_string()),
    };
    let target = check_target_contained(root, &stat.path)
        .and_then(|()| path::absolute(&stat.path))
        .and_then(|target| {
            sandbox_fs::check_read(policy, &target).map_err(|error| error.to_string())?;
            Ok(target)
        });
    match target {
        Ok(target) if target == resolved => EditedTarget::Here,
        Ok(_) => EditedTarget::Elsewhere(format!("{resolved}: a link that leads elsewhere")),
        Err(error) => EditedTarget::Elsewhere(error),
    }
}

/// A search index over the files below one workspace root. Paths in hits are relative to that root.
pub struct WorkspaceCodeSearch {
    index: CodeSearchIndex,
    workspace_root: String,
    gitignore: walk_ignore::IgnoreStack,
    /// The matcher was read from the root `.gitignore`, so it goes when that file does.
    gitignore_from_file: bool,
    max_file_bytes: usize,
    /// The most files a walk indexes; one past it stops the walk with [`IndexStats::capped`].
    pub(super) max_indexed_files: usize,
    /// The most bytes of text a walk indexes, held as `max_indexed_files` is.
    pub(super) max_indexed_bytes: usize,
    /// The last walk stopped at a limit ([`IndexStats::capped`]), so what it indexed is only part of what it walked.
    pub(super) last_walk_capped: bool,
    /// The relative paths in `index`, which can't list them itself.
    files: BTreeSet<String>,
    /// The relative paths the last walk found leading somewhere else; nothing at or below them is taken.
    escaped: BTreeSet<String>,
    /// Keep old rules and suspend indexing until the changed root `.gitignore` can be read or is deleted.
    gitignore_unreadable: bool,
    /// A full [`WorkspaceCodeSearch::index_workspace`] has succeeded.
    workspace_indexed: bool,
    /// The root-relative folders merged in whole ([`WorkspaceCodeSearch::merge_cold_subtree_at`]), none below another.
    indexed_subtrees: BTreeSet<String>,
    /// An edit, ignore rule or dropped file invalidated a concurrent walk.
    touched: bool,
    /// [`WorkspaceCodeSearch::install_prewarmed`] supplied a walk without the session's backend or policy.
    prewarmed: bool,
    /// Where parses are kept by content, so another worktree holding the same bytes parses nothing again.
    parse_cache: Option<Arc<dyn ParseBlobStore>>,
    /// The manifest of the last full walk, set only where a `parse_cache` is.
    last_manifest: Option<LazyManifest>,
    cache_hits: usize,
    cache_misses: usize,
    /// Bumped by every change to the index, so nothing cached under it outlives what it was made from.
    generation: u64,
    /// Changes that invalidate a concurrent cold walk, excluding clean subtree merges.
    mutation_generation: u64,
    /// The policy-denied indexed paths, by `generation` and policy read digest.
    denied_cache: denied_cache::DeniedSetCache,
    /// Where this index keeps its immutable base shards, by key.
    pub(crate) shard_store: Option<Arc<dyn crate::shard_store::IndexShardStore>>,
    pub(crate) git_history: Option<Arc<dyn crate::git_history::GitHistoryProvider>>,
    pub(crate) cochange: cochange::CochangeCache,
    /// The [`sandbox_fs::policy_partition`] of the policy the last full walk ran under: what it saves and reopens is
    /// kept apart from every other policy's.
    partition: Option<String>,
}

/// A saved manifest held unloaded until first read, verified against its saved `root_hash`.
struct LazyManifest {
    root_hash: String,
    cached: std::sync::OnceLock<MerkleManifest>,
}

impl WorkspaceCodeSearch {
    /// An empty index over `workspace_root`, an absolute path.
    pub fn new(workspace_root: &str) -> Result<Self, String> {
        Self::with_max_file_bytes(workspace_root, DEFAULT_MAX_FILE_BYTES)
    }

    /// [`WorkspaceCodeSearch::new`] leaving out any file larger than `max_file_bytes`.
    pub fn with_max_file_bytes(
        workspace_root: &str,
        max_file_bytes: usize,
    ) -> Result<Self, String> {
        Ok(Self {
            index: empty_index(max_file_bytes),
            workspace_root: path::absolute(workspace_root)?,
            gitignore: walk_ignore::IgnoreStack::default(),
            gitignore_from_file: false,
            max_file_bytes,
            max_indexed_files: DEFAULT_MAX_INDEXED_FILES,
            max_indexed_bytes: DEFAULT_MAX_INDEXED_BYTES,
            last_walk_capped: false,
            files: BTreeSet::new(),
            escaped: BTreeSet::new(),
            gitignore_unreadable: false,
            workspace_indexed: false,
            indexed_subtrees: BTreeSet::new(),
            touched: false,
            prewarmed: false,
            parse_cache: None,
            last_manifest: None,
            cache_hits: 0,
            cache_misses: 0,
            generation: 0,
            mutation_generation: 0,
            denied_cache: denied_cache::DeniedSetCache::default(),
            shard_store: None,
            git_history: None,
            cochange: cochange::CochangeCache::default(),
            partition: None,
        })
    }

    /// Stop a walk at `max_files` files or `max_bytes` bytes of text indexed, whichever comes first.
    #[must_use]
    pub fn with_index_limits(mut self, max_files: usize, max_bytes: usize) -> Self {
        self.max_indexed_files = max_files;
        self.max_indexed_bytes = max_bytes;
        self
    }

    /// The bytes of text the index holds now, counted live, so no edit, removal or merge leaves it stale.
    pub fn indexed_bytes(&self) -> usize {
        self.files
            .iter()
            .filter_map(|rel| self.index.file_raw_len(rel))
            .sum()
    }

    /// Approximate heap bytes: the index's own count plus the path strings this workspace keeps beside it.
    /// A fresh workspace computes `0`; an emptied one still counts the heap its index retains.
    pub fn estimated_heap_bytes(&self) -> usize {
        let mut total = self.index.estimated_heap_bytes();
        for set in [&self.files, &self.escaped, &self.indexed_subtrees] {
            total = total.saturating_add(
                set.iter()
                    .map(|s| s.capacity())
                    .fold(0usize, usize::saturating_add),
            );
        }
        total
    }

    /// Keep this index's parses in `store`, by content: a file whose bytes `store` holds a parse of is not parsed
    /// again. Bytes are still read only through [`Fs`] and the policy.
    #[must_use]
    pub fn with_parse_cache(mut self, store: Arc<dyn ParseBlobStore>) -> Self {
        self.parse_cache = Some(store);
        self
    }

    /// How many parses this index took from its store, and how many it made and stored, since it was made.
    pub fn cache_stats(&self) -> (usize, usize) {
        (self.cache_hits, self.cache_misses)
    }

    /// The manifest of the last full [`WorkspaceCodeSearch::index_workspace`], where there is a parse cache.
    pub fn last_manifest(&self) -> Option<&MerkleManifest> {
        let slot = self.last_manifest.as_ref()?;
        if let Some(m) = slot.cached.get() {
            return Some(m);
        }
        let manifest = self.parse_cache.as_ref()?.load_manifest(&manifest_id(
            &self.workspace_root,
            self.partition.as_deref(),
        ))?;
        if manifest.root_hash != slot.root_hash {
            return None;
        }
        Some(slot.cached.get_or_init(|| manifest))
    }

    /// Adopt a full walk of the same root and file limit only into an untouched, unindexed workspace.
    /// Otherwise return false without changes. This walk saw no session policy: check [`Self::is_prewarmed`]
    /// against the session folder ([`Self::discard_prewarmed`]) and filter hits with [`Self::readable_hits`].
    pub fn install_prewarmed(&mut self, built: WorkspaceCodeSearch) -> bool {
        if self.workspace_indexed
            || self.touched
            || !built.workspace_indexed
            || built.workspace_root != self.workspace_root
            || built.max_file_bytes != self.max_file_bytes
        {
            return false;
        }
        self.take_walk(built);
        self.indexed_subtrees.clear();
        self.prewarmed = true;
        true
    }

    /// Whether a session has yet to replace the walk from [`Self::install_prewarmed`].
    pub fn is_prewarmed(&self) -> bool {
        self.prewarmed
    }

    /// Clear all indexed state so the next search re-walks the workspace from scratch.
    pub fn reset(&mut self) {
        self.index = empty_index(self.max_file_bytes);
        self.files.clear();
        self.escaped.clear();
        self.gitignore.clear();
        self.gitignore_from_file = false;
        self.gitignore_unreadable = false;
        self.workspace_indexed = false;
        self.last_walk_capped = false;
        self.indexed_subtrees.clear();
        self.prewarmed = false;
        self.last_manifest = None;
        self.bump();
    }

    /// Whether workspace-relative `rel` is ignored by the currently loaded `.gitignore` rules.
    pub fn is_ignored_path(&self, rel: &str, dir: bool) -> bool {
        self.ignored(rel, dir)
    }

    /// Empty a pre-warmed index, so the next search indexes the workspace through the asking session instead.
    pub fn discard_prewarmed(&mut self) {
        if self.prewarmed {
            self.reset();
        }
    }

    /// Whether `folder`, a path a session works in, is the workspace root or lies below it.
    pub fn covers(&self, folder: &str) -> bool {
        path::absolute(folder).is_ok_and(|folder| {
            folder == self.workspace_root || path::below(&self.workspace_root, &folder).is_some()
        })
    }

    /// The `hits` whose files `policy` lets be read, in order.
    /// An indexed hit is answered from the denied set cached for this generation and policy.
    pub fn readable_hits(
        &self,
        hits: Vec<SearchHit>,
        policy: Option<&ReadPolicy>,
    ) -> Vec<SearchHit> {
        self.retain_readable(hits, policy)
    }

    /// Whether a full [`WorkspaceCodeSearch::index_workspace`] has succeeded.
    pub fn is_workspace_indexed(&self) -> bool {
        self.workspace_indexed
    }

    /// The store this index keeps its parses in, where there is one.
    pub fn parse_cache(&self) -> Option<Arc<dyn ParseBlobStore>> {
        self.parse_cache.clone()
    }

    /// Whether a search below `prefix`, a root-relative folder (`None` or `""` for the root), is answered here
    /// without a walk: the whole workspace is indexed, or a subtree walk holding `prefix` was merged in
    /// ([`WorkspaceCodeSearch::merge_cold_subtree_at`]) and no `.gitignore` change has dropped it since.
    pub fn covers_indexed_prefix(&self, prefix: Option<&str>) -> bool {
        if self.workspace_indexed {
            return true;
        }
        let Some(prefix) = prefix
            .map(normalize_prefix)
            .filter(|prefix| !prefix.is_empty())
        else {
            return false;
        };
        self.indexed_subtrees
            .iter()
            .any(|subtree| is_same_or_descendant(prefix, subtree))
    }

    /// Whether [`WorkspaceCodeSearch::merge_cold_subtree_at`] takes `built` at `prefix` from this index at
    /// `expected_gen`; checked under the same lock as the merge, so a caller refused keeps `built` to answer from.
    pub fn can_merge_subtree(&self, built: &Self, prefix: &str, expected_gen: u64) -> bool {
        !normalize_prefix(prefix).is_empty()
            && self.generation() == expected_gen
            && !self.workspace_indexed
            && !self.gitignore_unreadable
            && !built.gitignore_unreadable
            && !built.last_walk_capped
            && built.workspace_root == self.workspace_root
            && built.max_file_bytes == self.max_file_bytes
    }

    /// Take in `built`, a walk of the root-relative `prefix` alone ([`WorkspaceCodeSearch::index_subtree`] from
    /// [`WorkspaceCodeSearch::fresh_for_cold_walk`]) made from this index at `expected_gen`, beside what it already
    /// holds: what it held below `prefix` and `built` lacks goes, each file of `built` is upserted unless held with
    /// the same digest, and `prefix` is covered from then on ([`WorkspaceCodeSearch::covers_indexed_prefix`]). The
    /// index is still not counted as a full walk. Refused (`false`, and `self` as it was) where
    /// [`WorkspaceCodeSearch::can_merge_subtree`] refuses, so an edit taken in during the walk is never lost.
    pub fn merge_cold_subtree_at(&mut self, built: Self, prefix: &str, expected_gen: u64) -> bool {
        if !self.can_merge_subtree(&built, prefix, expected_gen) {
            return false;
        }
        let prefix = normalize_prefix(prefix);
        let mut next_mutation = self.mutation_generation;
        // Adopt fresh root `.gitignore` rules from the walk: if the walk read `.gitignore` from disk (or we had no
        // rules yet), replace our matcher and drop any now-ignored files; if `.gitignore` disappeared since an earlier
        // file-backed walk, drop the stale rules and prior subtree coverage so newly un-ignored files are re-walked.
        let mut built = built;
        if built.gitignore_from_file || (!self.gitignore.has_root() && built.gitignore.has_root()) {
            self.gitignore.adopt_root(&mut built.gitignore);
            self.gitignore_from_file = built.gitignore_from_file;
            let ignored: Vec<String> = self
                .files
                .iter()
                .filter(|rel| self.ignored(rel, false))
                .cloned()
                .collect();
            // A concurrent walk with older rules must not restore a file we drop here.
            if !ignored.is_empty() {
                next_mutation += 1;
            }
            for rel in ignored {
                self.drop_file(&rel);
            }
        } else if self.gitignore_from_file && !built.gitignore_from_file {
            next_mutation += 1;
            self.gitignore.clear_root();
            self.gitignore_from_file = false;
            self.indexed_subtrees.clear();
        }
        self.gitignore.merge_nested_under(prefix, built.gitignore);
        let stale: Vec<String> = self
            .files
            .iter()
            .filter(|rel| is_same_or_descendant(rel, prefix) && !built.files.contains(*rel))
            .cloned()
            .collect();
        for rel in stale {
            self.drop_file(&rel);
        }
        self.escaped
            .retain(|rel| !is_same_or_descendant(rel, prefix) || built.escaped.contains(rel));
        self.escaped.extend(built.escaped);
        let mut merge_capped = false;
        if self.files.is_empty() {
            // Nothing held: the walk's index is taken whole, with nothing parsed again.
            self.index = built.index;
            self.files = built.files;
        } else {
            let mut current_bytes = self.indexed_bytes();
            for rel in &built.files {
                if built
                    .index
                    .file_sha256_bytes(rel)
                    .is_some_and(|d| self.index.file_sha256_bytes(rel) == Some(d))
                {
                    continue;
                }
                if let Some(content) = built.index.file_content_arc(rel) {
                    let old_bytes = self.index.file_raw_len(rel).unwrap_or(0);
                    let kept_bytes = current_bytes.saturating_sub(old_bytes);
                    if (!self.files.contains(rel) && self.files.len() >= self.max_indexed_files)
                        || kept_bytes.saturating_add(content.len()) > self.max_indexed_bytes
                    {
                        // Past a limit: what is left of `built` stays out, so `prefix` is not covered below.
                        merge_capped = true;
                        break;
                    }
                    self.insert(rel.clone(), &content, None);
                    current_bytes = kept_bytes.saturating_add(content.len());
                }
            }
        }
        if !merge_capped
            && !self
                .indexed_subtrees
                .iter()
                .any(|subtree| is_same_or_descendant(prefix, subtree))
        {
            self.indexed_subtrees
                .retain(|subtree| !is_same_or_descendant(subtree, prefix));
            self.indexed_subtrees.insert(prefix.to_owned());
        }
        self.cache_hits += built.cache_hits;
        self.cache_misses += built.cache_misses;
        self.generation = self.generation.max(built.generation) + 1;
        // Internal removals and inserts belong to this walk, not to concurrent edits.
        self.mutation_generation = next_mutation;
        self.denied_cache.clear();
        true
    }

    /// The indexed text of the workspace-relative `path`, where it is indexed.
    pub fn file_content(&self, path: &str) -> Option<Cow<'_, str>> {
        self.index.file_content(path)
    }

    /// Whether the workspace-relative `path` is indexed, without reading its text.
    pub fn has_file(&self, path: &str) -> bool {
        self.index.has_file(path)
    }

    /// The folded workspace root.
    pub fn workspace_root(&self) -> &str {
        &self.workspace_root
    }

    /// The largest file size in bytes this index accepts.
    pub fn max_file_bytes(&self) -> usize {
        self.max_file_bytes
    }

    /// `raw_path`, resolved against the root when relative, where it lies below the root and `policy` lets it be
    /// read. This is lexical: it sees no link.
    pub fn validate_path(
        &self,
        raw_path: &str,
        policy: Option<&ReadPolicy>,
    ) -> Result<String, String> {
        let resolved = self.contained(raw_path)?;
        self.check_read_indexed(&resolved, policy)?;
        Ok(resolved)
    }

    /// Replace the ignore rules with those of `gitignore_text`, read at the root, and drop every indexed file
    /// they ignore. A line the matcher can't read is skipped, as git skips it.
    pub fn load_gitignore(&mut self, gitignore_text: &str) -> Result<(), String> {
        self.gitignore
            .set_root(&self.workspace_root, gitignore_text)?;
        self.touch();
        self.gitignore_from_file = false;
        self.gitignore_unreadable = false;
        // Files the old rules left out may be taken now: no subtree is whole until walked again.
        self.indexed_subtrees.clear();
        let ignored: Vec<String> = self
            .files
            .iter()
            .filter(|rel| self.ignored(rel, false))
            .cloned()
            .collect();
        for rel in ignored {
            self.drop_file(&rel);
        }
        Ok(())
    }

    /// Replace any old content at `path`. Return `Err` for refused paths and `Ok(false)` for ignored,
    /// binary or oversized files or unreadable root rules ([`Self::mark_gitignore_unreadable`]).
    /// Editing the root `.gitignore` immediately drops newly ignored files. This is lexical;
    /// [`Self::upsert_on_edit_checked`] also checks the backend's target.
    pub fn upsert_on_edit(
        &mut self,
        path: &str,
        content: &str,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        self.upsert_with(path, content, policy, None)
    }

    /// [`WorkspaceCodeSearch::upsert_on_edit`], committing `prepared`, made off-lock from the same path and
    /// content, where it is given instead of parsing here.
    fn upsert_with(
        &mut self,
        path: &str,
        content: &str,
        policy: Option<&ReadPolicy>,
        prepared: Option<PreparedDoc>,
    ) -> Result<bool, String> {
        let resolved = self.contained(path)?;
        let rel = self.relative(&resolved)?;
        self.touch();
        self.drop_file(&rel);
        sandbox_fs::check_read(policy, &resolved).map_err(|error| error.to_string())?;
        if self.leads_elsewhere(&rel) {
            return Err(format!("{resolved}: a link that leads elsewhere"));
        }
        if self.gitignore_unreadable && rel != GITIGNORE {
            return Ok(false);
        }
        if rel == GITIGNORE {
            self.load_gitignore(content)?;
            self.gitignore_from_file = true;
        } else if let Some(dir_rel) = rel.strip_suffix("/.gitignore") {
            self.gitignore.set_nested(dir_rel, content)?;
            let ignored: Vec<String> = self
                .files
                .iter()
                .filter(|f| is_same_or_descendant(f, dir_rel) && self.ignored(f, false))
                .cloned()
                .collect();
            for f in ignored {
                self.drop_file(&f);
            }
        }
        if self.ignored(&rel, false) || content.len() > self.max_file_bytes {
            return Ok(false);
        }
        Ok(self.insert_prepared(rel, content, prepared))
    }

    /// [`WorkspaceCodeSearch::upsert_on_edit`] after asking `fs` where `path` leads now. Where the backend reports
    /// it somewhere other than its own path (outside the root, or a link to another place below it) or the policy
    /// refuses that place, the file leaves the index, is held as leading elsewhere, and the edit is refused. A file
    /// that is gone leaves the index with `Ok(false)`. The policy is asked before `fs` is. While the root
    /// `.gitignore`'s rules can't be had, any other file leaves the index with `Ok(false)` and `fs` isn't asked.
    pub fn upsert_on_edit_checked(
        &mut self,
        fs: &dyn Fs,
        path: &str,
        content: &str,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        if !self.precheck_edit(path, Lead::Fs(fs), policy)? {
            return Ok(false);
        }
        self.upsert_on_edit(path, content, policy)
    }

    /// The first half of [`WorkspaceCodeSearch::upsert_on_edit_checked`], made before the file's text is read:
    /// `Ok(true)` where the edited file at `path` is still where it was ([`edited_target`]). A file that is gone
    /// leaves the index with `Ok(false)`; one that leads elsewhere, or that the policy refuses, leaves it and is
    /// held as leading elsewhere, with `Err`. The policy is asked before `fs` is. A root `.gitignore` that can't be
    /// had this way keeps its rules and suspends indexing ([`WorkspaceCodeSearch::mark_gitignore_unreadable`]).
    pub fn check_edited(
        &mut self,
        fs: &dyn Fs,
        path: &str,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        self.check_edited_with(path, Lead::Fs(fs), policy)
    }

    /// [`WorkspaceCodeSearch::check_edited`] of the folded `resolved` at `rel`, where `lead` is asked only after the
    /// policy lets `resolved` be read.
    fn check_edited_rel(
        &mut self,
        resolved: &str,
        rel: String,
        policy: Option<&ReadPolicy>,
        lead: Lead<'_>,
    ) -> Result<bool, String> {
        if let Err(error) = sandbox_fs::check_read(policy, resolved) {
            self.drop_file(&rel);
            return Err(error.to_string());
        }
        match lead.ask(&self.workspace_root, resolved, policy) {
            EditedTarget::Here => {
                self.escaped.remove(&rel);
                Ok(true)
            }
            EditedTarget::Gone => {
                self.remove_path(resolved);
                Ok(false)
            }
            EditedTarget::Elsewhere(error) => {
                self.drop_file(&rel);
                self.escaped.insert(rel);
                Err(error)
            }
            EditedTarget::Unknown(error) => {
                self.drop_file(&rel);
                Err(error)
            }
        }
    }

    /// Whether `path` is the root `.gitignore`, whose rules the index holds: a change that writes or deletes it
    /// goes before the others it makes, so they are held to the rules it leaves.
    pub fn is_gitignore(&self, path: &str) -> bool {
        self.contained(path)
            .and_then(|resolved| self.relative(&resolved))
            .is_ok_and(|rel| rel == GITIGNORE)
    }

    /// The root `.gitignore` changed and its new text can't be had (refused, leading elsewhere or unreadable), which
    /// is not its deletion: the rules held stay, and every other file an edit names leaves the index and isn't taken
    /// until the rules are read again ([`WorkspaceCodeSearch::load_gitignore`], an edit of the `.gitignore`) or the
    /// file is found deleted ([`WorkspaceCodeSearch::remove_path`]). So no file its new rules might ignore is taken.
    pub fn mark_gitignore_unreadable(&mut self) {
        self.touch();
        self.gitignore_unreadable = true;
        self.indexed_subtrees.clear();
    }

    /// Whether `raw_path`, resolved lexically against the root, is at or below a path found leading somewhere
    /// else: a file whose text must reach no server and no index, with no backend asked.
    pub fn is_known_escaped(&self, raw_path: &str) -> bool {
        self.contained(raw_path)
            .and_then(|resolved| self.relative(&resolved))
            .is_ok_and(|rel| self.leads_elsewhere(&rel))
    }

    /// Drop the deleted file at `path`; `true` where it was indexed. Deleting the root `.gitignore` drops its
    /// rules, so a file edited after it is taken again.
    pub fn remove_path(&mut self, path: &str) -> bool {
        let Ok(rel) = self
            .contained(path)
            .and_then(|resolved| self.relative(&resolved))
        else {
            return false;
        };
        if rel == GITIGNORE {
            if self.gitignore_from_file {
                self.gitignore.clear_root();
                self.gitignore_from_file = false;
            }
            self.gitignore_unreadable = false;
            self.indexed_subtrees.clear();
        } else if let Some(dir_rel) = rel.strip_suffix("/.gitignore")
            && self.gitignore.remove_nested(dir_rel)
        {
            self.indexed_subtrees
                .retain(|sub| !is_same_or_descendant(sub, dir_rel));
        }
        self.escaped.remove(&rel);
        self.drop_file(&rel)
    }

    /// The best `limit` files for `query`, best first; none while the root `.gitignore`'s rules can't be had,
    /// since its new rules may ignore any file indexed under the old ones.
    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.search(query, limit)
    }

    /// [`WorkspaceCodeSearch::search`] over only the files `allow_path` admits, each rejected before the cut to
    /// `limit`.
    pub fn search_filtered(
        &self,
        query: &str,
        limit: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<SearchHit> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.search_filtered(query, limit, allow_path)
    }

    /// [`WorkspaceCodeSearch::search_filtered`] over only the files `policy` also lets be read, as
    /// [`WorkspaceCodeSearch::readable_hits`] tells it.
    pub fn search_filtered_readable(
        &self,
        query: &str,
        limit: usize,
        policy: Option<&ReadPolicy>,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<SearchHit> {
        self.search_scoped_readable(query, limit, policy, DocClass::default(), allow_path)
    }

    /// [`WorkspaceCodeSearch::search_filtered_readable`] for a caller whose scope asks for the files of `asked`
    /// ([`CodeSearchIndex::search_scoped`]).
    pub fn search_scoped_readable(
        &self,
        query: &str,
        limit: usize,
        policy: Option<&ReadPolicy>,
        asked: DocClass,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<SearchHit> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        let readable = self.readable_by(policy);
        self.index.search_scoped(query, limit, asked, |path| {
            allow_path(path) && readable(path)
        })
    }

    /// Whether the indexed file at `rel` is generated code or a fixture.
    pub fn doc_class(&self, rel: &str) -> DocClass {
        self.index.doc_class(rel)
    }

    /// How many files are indexed.
    pub fn indexed_files(&self) -> usize {
        self.index.len()
    }

    /// The symbols defined in the indexed file at `rel_path`; none where it isn't indexed, or while the root
    /// `.gitignore`'s rules can't be had.
    pub fn symbols_in(&self, rel_path: &str) -> Cow<'_, [SymbolDef]> {
        if self.gitignore_unreadable {
            return Cow::Borrowed(&[]);
        }
        self.index.symbols_in(rel_path)
    }

    pub fn record_compiler_edges(&self, edges: impl IntoIterator<Item = CompilerEdge>) -> usize {
        if self.gitignore_unreadable {
            0
        } else {
            self.index.record_compiler_edges(edges)
        }
    }
    pub fn compiler_edges_harvested(&self, rel: &str, sym: &str, sha: &str) -> bool {
        !self.gitignore_unreadable && self.index.compiler_edges_harvested(rel, sym, sha)
    }
    pub fn mark_compiler_edges_harvested(&self, rel: &str, sym: &str, sha: &str) {
        if !self.gitignore_unreadable {
            self.index.mark_compiler_edges_harvested(rel, sym, sha);
        }
    }
    pub fn scip_already_ingested(&self, digest: &str, scope_key: &str) -> bool {
        !self.gitignore_unreadable && self.index.scip_already_ingested(digest, scope_key)
    }
    pub fn ingest_scip_bytes(
        &self,
        bytes: &[u8],
        digest: &str,
        scope_key: &str,
        allow: impl Fn(&str) -> bool,
    ) -> usize {
        if self.gitignore_unreadable {
            return 0;
        }
        self.index
            .ingest_scip_bytes(bytes, digest, scope_key, allow)
            .unwrap_or(0)
    }
    /// One-hop edges admitted by `allow`; none while the root ignore rules are unavailable.
    pub fn symbol_graph(
        &self,
        rel: &str,
        symbol: &SymbolDef,
        caps: GraphCaps,
        allow: impl Fn(&str) -> bool,
    ) -> SymbolGraph {
        if self.gitignore_unreadable {
            return SymbolGraph::default();
        }
        self.index.symbol_graph(rel, symbol, caps, allow)
    }
    pub(crate) fn impl_files_for(
        &self,
        name: &str,
        max_files: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        if self.gitignore_unreadable || max_files == 0 {
            return Vec::new();
        }
        self.index.impl_files_for(name, max_files, allow_path)
    }
    /// The types that implement or extend the `name` declared in `rel`, in paths `allow` admits.
    pub fn implementers(
        &self,
        name: &str,
        rel: &str,
        allow: impl Fn(&str) -> bool,
    ) -> Vec<Implementer> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.implementers(name, Some(rel), allow)
    }
    /// The trait methods a call may reach `symbol` (defined in `rel`) through, with every path one `allow` admits.
    pub fn trait_dispatch(
        &self,
        rel: &str,
        symbol: &SymbolDef,
        caps: GraphCaps,
        allow: impl Fn(&str) -> bool,
    ) -> Vec<TraitDispatch> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.trait_dispatch(rel, symbol, caps, allow)
    }
    /// The tests that reach any of `seeds` through at most three calls, nearest first, cut to `cap`; `confirm` says of
    /// each path it is given whether its file still reads back.
    pub fn reaching_tests(
        &self,
        seeds: &[(String, SymbolDef)],
        cap: usize,
        allow: impl Fn(&str) -> bool,
        confirm: impl Fn(&[&str]) -> Vec<bool>,
    ) -> ReachingTests {
        if self.gitignore_unreadable {
            return ReachingTests::default();
        }
        self.index.reaching_tests(seeds, cap, allow, confirm)
    }
    /// The test files that by name and place are `rel`'s own, cut to `cap`.
    pub fn nearby_tests(&self, rel: &str, cap: usize, allow: impl Fn(&str) -> bool) -> Vec<String> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.nearby_tests(rel, cap, allow)
    }
    /// The callers of `symbol` (defined in `rel`) up to `max_depth` (at most 10) hops out, paths admitted by `allow`, cut to `cap`.
    pub fn transitive_callers(
        &self,
        rel: &str,
        symbol: &SymbolDef,
        max_depth: u8,
        cap: usize,
        allow: impl Fn(&str) -> bool,
    ) -> TransitiveCallersReport {
        if self.gitignore_unreadable {
            return TransitiveCallersReport::default();
        }
        self.index
            .transitive_callers(rel, symbol, max_depth, cap, allow)
    }
    /// Callees up to ten hops out, admitted by `allow` and capped per depth.
    pub fn transitive_callees(
        &self,
        rel: &str,
        symbol: &SymbolDef,
        max_depth: u8,
        cap: usize,
        allow: impl Fn(&str) -> bool,
    ) -> TransitiveCalleesReport {
        if self.gitignore_unreadable {
            return TransitiveCalleesReport::default();
        }
        self.index
            .transitive_callees(rel, symbol, max_depth, cap, allow)
    }
    /// Build history outside the shared index lock, carrying only the root and provider.
    pub fn cochange_prewarm_shell(&self) -> Option<Self> {
        if self.gitignore_unreadable {
            return None;
        }
        let provider = self.git_history.as_ref()?;
        Some(
            Self::new(&self.workspace_root)
                .ok()?
                .with_git_history(Arc::clone(provider)),
        )
    }
    pub fn adopt_cochange(&mut self, built: Self) {
        if !self.gitignore_unreadable
            && self.git_history.is_some()
            && built.workspace_root == self.workspace_root
        {
            self.cochange = built.cochange;
        }
    }
    /// Warm the git co-change cache for HEAD so the first trace doesn't pay cold `git log`.
    pub fn prewarm_cochange(&self) {
        self.prewarm_cochange_readable(None);
    }
    /// [`Self::prewarm_cochange`] for the history `policy` lets be read.
    pub fn prewarm_cochange_readable(&self, policy: Option<&ReadPolicy>) {
        if !self.gitignore_unreadable && self.git_history.is_some() {
            let _ = self.also_changed_readable("", 0, policy, |_| false);
        }
    }
    /// Whether the index holds only part of the workspace because its last walk stopped at a limit.
    pub fn is_walk_capped(&self) -> bool {
        self.last_walk_capped
    }
    /// The files that depend on the indexed file `rel`, paths admitted by `allow`, cut to `cap`.
    pub fn file_impact(
        &self,
        rel: &str,
        cap: usize,
        allow: impl Fn(&str) -> bool,
    ) -> FileImpactReport {
        if self.gitignore_unreadable {
            return FileImpactReport {
                target_path: rel.to_owned(),
                ..FileImpactReport::default()
            };
        }
        self.index.file_impact(rel, cap, allow)
    }
    /// The symbols `diffs` remove and the sites in paths `allow` admits that still name them, up to `max_sites_per_symbol` each.
    pub fn audit_removed_symbols(
        &self,
        diffs: &[FileDiff],
        max_sites_per_symbol: usize,
        allow: impl Fn(&str) -> bool,
    ) -> RemovedSymbolsReport {
        if self.gitignore_unreadable {
            return RemovedSymbolsReport::default();
        }
        self.index
            .removed_symbols(diffs, max_sites_per_symbol, allow)
    }
    /// The definitions `query` names (`parse`, `Foo::parse`, `Foo.parse`) in paths `allow_path` admits; none
    /// while the root `.gitignore`'s rules can't be had.
    pub fn find_defs(&self, query: &str, allow_path: impl Fn(&str) -> bool) -> Vec<SymbolLocation> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.find_defs(query, allow_path)
    }
    /// Check `reported` against the lexical census of `symbol` over allowed files ([`CodeSearchIndex::caller_check`]).
    /// Unverified, never complete, while root ignore rules are unavailable.
    pub fn caller_check(
        &self,
        rel_path: &str,
        symbol: &SymbolDef,
        reported: &SymbolGraph,
        allow_path: impl Fn(&str) -> bool,
    ) -> CallerCheckReport {
        if self.gitignore_unreadable {
            return CallerCheckReport::unverified(None);
        }
        self.index
            .caller_check(rel_path, symbol, reported, allow_path)
    }
    /// Every indexed path `allow_path` admits, sorted; none while the root `.gitignore`'s rules can't be had.
    pub fn indexed_paths(&self, allow_path: impl Fn(&str) -> bool) -> Vec<String> {
        if self.gitignore_unreadable {
            return Vec::new();
        }
        self.index.indexed_paths(allow_path)
    }

    /// `raw_path` folded, where it lies below the root.
    fn contained(&self, raw_path: &str) -> Result<String, String> {
        let resolved = path::resolve(raw_path, Some(&self.workspace_root))?;
        check_target_contained(&self.workspace_root, &resolved)?;
        Ok(resolved)
    }

    fn relative(&self, resolved: &str) -> Result<String, String> {
        path::below(&self.workspace_root, resolved)
            .map(str::to_owned)
            .ok_or_else(|| format!("{resolved}: outside the workspace {}", self.workspace_root))
    }

    /// Whether `rel`, or a folder above it, is `.git` or ignored by root or nested `.gitignore` rules.
    fn ignored(&self, rel: &str, dir: bool) -> bool {
        self.gitignore.ignored(rel, dir)
    }

    fn leads_elsewhere(&self, rel: &str) -> bool {
        self.escaped.contains(rel)
            || rel
                .match_indices('/')
                .any(|(end, _)| self.escaped.contains(&rel[..end]))
    }

    /// With a store, retain the manifest and try to save it under the root's hash.
    fn save_manifest(&mut self) {
        self.index.shrink_to_fit();
        let Some(store) = self.parse_cache.clone() else {
            return;
        };
        let entries = self.files.iter().filter_map(|rel| {
            let hash = self
                .index
                .file_sha256(rel)
                .and_then(|d| d.strip_prefix("sha256:"))
                .map(str::to_owned)
                .or_else(|| {
                    self.index
                        .file_content(rel)
                        .map(|c| content_hash_hex(c.as_bytes()))
                })?;
            Some((rel.clone(), hash))
        });
        let manifest = MerkleManifest::from_entries(entries);
        store.save_manifest(
            &manifest_id(&self.workspace_root, self.partition.as_deref()),
            &manifest,
        );
        self.last_manifest = Some(LazyManifest {
            root_hash: manifest.root_hash,
            cached: std::sync::OnceLock::new(),
        });
    }

    fn drop_file(&mut self, rel: &str) -> bool {
        self.touch();
        self.files.remove(rel);
        self.index.remove_file(rel)
    }
}

#[cfg(test)]
mod tests;
