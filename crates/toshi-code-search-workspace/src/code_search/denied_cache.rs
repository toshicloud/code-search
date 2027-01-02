//! What a [`WorkspaceCodeSearch`] keeps so its readers hold its lock only briefly: a monotonic `generation`, the
//! policy-denied indexed paths cached by generation and policy ([`DeniedSetCache`]), and the halves of a cold walk
//! and of an edit that need no lock at all ([`WorkspaceCodeSearch::fresh_for_cold_walk`], [`EditPrep`]).

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use crate::ReadPolicy;

use super::engine::ast::{OMITTED_MENTIONS, analyze_file_with_mentions};
use super::engine::{PreparedDoc, is_denied_secret_path, prepare_doc_with_sha256_compact};
use super::{
    AstFileAnalysis, AstLang, CompactAstAnalysis, EditedTarget, GITIGNORE, IndexStats, SearchHit,
    WorkspaceCodeSearch, analyze_file, edited_target,
};
use crate::pack::fs::Fs;
use crate::pack::{path, sandbox_fs};
use crate::parse_cache::{BlobKey, ParseBlobStore, content_hash_hex};
use crate::shard_store::IndexShardStore;

/// How many (generation, policy) denied sets a [`DeniedSetCache`] keeps, the least recently asked dropped first.
pub(super) const DENIED_SLOTS: usize = 4;

/// A [`WorkspaceCodeSearch::generation`] and a [`sandbox_fs::policy_read_digest`].
type DeniedKey = (u64, [u8; 32]);

/// The indexed relative paths a policy keeps from being read, by the index's generation and the policy's read
/// digest. A key holds every input the set is made from: the indexed paths change only with the generation and the
/// root never does, so a set never outlives the index state or the read lists it was made for.
#[derive(Default)]
pub(super) struct DeniedSetCache {
    slots: Mutex<VecDeque<(DeniedKey, Arc<HashSet<String>>)>>,
}

impl DeniedSetCache {
    /// The set held for `key`, now the most recently asked.
    fn get(&self, key: &DeniedKey) -> Option<Arc<HashSet<String>>> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let at = slots.iter().position(|(held, _)| held == key)?;
        let slot = slots.remove(at)?;
        let set = Arc::clone(&slot.1);
        slots.push_front(slot);
        Some(set)
    }

    /// Keep `set` for `key`, unless a reader racing this one kept one first; answers the set kept.
    fn insert(&self, key: DeniedKey, set: HashSet<String>) -> Arc<HashSet<String>> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, held)) = slots.iter().find(|(held, _)| *held == key) {
            return Arc::clone(held);
        }
        let set = Arc::new(set);
        slots.push_front((key, Arc::clone(&set)));
        slots.truncate(DENIED_SLOTS);
        set
    }

    pub(super) fn clear(&self) {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.clear();
        slots.shrink_to_fit();
    }

    /// How many sets are held.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// What an edit's off-lock half needs of a [`WorkspaceCodeSearch`], taken under a brief read lock
/// ([`WorkspaceCodeSearch::edit_prep`]).
#[derive(Clone)]
pub struct EditPrep {
    root: String,
    max_file_bytes: usize,
    parse_cache: Option<Arc<dyn ParseBlobStore>>,
}

/// One file's parse, tokens and hash, made by [`EditPrep::prepare`] with no lock held, for
/// [`WorkspaceCodeSearch::apply_prepared_edit`] to commit.
pub struct PreparedEdit {
    path: String,
    content: Arc<str>,
    /// `None` where the path isn't below the root or the content is left out as oversized or binary; the commit
    /// then answers as [`WorkspaceCodeSearch::upsert_on_edit`] does, with no parse made under the lock.
    doc: Option<Box<PreparedDoc>>,
    cache_hits: usize,
    cache_misses: usize,
}

impl PreparedEdit {
    /// The path the edit was prepared for, as given.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// How many parses preparing it took, from the cache or made.
    #[cfg(test)]
    pub(super) fn parses(&self) -> usize {
        self.cache_hits + self.cache_misses
    }
}

/// Where an edited file leads, as [`WorkspaceCodeSearch::check_edited`] learns it: asked of `fs` there and then, or
/// already asked through [`edited_target`] with no lock held ([`WorkspaceCodeSearch::check_edited_as`]).
pub(super) enum Lead<'a> {
    Fs(&'a dyn Fs),
    Known(EditedTarget),
}

impl Lead<'_> {
    /// Where the folded `resolved` below `root` leads under `policy`.
    pub(super) fn ask(
        self,
        root: &str,
        resolved: &str,
        policy: Option<&ReadPolicy>,
    ) -> EditedTarget {
        match self {
            Lead::Fs(fs) => edited_target(fs, root, resolved, policy),
            Lead::Known(target) => target,
        }
    }
}

/// One change of a batch [`WorkspaceCodeSearch::apply_prepared`] commits under one lock.
pub enum PreparedChange {
    /// A file's new text, prepared off-lock.
    Upsert(PreparedEdit),
    /// A deleted file ([`WorkspaceCodeSearch::remove_path`]).
    Remove(String),
}

impl EditPrep {
    /// Prepare `content` as what `path` now holds, with no index held: the path folded against the root, the
    /// parse (from the parse cache where there is one), and the tokens and `sha256` of the text. Nothing about
    /// policy, `.gitignore` or links is decided here; [`WorkspaceCodeSearch::apply_prepared_edit`] decides it all
    /// under the lock, as [`WorkspaceCodeSearch::upsert_on_edit`] does.
    pub fn prepare(&self, path: &str, content: impl Into<Arc<str>>) -> PreparedEdit {
        let content = content.into();
        let mut edit = PreparedEdit {
            path: path.to_owned(),
            content,
            doc: None,
            cache_hits: 0,
            cache_misses: 0,
        };
        let Some(rel) = path::resolve(path, Some(&self.root))
            .ok()
            .and_then(|resolved| path::below(&self.root, &resolved).map(str::to_owned))
            .filter(|rel| !rel.is_empty())
        else {
            return edit;
        };
        let prepared = prepare_walk_file(
            self.parse_cache.as_ref(),
            self.max_file_bytes,
            rel,
            Arc::clone(&edit.content),
        );
        edit.cache_hits = usize::from(prepared.cache_hit);
        edit.cache_misses = usize::from(prepared.cache_miss);
        edit.doc = prepared.doc.map(Box::new);
        edit
    }
}

/// One file's index entry and what its parse-cache lookup found, made by [`prepare_walk_file`] with no index held.
pub(super) struct PreparedWalkFile {
    pub(super) doc: Option<PreparedDoc>,
    pub(super) cache_hit: bool,
    pub(super) cache_miss: bool,
}

/// Prepare the file `rel` holding `content`, on any thread: one SHA-256, the parse-cache lookup or store, the
/// parse and the index entry. No `doc`, and no cache hit or miss, where `content` is left out as oversized or
/// binary.
pub(super) fn prepare_walk_file(
    store: Option<&Arc<dyn ParseBlobStore>>,
    max_file_bytes: usize,
    rel: String,
    content: Arc<str>,
) -> PreparedWalkFile {
    prepare_walk_file_with_sha256(store, max_file_bytes, rel, content, None)
}

/// [`prepare_walk_file`] reusing `precomputed_sha256` when supplied so the bytes are not hashed again.
pub(super) fn prepare_walk_file_with_sha256(
    store: Option<&Arc<dyn ParseBlobStore>>,
    max_file_bytes: usize,
    rel: String,
    content: Arc<str>,
    precomputed_sha256: Option<[u8; 32]>,
) -> PreparedWalkFile {
    prepare_walk_file_with_sha256_mode(store, max_file_bytes, rel, content, precomputed_sha256, WalkMode::Full)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WalkMode {
    Ephemeral,
    Full,
    External,
}

/// Like [`prepare_walk_file_with_sha256`], optionally dropping RAM content when external backing is active.
pub(super) fn prepare_walk_file_with_sha256_mode(
    store: Option<&Arc<dyn ParseBlobStore>>,
    max_file_bytes: usize,
    rel: String,
    content: Arc<str>,
    precomputed_sha256: Option<[u8; 32]>,
    mode: WalkMode,
) -> PreparedWalkFile {
    // Never hashed, parsed or cached: the index would refuse it anyway.
    if is_denied_secret_path(&rel) {
        return PreparedWalkFile {
            doc: None,
            cache_hit: false,
            cache_miss: false,
        };
    }
    let hash = indexable_hash(&content, max_file_bytes, precomputed_sha256);
    let stored = hash
        .as_deref()
        .and_then(|hash| stored_analysis_compact(store, &rel, &content, hash, mode));
    let cache_hit = matches!(stored, Some((_, true)));
    let cache_miss = matches!(stored, Some((_, false)));
    let analysis = stored.map(|(analysis, _)| analysis).or_else(|| {
        (mode == WalkMode::Ephemeral && hash.is_some() && AstLang::from_path(&rel).is_some())
            .then(|| CompactAstAnalysis::from_analysis(&analyze_file_with_mentions(&rel, &content, false)))
    });
    let doc = prepare_doc_with_sha256_compact(
        rel,
        content,
        analysis,
        hash.as_deref(),
        max_file_bytes,
        mode == WalkMode::External,
    );
    PreparedWalkFile {
        doc,
        cache_hit,
        cache_miss,
    }
}

/// The lowercase hex SHA-256 of `content`, reusing `precomputed_sha256` when available; none, and no hashing, for
/// content the index leaves out as oversized or binary.
fn indexable_hash(
    content: &str,
    max_file_bytes: usize,
    precomputed_sha256: Option<[u8; 32]>,
) -> Option<String> {
    let indexable = content.len() <= max_file_bytes && !content.as_bytes().contains(&0);
    indexable.then(|| match precomputed_sha256 {
        Some(bytes) => encode_hex32(&bytes),
        None => content_hash_hex(content.as_bytes()),
    })
}

/// Format 32 digest bytes as a 64-character lowercase hex string without re-hashing.
fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// The parse of `content` at `rel`, a file of a language `code_search` parses, from `store` or made and stored
/// there, with whether `store` held it; none without a store or for another file. `content_hash` is
/// [`indexable_hash`]'s of `content`. A parse that ran past its time limit is not stored, so a busy machine never
/// leaves a file's symbols out of the store for good.
fn stored_analysis(
    store: Option<&Arc<dyn ParseBlobStore>>,
    rel: &str,
    content: &str,
    content_hash: &str,
) -> Option<(AstFileAnalysis, bool)> {
    let store = store?;
    // SFC files (`.astro`, `.vue`, `.svelte`) bypass the `AstLang`-keyed blob cache and are parsed
    // directly in `prepare_doc_with_sha256` via `ast::is_parseable_path`.
    let lang = AstLang::from_path(rel)?;
    let key = BlobKey::for_path(rel, lang, content_hash.to_owned());
    if let Some(analysis) = store.get_blob(&key)
        && analysis.mentions != [OMITTED_MENTIONS]
    {
        return Some((analysis, true));
    }
    let analysis = analyze_file(rel, content);
    if !super::engine::ast::last_parse_timed_out() {
        store.put_blob(&key, &analysis);
    }
    Some((analysis, false))
}

fn stored_analysis_compact(
    store: Option<&Arc<dyn ParseBlobStore>>,
    rel: &str,
    content: &str,
    content_hash: &str,
    mode: WalkMode,
) -> Option<(CompactAstAnalysis, bool)> {
    let store = store?;
    let lang = AstLang::from_path(rel)?;
    let key = BlobKey::for_path(rel, lang, content_hash.to_owned());
    let ephemeral = mode == WalkMode::Ephemeral;
    if let Some(analysis) = store.get_compact_blob(&key)
        && (ephemeral || analysis.mentions.as_ref() != [OMITTED_MENTIONS])
    {
        return Some((analysis, true));
    }
    let analysis = analyze_file_with_mentions(rel, content, !ephemeral);
    if !super::engine::ast::last_parse_timed_out() {
        store.put_blob(&key, &analysis);
    }
    Some((CompactAstAnalysis::from_analysis(&analysis), false))
}

impl WorkspaceCodeSearch {
    /// Keep this index's immutable base shards in `store`, by key.
    #[must_use]
    pub fn with_shard_store(mut self, store: Arc<dyn IndexShardStore>) -> Self {
        self.shard_store = Some(store);
        self
    }

    /// The store this index keeps its base shards in, where there is one.
    pub fn shard_store(&self) -> Option<Arc<dyn IndexShardStore>> {
        self.shard_store.clone()
    }

    /// Whether the index holds anything: an indexed file, or heap its index retains.
    pub fn has_indexed_data(&self) -> bool {
        self.indexed_files() > 0 || self.estimated_heap_bytes() > 0
    }

    /// Bumped by every change to the index (a walk, an installed walk, an edit, a removal, a `.gitignore` rule), so
    /// a reader can tell whether what it learned of the index still holds.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// A cold walk may land across clean subtree merges, but never over an edit or a full walk.
    pub fn mutation_generation(&self) -> u64 {
        self.mutation_generation
    }

    /// The indexed text of the workspace-relative `path`, shared with the index, where it is indexed.
    pub fn file_content_arc(&self, path: &str) -> Option<Arc<str>> {
        self.index.file_content_arc(path)
    }

    /// The `"sha256:<64 hex>"` of the indexed text of the workspace-relative `path`, where it is indexed.
    pub fn file_sha256(&self, path: &str) -> Option<&str> {
        self.index.file_sha256(path)
    }

    pub(super) fn bump(&mut self) {
        self.generation += 1;
        self.mutation_generation += 1;
    }

    /// Mark the index changed since it was made ([`WorkspaceCodeSearch::install_prewarmed`]), and bump it.
    pub(super) fn touch(&mut self) {
        self.touched = true;
        self.bump();
    }

    /// The root with no trailing `/`, so `{root}/{rel}` is the folded path of an indexed `rel`.
    fn root_prefix(&self) -> &str {
        self.workspace_root.trim_end_matches('/')
    }

    /// The indexed paths `policy` keeps from being read, from the cache or made and kept.
    fn denied_paths(&self, policy: &ReadPolicy) -> Arc<HashSet<String>> {
        let key = (self.generation, sandbox_fs::policy_read_digest(policy));
        if let Some(set) = self.denied_cache.get(&key) {
            return set;
        }
        let root = self.root_prefix();
        let set = self
            .index
            .live_paths()
            .filter(|rel| sandbox_fs::check_read(Some(policy), &format!("{root}/{rel}")).is_err())
            .map(str::to_owned)
            .collect();
        self.denied_cache.insert(key, set)
    }

    /// [`WorkspaceCodeSearch::readable_hits`]: an indexed hit is asked of the denied set, any other of the policy.
    pub(super) fn retain_readable(
        &self,
        mut hits: Vec<SearchHit>,
        policy: Option<&ReadPolicy>,
    ) -> Vec<SearchHit> {
        let readable = self.readable_by(policy);
        hits.retain(|hit| readable(&hit.path));
        hits
    }

    /// Whether `policy` lets a workspace-relative path be read, its denied set taken once for every path asked: an
    /// indexed path is asked of the set, any other of the policy. No policy lets every path be read.
    pub(super) fn readable_by<'a>(
        &'a self,
        policy: Option<&'a ReadPolicy>,
    ) -> impl Fn(&str) -> bool + 'a {
        let denied = policy.map(|policy| (policy, self.denied_paths(policy)));
        let root = self.root_prefix();
        move |rel| {
            denied.as_ref().is_none_or(|(policy, denied)| {
                if self.index.has_file(rel) {
                    !denied.contains(rel)
                } else {
                    sandbox_fs::check_read(Some(policy), &format!("{root}/{rel}")).is_ok()
                }
            })
        }
    }

    /// `Ok` where `policy` lets `resolved`, a folded path below the root, be read. An indexed path is answered from
    /// a denied set already cached for this generation and policy, where there is one; anything else is asked of
    /// the policy, so one check never makes a set for the whole index. A refusal is the policy's own error.
    pub(super) fn check_read_indexed(
        &self,
        resolved: &str,
        policy: Option<&ReadPolicy>,
    ) -> Result<(), String> {
        let Some(policy) = policy else {
            return Ok(());
        };
        let indexed = path::below(&self.workspace_root, resolved).filter(|rel| {
            self.index.has_file(rel) && format!("{}/{rel}", self.root_prefix()) == resolved
        });
        if let Some(rel) = indexed {
            let key = (self.generation, sandbox_fs::policy_read_digest(policy));
            if self
                .denied_cache
                .get(&key)
                .is_some_and(|denied| !denied.contains(rel))
            {
                return Ok(());
            }
        }
        sandbox_fs::check_read(Some(policy), resolved).map_err(|error| error.to_string())
    }

    /// An empty index of the same root, file size limit and parse cache, for a full walk made with no lock on this
    /// one ([`WorkspaceCodeSearch::index_workspace`]) and installed by [`WorkspaceCodeSearch::install_cold_workspace`].
    pub fn fresh_for_cold_walk(&self) -> Self {
        let mut fresh = Self::with_max_file_bytes(&self.workspace_root, self.max_file_bytes)
            .expect("the workspace root is already folded");
        fresh.parse_cache = self.parse_cache.clone();
        fresh.shard_store = self.shard_store.clone();
        fresh.generation = self.generation;
        fresh.mutation_generation = self.mutation_generation;
        fresh
    }

    /// [`WorkspaceCodeSearch::install_cold_workspace`] of `built`, walked from this index at `expected_gen`
    /// ([`WorkspaceCodeSearch::generation`]): refused (`false`, and `self` as it was) where this index changed
    /// since, so an edit or `.gitignore` taken in during the walk, which the walk may have missed, is never lost.
    pub fn install_cold_workspace_at(&mut self, built: Self, expected_gen: u64) -> bool {
        let installed = self.generation() == expected_gen && self.install_cold_workspace(built);
        if installed {
            self.indexed_subtrees.clear();
        }
        installed
    }

    // The mutation check and the original generation-guarded operation run under the same index lock.
    pub(crate) fn install_cold_workspace_at_mutation(
        &mut self,
        built: Self,
        expected_mutation_gen: u64,
    ) -> bool {
        self.mutation_generation == expected_mutation_gen
            && self.install_cold_workspace_at(built, self.generation)
    }

    pub(crate) fn can_merge_subtree_at_mutation(
        &self,
        built: &Self,
        prefix: &str,
        expected_mutation_gen: u64,
    ) -> bool {
        self.mutation_generation == expected_mutation_gen
            && self.can_merge_subtree(built, prefix, self.generation)
    }

    pub(crate) fn merge_cold_subtree_at_mutation(
        &mut self,
        built: Self,
        prefix: &str,
        expected_mutation_gen: u64,
    ) -> bool {
        self.mutation_generation == expected_mutation_gen
            && self.merge_cold_subtree_at(built, prefix, self.generation)
    }

    /// Take over `built`, a full walk made from [`WorkspaceCodeSearch::fresh_for_cold_walk`], where this index is
    /// still not indexed: `true`, with the generation bumped past both and the denied sets dropped. Refused (`false`,
    /// and `self` as it was) where this index is indexed by now, or `built` is of another root or size limit or not
    /// fully indexed.
    pub fn install_cold_workspace(&mut self, built: Self) -> bool {
        if self.is_workspace_indexed()
            || !built.workspace_indexed
            || built.workspace_root != self.workspace_root
            || built.max_file_bytes != self.max_file_bytes
        {
            return false;
        }
        self.take_walk(built);
        true
    }

    /// Take `built`'s indexed state, its manifest and parse counts, bump the generation past both and drop the
    /// denied sets.
    pub(super) fn take_walk(&mut self, built: Self) {
        self.index = built.index;
        self.escaped = built.escaped;
        self.gitignore = built.gitignore;
        self.gitignore_from_file = built.gitignore_from_file;
        self.gitignore_unreadable = built.gitignore_unreadable;
        self.workspace_indexed = true;
        if self.parse_cache.is_none() {
            self.parse_cache = built.parse_cache;
        }
        if self.shard_store.is_none() {
            self.shard_store = built.shard_store;
        }
        self.last_manifest = built.last_manifest;
        self.last_walk_capped = built.last_walk_capped;
        self.partition = built.partition;
        self.cache_hits += built.cache_hits;
        self.cache_misses += built.cache_misses;
        self.generation = self.generation.max(built.generation) + 1;
        self.mutation_generation = self.mutation_generation.max(built.mutation_generation) + 1;
        self.denied_cache.clear();
    }

    /// What [`EditPrep::prepare`] needs to prepare an edit of this index with no lock held.
    pub fn edit_prep(&self) -> EditPrep {
        EditPrep {
            root: self.workspace_root.clone(),
            max_file_bytes: self.max_file_bytes,
            parse_cache: self.parse_cache.clone(),
        }
    }

    /// [`WorkspaceCodeSearch::upsert_on_edit`] of a prepared edit: the same checks of path, policy, links,
    /// `.gitignore` and size, and the same answer, with the parse already made.
    pub fn apply_prepared_edit(
        &mut self,
        edit: PreparedEdit,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        self.commit_edit(edit, None, policy)
    }

    /// [`WorkspaceCodeSearch::apply_prepared_edit_checked`] where `target` is what [`edited_target`] answered for
    /// the same path and policy with no lock held: the same checks and answer, and no backend asked here.
    pub fn apply_prepared_edit_as(
        &mut self,
        edit: PreparedEdit,
        target: EditedTarget,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        self.commit_edit(edit, Some(Lead::Known(target)), policy)
    }

    /// [`WorkspaceCodeSearch::check_edited`] where `target` is what [`edited_target`] answered for the same path
    /// and policy with no lock held: the same checks, side effects and answer, and no backend asked here.
    pub fn check_edited_as(
        &mut self,
        path: &str,
        target: EditedTarget,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        self.check_edited_with(path, Lead::Known(target), policy)
    }

    /// [`WorkspaceCodeSearch::check_edited`], learning where the file leads from `lead`.
    pub(super) fn check_edited_with(
        &mut self,
        path: &str,
        lead: Lead<'_>,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        let resolved = self.contained(path)?;
        let rel = self.relative(&resolved)?;
        let checked = self.check_edited_rel(&resolved, rel.clone(), policy, lead);
        if checked.is_err() && rel == GITIGNORE {
            self.mark_gitignore_unreadable();
        }
        checked
    }

    /// [`WorkspaceCodeSearch::upsert_on_edit_checked`] of a prepared edit: `fs` is asked where the path leads first.
    pub fn apply_prepared_edit_checked(
        &mut self,
        fs: &dyn Fs,
        edit: PreparedEdit,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        self.commit_edit(edit, Some(Lead::Fs(fs)), policy)
    }

    /// Commit `changes` in order, an edit as [`WorkspaceCodeSearch::apply_prepared_edit_checked`] where `fs` is
    /// given and [`WorkspaceCodeSearch::apply_prepared_edit`] where not, a removal as
    /// [`WorkspaceCodeSearch::remove_path`]; one answer each. A root `.gitignore` among them should come first.
    pub fn apply_prepared(
        &mut self,
        changes: Vec<PreparedChange>,
        fs: Option<&dyn Fs>,
        policy: Option<&ReadPolicy>,
    ) -> Vec<Result<bool, String>> {
        changes
            .into_iter()
            .map(|change| match change {
                PreparedChange::Upsert(edit) => self.commit_edit(edit, fs.map(Lead::Fs), policy),
                PreparedChange::Remove(at) => Ok(self.remove_path(&at)),
            })
            .collect()
    }

    fn commit_edit(
        &mut self,
        edit: PreparedEdit,
        lead: Option<Lead<'_>>,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        let PreparedEdit {
            path,
            content,
            doc,
            cache_hits,
            cache_misses,
        } = edit;
        self.cache_hits += cache_hits;
        self.cache_misses += cache_misses;
        if let Some(lead) = lead
            && !self.precheck_edit(&path, lead, policy)?
        {
            return Ok(false);
        }
        self.upsert_with(&path, &content, policy, doc.map(|doc| *doc))
    }

    /// The half of [`WorkspaceCodeSearch::upsert_on_edit_checked`] made before the text is taken: `Ok(true)` where
    /// the edit goes on. While the root `.gitignore`'s rules can't be had any other file leaves the index with
    /// `Ok(false)` and `lead` isn't asked; otherwise [`WorkspaceCodeSearch::check_edited`] answers.
    pub(super) fn precheck_edit(
        &mut self,
        path: &str,
        lead: Lead<'_>,
        policy: Option<&ReadPolicy>,
    ) -> Result<bool, String> {
        let rel = self.relative(&self.contained(path)?)?;
        if self.gitignore_unreadable && rel != GITIGNORE {
            self.drop_file(&rel);
            return Ok(false);
        }
        self.check_edited_with(path, lead, policy)
    }

    /// The parse of `content` at `rel` from the parse cache, or made and stored, counted; none without a store or
    /// for another file. `content_hash` is [`indexable_hash`]'s of `content`.
    fn cached_analysis(
        &mut self,
        rel: &str,
        content: &str,
        content_hash: &str,
        stats: Option<&mut IndexStats>,
    ) -> Option<AstFileAnalysis> {
        let (analysis, hit) =
            stored_analysis(self.parse_cache.as_ref(), rel, content, content_hash)?;
        if hit {
            self.cache_hits += 1;
        } else {
            self.cache_misses += 1;
        }
        if let Some(stats) = stats {
            if hit {
                stats.cache_hits += 1;
            } else {
                stats.cache_misses += 1;
            }
        }
        Some(analysis)
    }

    /// Index `content` as the file `rel`, parsing it here (from the parse cache where there is one).
    pub(super) fn insert(
        &mut self,
        rel: String,
        content: &str,
        stats: Option<&mut IndexStats>,
    ) -> bool {
        let hash = indexable_hash(content, self.max_file_bytes, None);
        let analysis = hash
            .as_deref()
            .and_then(|hash| self.cached_analysis(&rel, content, hash, stats));
        self.bump();
        self.index.upsert_file_with_analysis_and_hash(rel, content, analysis, hash.as_deref())
    }

    /// Commit a [`PreparedWalkFile`], counting its cache hit or miss and indexing its document. One with no document
    /// answers `false` and leaves the index as it was, so it is for a walk, whose index starts empty.
    pub(super) fn insert_walk_prepared(
        &mut self,
        prepared: PreparedWalkFile,
        stats: &mut IndexStats,
    ) -> bool {
        let Some(doc) = self.count_walk_prepared(prepared, stats) else {
            return false;
        };
        self.bump();
        self.index.upsert_prepared(doc)
    }

    pub(super) fn count_walk_prepared(
        &mut self,
        prepared: PreparedWalkFile,
        stats: &mut IndexStats,
    ) -> Option<PreparedDoc> {
        let PreparedWalkFile {
            doc,
            cache_hit,
            cache_miss,
        } = prepared;
        self.cache_hits += usize::from(cache_hit);
        stats.cache_hits += usize::from(cache_hit);
        self.cache_misses += usize::from(cache_miss);
        stats.cache_misses += usize::from(cache_miss);
        doc
    }

    /// Index `content` as the file `rel` from `prepared` where it was made for `rel`, else as
    /// [`WorkspaceCodeSearch::insert`] does.
    pub(super) fn insert_prepared(
        &mut self,
        rel: String,
        content: &str,
        prepared: Option<PreparedDoc>,
    ) -> bool {
        let Some(doc) = prepared.filter(|doc| doc.path() == rel) else {
            return self.insert(rel, content, None);
        };
        self.bump();
        self.index.upsert_prepared(doc)
    }
}
