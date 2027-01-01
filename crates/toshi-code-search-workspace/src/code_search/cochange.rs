//! File co-change and commit-message search over one bounded snapshot of workspace history.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::Instant;

use toshi_code_search::engine::is_denied_secret_path;

use super::WorkspaceCodeSearch;
use crate::ReadPolicy;
use crate::git_history::{CommitRecord, GitHistoryProvider};
pub use crate::git_history::{MAX_COMMIT_BODY_BYTES, MAX_COMMITS, MAX_FILES_PER_COMMIT};
use crate::pack::path;
use crate::pack::sandbox_fs::{check_read, policy_may_withhold_below, policy_partition};

pub const MIN_JACCARD: f64 = 0.35;
pub const MIN_CONFIDENCE: f64 = 0.60;
pub const MIN_CO_COUNT: usize = 2;
pub const MAX_ALSO_CHANGED: usize = 5;
const MAX_MATCHING_COMMITS: usize = 20;
const RECENCY_HALF_LIFE_DAYS: f64 = 60.0;
const COMMIT_TIME_MARKER: &str = "\x1fct:";

/// A file frequently changed in the same commits as a seed file.
#[derive(Debug, Clone, PartialEq)]
pub struct CochangePeer {
    pub path: String,
    pub jaccard: f64,
    pub confidence: f64,
    pub co_count: usize,
}

impl CochangePeer {
    fn rank(&self, other: &Self) -> Ordering {
        let score = |peer: &Self| peer.jaccard.max(peer.confidence * 0.5);
        score(other)
            .total_cmp(&score(self))
            .then_with(|| other.jaccard.total_cmp(&self.jaccard))
            .then_with(|| other.co_count.cmp(&self.co_count))
            .then_with(|| self.path.cmp(&other.path))
    }
}

/// A file touched by commits matching the query, with their combined score.
#[derive(Debug, Clone, PartialEq)]
pub struct CommitIntentHit {
    pub path: String,
    pub score: f64,
    pub matching_commits: usize,
    pub top_subject: String,
}

fn normalize_rel_path(path: &str) -> Option<String> {
    let slashes = path.replace('\\', "/");
    let rel = slashes.trim_start_matches("./");
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\0')
        || rel.split('/').any(|s| s == "..")
    {
        return None;
    }
    Some(rel.to_owned())
}

fn tokens(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|s| s.len() >= 2)
}

fn split_commit_timestamp(body: &str) -> (&str, Option<i64>) {
    if let Some((text, epoch)) = body.rsplit_once(COMMIT_TIME_MARKER)
        && let Ok(timestamp) = epoch.parse()
    {
        return (text, Some(timestamp));
    }
    (body, None)
}

struct Document {
    subject: String,
    files: Vec<String>,
    len: usize,
    timestamp: Option<i64>,
}

impl Document {
    fn weight(&self, max_ts: Option<i64>) -> f64 {
        let recency = match (self.timestamp, max_ts) {
            (Some(ts), Some(latest)) => {
                let age_days = latest.saturating_sub(ts).max(0) as f64 / 86_400.0;
                0.5_f64.powf(age_days / RECENCY_HALF_LIFE_DAYS)
            }
            _ => 1.0,
        };
        let k = self.files.len();
        let inv_size = if k <= 1 { 1.0 } else { 1.0 / (k - 1) as f64 };
        recency * inv_size
    }
}

/// The graph and message postings share the same non-bulk commit population.
pub struct CochangeIndex {
    neighbors: HashMap<String, Vec<CochangePeer>>,
    docs: Vec<Document>,
    postings: HashMap<String, Vec<(usize, usize)>>,
    avg_len: f64,
}

impl CochangeIndex {
    /// Build from newest-first history. A bulk change is not evidence for either kind of search.
    pub fn from_commits(commits: &[CommitRecord]) -> Self {
        let mut docs = Vec::new();
        let mut postings: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
        let mut total_len = 0;
        for commit in commits.iter().take(MAX_COMMITS) {
            if commit.files.len() > MAX_FILES_PER_COMMIT {
                continue;
            }
            let mut files: Vec<_> = commit
                .files
                .iter()
                .filter_map(|p| normalize_rel_path(p))
                .collect();
            files.sort_unstable();
            files.dedup();
            if files.len() > MAX_FILES_PER_COMMIT {
                continue;
            }

            let (body, timestamp) = split_commit_timestamp(&commit.body);
            let body = &body[..body.floor_char_boundary(MAX_COMMIT_BODY_BYTES)];
            let mut counts = HashMap::new();
            for (text, weight) in [(commit.subject.as_str(), 2_usize), (body, 1)] {
                for term in tokens(text) {
                    *counts.entry(term).or_insert(0) += weight;
                }
            }
            let len = counts.values().sum::<usize>();
            total_len += len;
            for (term, tf) in counts {
                postings.entry(term).or_default().push((docs.len(), tf));
            }
            docs.push(Document {
                subject: commit.subject.clone(),
                files,
                len,
                timestamp,
            });
        }
        for doc in &mut docs {
            doc.files.shrink_to_fit();
        }
        docs.shrink_to_fit();
        for list in postings.values_mut() {
            list.shrink_to_fit();
        }
        postings.shrink_to_fit();
        let avg_len = total_len as f64 / docs.len().max(1) as f64;
        let mut neighbors = Self::build_graph(&docs);
        for peers in neighbors.values_mut() {
            peers.shrink_to_fit();
        }
        neighbors.shrink_to_fit();
        Self {
            neighbors,
            docs,
            postings,
            avg_len,
        }
    }

    fn build_graph(docs: &[Document]) -> HashMap<String, Vec<CochangePeer>> {
        let max_ts = docs.iter().filter_map(|doc| doc.timestamp).max();
        let weights: Vec<_> = docs.iter().map(|doc| doc.weight(max_ts)).collect();
        let mut file_commits: HashMap<&str, (f64, Vec<usize>)> = HashMap::new();
        for (idx, doc) in docs.iter().enumerate() {
            for file in &doc.files {
                let (weight, commits) = file_commits.entry(file).or_default();
                *weight += weights[idx];
                commits.push(idx);
            }
        }

        // Count one row of canonical pairs at a time, so even disjoint commits never
        // require keeping the whole quadratic set of one-off pairs in memory.
        let mut neighbors: HashMap<String, Vec<CochangePeer>> = HashMap::new();
        for (&a, &(w_a, ref commits)) in &file_commits {
            let mut pairs: HashMap<&str, (usize, f64)> = HashMap::new();
            for &idx in commits {
                for b in docs[idx].files.iter().rev() {
                    if b.as_str() <= a {
                        break;
                    }
                    let (count, weight) = pairs.entry(b).or_default();
                    *count += 1;
                    *weight += weights[idx];
                }
            }
            for (b, (co_count, co_w)) in pairs {
                if co_count < MIN_CO_COUNT || co_w == 0.0 {
                    continue;
                }
                let w_b = file_commits[b].0;
                let jaccard = (co_w / (w_a + w_b - co_w)).clamp(0.0, 1.0);
                for (seed, peer, weight) in [(a, b, w_a), (b, a, w_b)] {
                    let confidence = (co_w / weight).clamp(0.0, 1.0);
                    if jaccard >= MIN_JACCARD || confidence >= MIN_CONFIDENCE {
                        neighbors
                            .entry(seed.to_owned())
                            .or_default()
                            .push(CochangePeer {
                                path: peer.to_owned(),
                                jaccard,
                                confidence,
                                co_count,
                            });
                    }
                }
            }
        }
        for peers in neighbors.values_mut() {
            peers.sort_unstable_by(CochangePeer::rank);
        }
        neighbors
    }

    /// The strongest allowed peers of a single file, filtering before limiting.
    pub fn also_changed(
        &self,
        rel_path: &str,
        limit: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<CochangePeer> {
        if limit == 0 {
            return Vec::new();
        }
        let Some(rel) = normalize_rel_path(rel_path) else {
            return Vec::new();
        };
        self.neighbors
            .get(&rel)
            .into_iter()
            .flatten()
            .filter(|peer| peer.path != rel && allow_path(&peer.path))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Exclude all seeds and keep only the strongest edge to each remaining file.
    pub fn also_changed_for_files(
        &self,
        paths: &[&str],
        limit: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<CochangePeer> {
        if limit == 0 {
            return Vec::new();
        }
        let seeds: HashSet<_> = paths.iter().filter_map(|p| normalize_rel_path(p)).collect();
        let mut best: HashMap<&str, &CochangePeer> = HashMap::new();
        for seed in &seeds {
            for peer in self.neighbors.get(seed).into_iter().flatten() {
                if seeds.contains(&peer.path) || !allow_path(&peer.path) {
                    continue;
                }
                let current = best.entry(&peer.path).or_insert(peer);
                if peer.rank(current).is_lt() {
                    *current = peer;
                }
            }
        }
        let mut peers: Vec<_> = best.into_values().collect();
        peers.sort_unstable_by(|a, b| a.rank(b));
        peers.into_iter().take(limit).cloned().collect()
    }

    fn matching_commits(&self, query: &str) -> Vec<(usize, f64)> {
        const K1: f64 = 1.2;
        const B: f64 = 0.75;
        let n = self.docs.len() as f64;
        let mut scores = vec![0.0; self.docs.len()];
        // A fixed term order also makes the floating-point sums reproducible.
        for term in tokens(query).collect::<BTreeSet<_>>() {
            let Some(postings) = self.postings.get(&term) else {
                continue;
            };
            let df = postings.len() as f64;
            let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
            for &(idx, tf) in postings {
                let tf = tf as f64;
                // A posting implies at least one token, hence a positive average length.
                let norm = 1.0 - B + B * self.docs[idx].len as f64 / self.avg_len;
                scores[idx] += idf * tf * (K1 + 1.0) / (tf + K1 * norm);
            }
        }
        let mut ranked: Vec<_> = scores
            .into_iter()
            .enumerate()
            .filter(|&(_, score)| score > 0.0)
            .collect();
        ranked.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(MAX_MATCHING_COMMITS);
        ranked
    }

    /// Sum BM25 scores per allowed file over the highest-ranking matching commits.
    pub fn commit_intent_matches(
        &self,
        query: &str,
        limit: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<CommitIntentHit> {
        if limit == 0 {
            return Vec::new();
        }
        let mut hits = HashMap::new();
        for (idx, score) in self.matching_commits(query) {
            let doc = &self.docs[idx];
            for file in &doc.files {
                if !allow_path(file) {
                    continue;
                }
                let hit = hits.entry(file).or_insert_with(|| CommitIntentHit {
                    path: file.clone(),
                    score: 0.0,
                    matching_commits: 0,
                    top_subject: doc.subject.clone(),
                });
                hit.score += score;
                hit.matching_commits += 1;
            }
        }
        let mut hits: Vec<_> = hits.into_values().collect();
        hits.sort_unstable_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.matching_commits.cmp(&a.matching_commits))
                .then_with(|| a.path.cmp(&b.path))
        });
        hits.truncate(limit);
        hits
    }
}

#[cfg(test)]
mod rose_tests {
    use super::*;

    fn commit(files: &[&str], body: &str) -> CommitRecord {
        CommitRecord {
            oid: "a".repeat(40),
            subject: String::new(),
            body: body.to_owned(),
            files: files.iter().map(|p| (*p).to_owned()).collect(),
        }
    }

    #[test]
    fn sixty_days_halves_the_weight_relative_to_the_latest_commit() {
        let pair = commit(&["a", "b"], "\x1fct:0");
        let index =
            CochangeIndex::from_commits(&[commit(&["a"], "\x1fct:5184000"), pair.clone(), pair]);
        let peers = index.also_changed("a", 1, |_| true);
        assert!((peers[0].jaccard - 0.5).abs() < f64::EPSILON);
        assert_eq!(peers[0].co_count, 2);
    }

    #[test]
    fn each_other_file_gets_an_equal_share_of_a_commit() {
        let group = commit(&["a", "b", "c", "d"], "");
        let index = CochangeIndex::from_commits(&[group.clone(), group, commit(&["a"], "")]);
        let peers = index.also_changed("a", 3, |_| true);
        assert_eq!(peers.len(), 3);
        assert!(peers.iter().all(|p| (p.jaccard - 0.4).abs() < f64::EPSILON));
    }

    #[test]
    fn confident_leaf_to_hub_does_not_imply_the_reverse() {
        let pair = commit(&["hub", "leaf"], "");
        let mut commits = vec![pair.clone(), pair];
        commits.extend(vec![commit(&["hub"], ""); 8]);
        let index = CochangeIndex::from_commits(&commits);
        let peers = index.also_changed("leaf", 1, |_| true);
        assert_eq!(peers[0].path, "hub");
        assert!((peers[0].confidence - 1.0).abs() < f64::EPSILON);
        assert!(index.also_changed("hub", 1, |_| true).is_empty());
    }

    #[test]
    fn only_a_valid_terminal_timestamp_is_excluded_from_bm25() {
        let index = CochangeIndex::from_commits(&[commit(&["a"], "details\x1fct:123456")]);
        assert!(index.matching_commits("ct 123456").is_empty());
        assert_eq!(index.matching_commits("details").len(), 1);
        let invalid = "details\x1fct:123456 extra";
        assert_eq!(split_commit_timestamp(invalid), (invalid, None));
    }
}

/// History is relative to the workspace, even for a subtree of a worktree.
#[derive(PartialEq, Eq)]
enum HistoryScope {
    Repo { lineage: String, prefix: String },
    Root(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BuildState {
    Idle,
    Running,
    Done,
}

struct HistoryView {
    // A lineage is already a stable cross-worktree identity. Without one,
    // keep unrelated providers with the same root spelling separate.
    provider: Option<Weak<dyn GitHistoryProvider>>,
    scope: HistoryScope,
    head: String,
    partition: Option<String>,
    // None until built, then cache even unavailable history for this HEAD.
    index: Mutex<Option<Option<Arc<CochangeIndex>>>>,
    build: Mutex<BuildState>,
    ready: Condvar,
}

const MAX_HISTORY_VIEWS: usize = 16;
static HISTORY: Mutex<VecDeque<Arc<HistoryView>>> = Mutex::new(VecDeque::new());

/// Clear the process-wide shared co-change history cache (e.g. on idle reclamation).
pub fn clear_cochange_cache() {
    let mut views = HISTORY.lock().unwrap_or_else(PoisonError::into_inner);
    views.clear();
    views.shrink_to_fit();
}

fn history_allows_for_root(root: &str, rel: &str, policy: Option<&ReadPolicy>) -> bool {
    if is_denied_secret_path(rel) {
        return false;
    }
    let Ok(joined) = path::resolve(rel, Some(root)) else {
        return false;
    };
    if path::below(root, &joined).is_none() {
        return false;
    }
    check_read(policy, &joined).is_ok()
}

fn history_view(
    provider: &Arc<dyn GitHistoryProvider>,
    scope: HistoryScope,
    head: String,
    partition: Option<String>,
) -> Arc<HistoryView> {
    let provider = matches!(scope, HistoryScope::Root(_)).then(|| Arc::downgrade(provider));
    let mut views = HISTORY.lock().unwrap_or_else(PoisonError::into_inner);
    views.retain(|v| v.provider.as_ref().is_none_or(|p| p.strong_count() != 0));
    let hit = views.iter().position(|v| {
        v.scope == scope && v.head == head && v.partition == partition
            && v.provider.as_ref().zip(provider.as_ref()).is_none_or(|(a, b)| a.ptr_eq(b))
    });
    let view = hit.and_then(|at| views.remove(at)).unwrap_or_else(|| {
        Arc::new(HistoryView {
            provider,
            scope,
            head,
            partition,
            index: Mutex::default(),
            build: Mutex::new(BuildState::Idle),
            ready: Condvar::new(),
        })
    });
    if views.len() >= MAX_HISTORY_VIEWS {
        views.pop_front();
    }
    views.push_back(Arc::clone(&view));
    view
}

impl WorkspaceCodeSearch {
    /// Attach a host history provider without reading the repository.
    #[must_use]
    pub fn with_git_history(mut self, provider: Arc<dyn GitHistoryProvider>) -> Self {
        self.git_history = Some(provider);
        self
    }

    pub fn git_history(&self) -> Option<Arc<dyn GitHistoryProvider>> {
        self.git_history.clone()
    }

    fn history_scope(&self, policy: Option<&ReadPolicy>) -> HistoryScope {
        let root = self.workspace_root.as_str();
        // An absolute policy can give two roots different visibility even with identical rules.
        if !policy_may_withhold_below(policy, root)
            && let Some(store) = self.shard_store.as_ref()
            && let Some(lineage) = store.repo_lineage_id(root)
        {
            let mut worktree = root;
            while let Some((parent, _)) = worktree.rsplit_once('/')
                && !parent.is_empty()
                && store.repo_lineage_id(parent).as_ref() == Some(&lineage)
            {
                worktree = parent;
            }
            return HistoryScope::Repo { lineage, prefix: root[worktree.len()..].to_owned() };
        }
        HistoryScope::Root(root.to_owned())
    }

    /// Whether history may name the workspace-relative `rel`: never a secret file, nor one `policy` refuses.
    pub(crate) fn history_allows(&self, rel: &str, policy: Option<&ReadPolicy>) -> bool {
        !is_denied_secret_path(rel) && self.validate_path(rel, policy).is_ok()
    }

    /// Build or return the cached co-change graph synchronously (used by prewarm).
    pub(crate) fn warm_cochange_sync(&self, policy: Option<&ReadPolicy>) {
        let _ = self.cochange_index_with_mode(policy, true);
    }

    /// The co-change graph of HEAD built from only the paths `policy` lets be read, so a denied file weighs on no
    /// score, count or commit-size cut.
    fn cochange_index(&self, policy: Option<&ReadPolicy>) -> Option<Arc<CochangeIndex>> {
        self.cochange_index_with_mode(policy, false)
    }

    fn cochange_index_with_mode(
        &self,
        policy: Option<&ReadPolicy>,
        wait_sync: bool,
    ) -> Option<Arc<CochangeIndex>> {
        let provider = self.git_history.as_ref()?;
        let head = provider.head_fingerprint(&self.workspace_root)?;
        let view = history_view(provider, self.history_scope(policy), head, policy_partition(policy));
        if let Some(cached) = view.index.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            return cached.clone();
        }
        let budget = if wait_sync {
            None
        } else {
            provider.cochange_wait_budget()
        };
        let Some(budget) = budget else {
            // Synchronous path for in-memory test providers and explicit prewarm.
            let mut slot = view.index.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = slot.as_ref() {
                return cached.clone();
            }
            let max_commits = provider.cochange_max_commits().min(MAX_COMMITS);
            let built = provider
                .recent_commits_readable(&self.workspace_root, max_commits, &|rel| {
                    self.history_allows(rel, policy)
                })
                .map(|commits| Arc::new(CochangeIndex::from_commits(&commits)));
            // A checkout racing the read must not publish the new history under the old HEAD.
            if provider.head_fingerprint(&self.workspace_root).as_ref() == Some(&view.head) {
                *slot = Some(built.clone());
                *view.build.lock().unwrap_or_else(PoisonError::into_inner) = BuildState::Done;
                view.ready.notify_all();
            }
            return built;
        };
        // Time-budgeted background build for slow process-backed git history providers.
        let spawn = {
            let mut state = view.build.lock().unwrap_or_else(PoisonError::into_inner);
            if *state == BuildState::Done {
                return view
                    .index
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
                    .flatten();
            }
            if *state == BuildState::Idle {
                *state = BuildState::Running;
                true
            } else {
                false
            }
        };
        if spawn {
            let provider = Arc::clone(provider);
            let root = self.workspace_root.clone();
            let policy_owned = policy.cloned();
            let bg_view = Arc::clone(&view);
            let max_commits = provider.cochange_max_commits().min(MAX_COMMITS);
            let spawned = std::thread::Builder::new()
                .name("cochange-build".into())
                .spawn(move || {
                    let built = provider
                        .recent_commits_readable(&root, max_commits, &|rel| {
                            history_allows_for_root(&root, rel, policy_owned.as_ref())
                        })
                        .map(|commits| Arc::new(CochangeIndex::from_commits(&commits)));
                    let head_matches =
                        provider.head_fingerprint(&root).as_ref() == Some(&bg_view.head);
                    if head_matches {
                        *bg_view.index.lock().unwrap_or_else(PoisonError::into_inner) = Some(built);
                    }
                    let mut state = bg_view.build.lock().unwrap_or_else(PoisonError::into_inner);
                    *state = if head_matches {
                        BuildState::Done
                    } else {
                        BuildState::Idle
                    };
                    bg_view.ready.notify_all();
                });
            if spawned.is_err() {
                let mut state = view.build.lock().unwrap_or_else(PoisonError::into_inner);
                *state = BuildState::Idle;
                view.ready.notify_all();
                return None;
            }
        }
        let deadline = Instant::now() + budget;
        let mut state = view.build.lock().unwrap_or_else(PoisonError::into_inner);
        while *state == BuildState::Running {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (guard, timeout) = view
                .ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            state = guard;
            if timeout.timed_out() {
                break;
            }
        }
        if *state == BuildState::Done {
            drop(state);
            view.index
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .flatten()
        } else {
            None
        }
    }

    /// Co-change peers still indexed and readable in this workspace.
    pub fn also_changed_with(
        &self,
        rel_path: &str,
        limit: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<CochangePeer> {
        self.also_changed_readable(rel_path, limit, None, allow_path)
    }

    /// [`Self::also_changed_with`], scored from only the history `policy` lets be read.
    pub fn also_changed_readable(
        &self,
        rel_path: &str,
        limit: usize,
        policy: Option<&ReadPolicy>,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<CochangePeer> {
        let Some(index) = self.cochange_index(policy) else {
            return Vec::new();
        };
        index.also_changed(rel_path, limit, |p| self.has_file(p) && allow_path(p))
    }

    /// Co-change peers of any seed, restricted to live, readable files.
    pub fn also_changed_for_files(
        &self,
        paths: &[&str],
        limit: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<CochangePeer> {
        self.also_changed_for_files_readable(paths, limit, None, allow_path)
    }

    /// [`Self::also_changed_for_files`], scored from only the history `policy` lets be read.
    pub fn also_changed_for_files_readable(
        &self,
        paths: &[&str],
        limit: usize,
        policy: Option<&ReadPolicy>,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<CochangePeer> {
        let Some(index) = self.cochange_index(policy) else {
            return Vec::new();
        };
        index.also_changed_for_files(paths, limit, |p| self.has_file(p) && allow_path(p))
    }

    /// Commit-message matches restricted to live, readable files.
    pub fn commit_intent_matches(
        &self,
        query: &str,
        limit: usize,
        allow_path: impl Fn(&str) -> bool,
    ) -> Vec<CommitIntentHit> {
        let Some(index) = self.cochange_index(None) else {
            return Vec::new();
        };
        index.commit_intent_matches(query, limit, |p| self.has_file(p) && allow_path(p))
    }
}

#[cfg(test)]
#[path = "cochange_tests.rs"]
mod tests;
