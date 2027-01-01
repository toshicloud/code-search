//! Bounded, short-lived cache of discovered candidate file lists for cold Lazy-AST queries.
//!
//! While a background prewarm walk is building the full index, consecutive cold queries avoid
//! repeating the full directory traversal (`list_batch`) and ignore-rule parsing. Only the
//! `(rel, abs)` candidate path list is cached; file contents are still read live from disk and
//! matched files are still verified with `stat_batch` so stale contents are never served.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ReadPolicy;

/// Maximum workspace/policy entries retained in a [`ColdDiscoveryCache`].
pub(crate) const COLD_DISCOVERY_CACHE_MAX_ENTRIES: usize = 4;

/// Maximum lifetime of a cached candidate file list before re-walking the directory tree.
pub(crate) const COLD_DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
struct ColdDiscoveryKey {
    root: String,
    policy_fingerprint: Option<String>,
    max_files: usize,
}

impl ColdDiscoveryKey {
    fn new(root: &str, policy: Option<&ReadPolicy>, max_files: usize) -> Self {
        Self {
            root: normalize_root(root),
            policy_fingerprint: policy_fingerprint(policy),
            max_files,
        }
    }
}

struct ColdDiscoveryEntry {
    key: ColdDiscoveryKey,
    files: Arc<Vec<(String, String)>>,
    captured_at: Instant,
}

/// Bounded LRU + TTL cache storing discovered `(rel, abs)` candidate lists for cold queries.
#[derive(Default)]
pub(crate) struct ColdDiscoveryCache {
    entries: VecDeque<ColdDiscoveryEntry>,
}

impl ColdDiscoveryCache {
    pub(crate) fn get(
        &mut self,
        root: &str,
        policy: Option<&ReadPolicy>,
        max_files: usize,
    ) -> Option<Arc<Vec<(String, String)>>> {
        let now = Instant::now();
        self.prune_expired(now);
        let key = ColdDiscoveryKey::new(root, policy, max_files);
        let pos = self.entries.iter().position(|entry| entry.key == key)?;
        let entry = self.entries.remove(pos)?;
        let files = Arc::clone(&entry.files);
        self.entries.push_back(entry);
        Some(files)
    }

    pub(crate) fn put(
        &mut self,
        root: &str,
        policy: Option<&ReadPolicy>,
        max_files: usize,
        files: Arc<Vec<(String, String)>>,
    ) {
        let now = Instant::now();
        self.prune_expired(now);
        let key = ColdDiscoveryKey::new(root, policy, max_files);
        if let Some(pos) = self.entries.iter().position(|entry| entry.key == key) {
            self.entries.remove(pos);
        }
        while self.entries.len() >= COLD_DISCOVERY_CACHE_MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(ColdDiscoveryEntry {
            key,
            files,
            captured_at: now,
        });
    }

    pub(crate) fn invalidate_root(&mut self, root: &str) {
        let normalized = normalize_root(root);
        self.entries.retain(|entry| entry.key.root != normalized);
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
    }

    fn prune_expired(&mut self, now: Instant) {
        self.entries
            .retain(|entry| now.saturating_duration_since(entry.captured_at) < COLD_DISCOVERY_CACHE_TTL);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn backdate(&mut self, by: Duration) {
        for entry in &mut self.entries {
            if let Some(earlier) = entry.captured_at.checked_sub(by) {
                entry.captured_at = earlier;
            }
        }
    }
}

fn normalize_root(root: &str) -> String {
    let trimmed = root.trim_end_matches('/');
    if trimmed.is_empty() && root.starts_with('/') {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn policy_fingerprint(policy: Option<&ReadPolicy>) -> Option<String> {
    let policy = policy?;
    let bytes = serde_json::to_vec(&(&policy.read_denies, &policy.read_exceptions)).ok()?;
    Some(toshi_code_search::sha256::sha256_hex(&bytes))
}