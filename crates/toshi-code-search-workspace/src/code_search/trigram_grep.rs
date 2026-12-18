//! A warm shard can rule out a file, but only the live grep walk can supply a match.

#[cfg(any(test, feature = "test-support"))]
use toshi_code_search::ImmutableShard;
pub use toshi_code_search::extract_trigram_query;
use toshi_code_search::{ShardTrigramSnapshot, TrigramQuery};

use super::WorkspaceCodeSearch;
use crate::pack::{fs::Stat, path};

pub struct TrigramPrefilter {
    workspace_root: String,
    snapshot: ShardTrigramSnapshot,
}

impl WorkspaceCodeSearch {
    pub fn trigram_prefilter(&self, start: &str, query: &TrigramQuery) -> Option<TrigramPrefilter> {
        if !self.workspace_indexed || self.gitignore_unreadable || !self.covers(start) {
            return None;
        }
        let snapshot = self.index.trigram_prefilter_snapshot(query)?;
        Some(TrigramPrefilter {
            workspace_root: self.workspace_root.clone(),
            snapshot,
        })
    }
}

pub enum FileDecision<'a> {
    /// Read and regex-scan the live file.
    MustScan,
    /// The listing digest verifies that this non-candidate is unchanged.
    SkipVerified,
    /// Verify this non-candidate's base digest before skipping it.
    VerifyDigest(&'a str),
}

impl TrigramPrefilter {
    pub fn classify(&self, file: &Stat) -> FileDecision<'_> {
        let Some(rel) = path::below(&self.workspace_root, &file.path) else {
            return FileDecision::MustScan;
        };
        let snapshot = &self.snapshot;
        if snapshot.delta_paths.contains(rel) {
            return FileDecision::MustScan;
        }
        let Some(id) = snapshot.shard.doc_id_by_path(rel) else {
            return FileDecision::MustScan;
        };
        if snapshot.is_tombstoned(id) {
            return FileDecision::MustScan;
        }
        let Some(doc) = snapshot.shard.doc(id) else {
            return FileDecision::MustScan;
        };
        if file.size != doc.raw_len as u64 || snapshot.candidate_base_ids.binary_search(&id).is_ok()
        {
            return FileDecision::MustScan;
        }
        if file.digest.is_empty() {
            snapshot
                .shard
                .sha256_text_borrowed(id)
                .map_or(FileDecision::MustScan, FileDecision::VerifyDigest)
        } else if doc.matches_sha256_text(&file.digest) {
            FileDecision::SkipVerified
        } else {
            FileDecision::MustScan
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn shard(&self) -> &ImmutableShard {
        &self.snapshot.shard
    }
}
