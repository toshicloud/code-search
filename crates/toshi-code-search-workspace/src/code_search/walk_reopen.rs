//! Nearest-shard partial reopen (`>= 70%` overlap + `BaseLayer` tombstones + delta overlay) and repository lineage
//! shard discovery for [`WorkspaceCodeSearch`].

use std::collections::BTreeMap;
use std::sync::Arc;

use toshi_code_search::sha256::sha256_hex;
use toshi_code_search::shard_store::IndexShardStore;

use super::{WorkspaceCodeSearch, manifest_id, partitioned_lineage};
use crate::parse_cache::is_valid_hex64;

/// The fewest files a whole walk of the workspace holds before it is sealed into a base shard.
pub(super) const SHARD_MIN_FILES: usize = 64;

/// State accumulated during a whole-workspace walk when cached shard candidates exist for this workspace or repo.
pub(super) struct ReopenPlan {
    /// Candidate `TSHCS001` shard keys in priority order: exact saved manifest key first, then repo lineage keys.
    candidate_keys: Vec<String>,
    /// Live walked files mapped to their validated `"sha256:<hex64>"` digest (stripped to lowercase hex64) when
    /// provided by `stat`.
    live_digests: BTreeMap<String, Option<String>>,
    /// Total stat-reported bytes across `live_digests`, bounded by `max_indexed_bytes`.
    queued_bytes: u64,
    /// Whether at least one file has provided a valid `stat.digest`.
    saw_any_digest: bool,
}

impl ReopenPlan {
    /// Record one stated file into the reopen plan. Returns `false` if this walk cannot benefit from deferred
    /// partial reopen (for example, a backend that omits `stat.digest` entirely or exceeds `max_bytes`), signaling
    /// the walk to stream reads immediately.
    pub(super) fn record(&mut self, rel: &str, digest: &str, size: u64, max_bytes: usize) -> bool {
        let hex = digest
            .strip_prefix("sha256:")
            .filter(|h| is_valid_hex64(h))
            .map(str::to_owned);
        if hex.is_some() {
            self.saw_any_digest = true;
        } else if !self.saw_any_digest {
            // Backend omits stat digests on the very first file: stream reads immediately instead of buffering all.
            return false;
        }
        let queued = self.queued_bytes.saturating_add(size);
        if queued >= max_bytes as u64 {
            return false;
        }
        self.queued_bytes = queued;
        self.live_digests.insert(rel.to_owned(), hex);
        true
    }
}

impl WorkspaceCodeSearch {
    /// The lineage this index's shards are recorded and found under: its repository's, within its policy partition.
    pub(super) fn lineage_id(&self, store: &dyn IndexShardStore) -> Option<String> {
        store
            .repo_lineage_id(&self.workspace_root)
            .map(|repo_id| partitioned_lineage(repo_id, self.partition.as_deref()))
    }

    /// Build a [`ReopenPlan`] when a shard store is attached and at least one candidate shard key exists from either
    /// this workspace's saved manifest or its repository lineage (`repo_lineage_id` -> `repo_shards`).
    pub(super) fn start_reopen_plan(&self) -> Option<ReopenPlan> {
        let store = self.shard_store.as_ref()?;
        let mut keys = Vec::new();
        if let Some(manifest) = self.parse_cache.as_ref().and_then(|c| {
            c.load_manifest(&manifest_id(
                &self.workspace_root,
                self.partition.as_deref(),
            ))
        }) && let Some(hashes) = manifest
            .files
            .iter()
            .map(|(rel, hex)| Some((rel.as_str(), hex32(hex)?)))
            .collect::<Option<Vec<_>>>()
        {
            keys.push(shard_key(self.partition.as_deref(), hashes.into_iter()));
        }
        if let Some(repo_id) = self.lineage_id(store.as_ref()) {
            for key in store.repo_shards(&repo_id) {
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        if keys.is_empty() {
            return None;
        }
        Some(ReopenPlan {
            candidate_keys: keys,
            live_digests: BTreeMap::new(),
            queued_bytes: 0,
            saw_any_digest: false,
        })
    }

    /// Try mounting the best candidate shard from `plan` (`>= 70%` overlap with live files) as this empty index's
    /// base layer with tombstones for deleted/modified/ignored/escaped docs.
    ///
    /// Returns `Some(live_base_bytes)` and retains ONLY the unmatched delta files in `queued` when mounted; returns
    /// `None` (leaving `queued` intact for a full cold walk) when no candidate qualifies.
    pub(super) fn apply_nearest_shard(
        &mut self,
        plan: ReopenPlan,
        queued: &mut Vec<(String, String)>,
    ) -> Option<usize> {
        let store = self.shard_store.clone()?;
        let (matched_paths, live_base_bytes, matched_key) = self.index.reopen_nearest_shard_in(
            store.as_ref(),
            &plan.candidate_keys,
            &plan.live_digests,
            SHARD_MIN_FILES,
            self.max_indexed_bytes,
            Some(&self.workspace_root),
        )?;
        queued.retain(|(rel, _)| !matched_paths.contains(rel));
        self.files = matched_paths.into_iter().collect();
        self.bump();
        if queued.is_empty()
            && self.index.is_sealed()
            && let Some(repo_id) = self.lineage_id(store.as_ref())
        {
            store.record_repo_shard(&repo_id, &matched_key);
        }
        Some(live_base_bytes)
    }

    /// Seal the index into a base shard in the shard store, where there is one, keyed by what it holds
    /// ([`shard_key`]), and record the shard key under the workspace's repository lineage id if available.
    pub(super) fn seal_base_shard(&mut self) {
        let Some(store) = self.shard_store.as_ref().map(Arc::clone) else {
            return;
        };
        let index = &self.index;
        let key = shard_key(
            self.partition.as_deref(),
            self.files.iter().map(|rel| {
                (
                    rel.as_str(),
                    index.file_sha256_bytes(rel).unwrap_or([0u8; 32]),
                )
            }),
        );
        if self
            .index
            .seal_to_shard_in(store.as_ref(), &key, Some(&self.workspace_root))
            && let Some(repo_id) = self.lineage_id(store.as_ref())
        {
            store.record_repo_shard(&repo_id, &key);
        }
    }
}

/// The key a shard of `files` is kept under: the SHA-256 of `TSHCS001\0v3\0` (so an earlier version's key never
/// names it), the policy partition it was walked under and a NUL, then, per path in order, its length (`u32` LE),
/// its bytes and its text's raw SHA-256.
pub(super) fn shard_key<'a>(
    partition: Option<&str>,
    files: impl Iterator<Item = (&'a str, [u8; 32])>,
) -> String {
    let mut named = b"TSHCS001\0v3\0".to_vec();
    named.extend_from_slice(partition.unwrap_or_default().as_bytes());
    named.push(0);
    for (rel, sha) in files {
        named.extend_from_slice(&(rel.len() as u32).to_le_bytes());
        named.extend_from_slice(rel.as_bytes());
        named.extend_from_slice(&sha);
    }
    sha256_hex(&named)
}

/// The 32 bytes 64 hex digits spell.
pub(super) fn hex32(hex: &str) -> Option<[u8; 32]> {
    let bytes: Option<Vec<u8>> = (0..32)
        .map(|at| u8::from_str_radix(hex.get(at * 2..at * 2 + 2)?, 16).ok())
        .collect();
    bytes?.try_into().ok().filter(|_| hex.len() == 64)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::Arc;

    use crate::FsError;

    use super::*;
    use crate::code_search::engine::GraphCaps;
    use crate::pack::fs::{Contents, Fs, Stat, test_fs::MemFs};
    use crate::parse_cache::{InMemoryParseBlobStore, ParseBlobStore, content_hash_hex};
    use crate::shard_store::InMemoryShardStore;

    struct DigestCountingFs {
        inner: MemFs,
        reads: RefCell<Vec<String>>,
    }

    impl DigestCountingFs {
        fn new(files: &[(String, String)]) -> Self {
            Self {
                inner: MemFs::from_owned(files),
                reads: RefCell::new(Vec::new()),
            }
        }
    }

    impl Fs for DigestCountingFs {
        fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
            let Some(mut st) = self.inner.stat(at)? else {
                return Ok(None);
            };
            if !st.dir
                && let Ok(c) = self.inner.read(at)
            {
                st.digest = format!("sha256:{}", content_hash_hex(&c.bytes));
            }
            Ok(Some(st))
        }
        fn read(&self, at: &str) -> Result<Contents, FsError> {
            self.reads.borrow_mut().push(at.to_owned());
            let mut c = self.inner.read(at)?;
            c.digest = format!("sha256:{}", content_hash_hex(&c.bytes));
            Ok(c)
        }
        fn list(&self, folder: &str) -> Result<Vec<Stat>, FsError> {
            self.inner.list(folder)
        }
        fn write(&self, at: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(at, bytes, if_digest)
        }
        fn delete(&self, at: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(at, if_digest)
        }
    }

    fn repo_files(root: &str, count: usize) -> Vec<(String, String)> {
        (0..count)
            .map(|i| {
                let body = match i {
                    0 => "pub fn shared_target() -> usize { 1 }\npub fn caller_zero() -> usize { shared_target() }\n".to_owned(),
                    4 => "pub fn deleted_four_unique() -> usize { shared_target() + 4 }\n".to_owned(),
                    5 => "pub fn deleted_five_unique() -> usize { shared_target() + 5 }\n".to_owned(),
                    _ => format!("pub fn item_{i:02}() -> usize {{ shared_target() + {i} }}\n"),
                };
                (format!("{root}/src/f{i:02}.rs"), body)
            })
            .collect()
    }

    #[test]
    fn nearest_shard_partial_reopen_across_worktree_reads_only_delta_and_matches_fresh_index() {
        let parse_store: Arc<dyn ParseBlobStore> = Arc::new(InMemoryParseBlobStore::new());
        let mem_shards = Arc::new(InMemoryShardStore::new());
        let repo_id = "a".repeat(64);
        mem_shards.set_repo_lineage("/wt1", &repo_id);
        mem_shards.set_repo_lineage("/wt2", &repo_id);
        let shard_store: Arc<dyn IndexShardStore> = mem_shards.clone();

        // Seal 66-file base shard from /wt1.
        let wt1_fs = DigestCountingFs::new(&repo_files("/wt1", 66));
        let mut wt1 = WorkspaceCodeSearch::new("/wt1")
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        assert_eq!(wt1.index_workspace(&wt1_fs, None).unwrap().indexed, 66);
        assert_eq!(mem_shards.writes(), 1);
        assert_eq!(shard_store.repo_shards(&repo_id).len(), 1);

        // /wt2: modify 3 files (f01..f03), delete 2 files (f04..f05), add 2 new files (added_a, added_b).
        let mut wt2_files = repo_files("/wt2", 66);
        wt2_files.retain(|(p, _)| !p.ends_with("f04.rs") && !p.ends_with("f05.rs"));
        for (p, body) in &mut wt2_files {
            if p.ends_with("f01.rs") {
                *body = "pub fn modified_one() -> usize { shared_target() + 101 }\n".to_owned();
            } else if p.ends_with("f02.rs") {
                *body = "pub fn modified_two() -> usize { 202 }\n".to_owned();
            } else if p.ends_with("f03.rs") {
                *body = "pub fn modified_three() -> usize { 303 }\n".to_owned();
            }
        }
        wt2_files.push((
            "/wt2/src/added_a.rs".into(),
            "pub fn brand_new_alpha() -> usize { shared_target() }\n".into(),
        ));
        wt2_files.push((
            "/wt2/src/added_b.rs".into(),
            "pub fn brand_new_beta() -> usize { 999 }\n".into(),
        ));

        let wt2_fs = DigestCountingFs::new(&wt2_files);
        let mut wt2 = WorkspaceCodeSearch::new("/wt2")
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        let stats = wt2.index_workspace(&wt2_fs, None).unwrap();
        assert_eq!(stats.indexed, 66);
        assert!(
            wt2.index.has_base_shard(),
            "sibling worktree must mount base shard via lineage"
        );
        // ONLY the 5 changed/added files are read (not the 61 unchanged files)!
        assert_eq!(
            wt2_fs.reads.borrow().len(),
            5,
            "reads: {:?}",
            wt2_fs.reads.borrow()
        );
        // Churn is 5 tombstones + 5 delta = 10 <= max(200, 66/10), so no redundant reseal.
        assert_eq!(mem_shards.writes(), 1);

        // Deleted files return 0 hits; modified & added files are searchable.
        assert!(!wt2.has_file("src/f04.rs") && !wt2.has_file("src/f05.rs"));
        assert!(
            wt2.search("deleted_four_unique", 10).is_empty(),
            "deleted file must be tombstoned"
        );
        assert!(
            wt2.search("deleted_five_unique", 10).is_empty(),
            "deleted file must be tombstoned"
        );
        assert!(!wt2.search("modified_one", 10).is_empty());
        assert!(!wt2.search("brand_new_alpha", 10).is_empty());

        // Compare BM25 search & CallGraph against a fresh unsharded index over the exact same files!
        let fresh_fs = DigestCountingFs::new(&wt2_files);
        let mut fresh = WorkspaceCodeSearch::new("/wt2").unwrap();
        fresh.index_workspace(&fresh_fs, None).unwrap();
        for q in [
            "shared_target",
            "modified_one",
            "brand_new_alpha",
            "item_42",
            "deleted_four_unique",
        ] {
            assert_eq!(
                wt2.search(q, 20),
                fresh.search(q, 20),
                "BM25 parity for query {q:?}"
            );
        }
        let target_sym = wt2
            .symbols_in("src/f00.rs")
            .iter()
            .find(|s| s.name == "shared_target")
            .unwrap()
            .clone();
        let caps = GraphCaps {
            callers: 100,
            tests: 100,
            callees: 100,
        };
        let overlay_graph = wt2.symbol_graph("src/f00.rs", &target_sym, caps, |_| true);
        let fresh_graph = fresh.symbol_graph("src/f00.rs", &target_sym, caps, |_| true);
        assert_eq!(
            overlay_graph, fresh_graph,
            "CallGraph parity across BaseLayer tombstones + live delta"
        );
    }

    #[test]
    fn a_shard_sealed_under_one_policy_is_never_mounted_under_another() {
        let parse_store: Arc<dyn ParseBlobStore> = Arc::new(InMemoryParseBlobStore::new());
        let mem_shards = Arc::new(InMemoryShardStore::new());
        mem_shards.set_repo_lineage("/wt1", "c".repeat(64));
        let shard_store: Arc<dyn IndexShardStore> = mem_shards.clone();
        let mut files = repo_files("/wt1", 80);
        files.push((
            "/wt1/private/key.rs".into(),
            "pub fn partitioned_secret() {}\n".into(),
        ));
        let deny = |entries: &[&str]| crate::ReadPolicy {
            read_denies: entries.iter().map(|entry| (*entry).to_owned()).collect(),
            ..Default::default()
        };
        let walk = |policy: Option<&crate::ReadPolicy>| {
            let fs = DigestCountingFs::new(&files);
            let mut index = WorkspaceCodeSearch::new("/wt1")
                .unwrap()
                .with_parse_cache(Arc::clone(&parse_store))
                .with_shard_store(Arc::clone(&shard_store));
            index.index_workspace(&fs, policy).unwrap();
            let reads = fs.reads.borrow().clone();
            (index, reads)
        };
        let (loose, strict) = (deny(&[]), deny(&["/wt1/private/**"]));
        assert_eq!(walk(Some(&loose)).1.len(), 81, "cold");
        assert_eq!(walk(Some(&loose)).1.len(), 0, "its own shard reopens");

        // Almost every file matches the loose shard, and still none of it is mounted.
        let (index, reads) = walk(Some(&strict));
        assert_eq!(reads.len(), 80, "the strict policy walks for itself");
        assert!(!reads.iter().any(|at| at.contains("private")));
        assert!(!index.has_file("private/key.rs"));
        assert!(index.search("partitioned_secret", 5).is_empty());
        assert_eq!(walk(Some(&strict)).1.len(), 0, "then reopens its own");
        // Naming no policy is a partition of its own too.
        assert_eq!(walk(None).1.len(), 81);
        assert_eq!(mem_shards.writes(), 3);
    }

    #[test]
    fn a_secret_name_is_neither_stated_nor_read_nor_parsed() {
        struct Watched(DigestCountingFs, RefCell<Vec<String>>);
        impl Fs for Watched {
            fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
                self.1.borrow_mut().push(at.to_owned());
                self.0.stat(at)
            }
            fn read(&self, at: &str) -> Result<Contents, FsError> {
                self.1.borrow_mut().push(at.to_owned());
                self.0.read(at)
            }
            fn list(&self, at: &str) -> Result<Vec<Stat>, FsError> {
                self.0.list(at)
            }
            fn write(&self, at: &str, bytes: &[u8], digest: &str) -> Result<String, FsError> {
                self.0.write(at, bytes, digest)
            }
            fn delete(&self, at: &str, digest: &str) -> Result<(), FsError> {
                self.0.delete(at, digest)
            }
        }
        let secrets = ["foo.env", "foo.env.ts", ".env.dist", "keys/id_rsa"];
        let mut files: Vec<(String, String)> = secrets
            .iter()
            .map(|name| {
                (
                    format!("/w/{name}"),
                    "export function hush() {}\n".to_owned(),
                )
            })
            .collect();
        files.push(("/w/.env.example".into(), "HUSH=1\n".into()));
        let fs = Watched(DigestCountingFs::new(&files), RefCell::default());
        let mut index = WorkspaceCodeSearch::new("/w").unwrap();
        index.index_workspace(&fs, None).unwrap();
        for name in secrets {
            index.index_subtree(&fs, None, name).unwrap();
            assert_eq!(index.indexed_files(), 0, "{name}");
        }
        let read = fs.0.reads.borrow().clone();
        assert!(
            !read
                .iter()
                .any(|at| secrets.iter().any(|s| at.ends_with(s))),
            "{read:?}"
        );
        let mut index = WorkspaceCodeSearch::new("/w").unwrap();
        fs.1.borrow_mut().clear();
        index.index_workspace(&fs, None).unwrap();
        let touched = fs.1.borrow();
        assert!(
            !touched
                .iter()
                .any(|at| secrets.iter().any(|s| at.ends_with(s))),
            "{touched:?}"
        );
        assert!(index.has_file(".env.example"));
        // An edit of one isn't parsed on its way to being refused.
        let store: Arc<dyn ParseBlobStore> = Arc::new(InMemoryParseBlobStore::new());
        let index = WorkspaceCodeSearch::new("/w")
            .unwrap()
            .with_parse_cache(store);
        let edit = index
            .edit_prep()
            .prepare("/w/foo.env.ts", "export function hush() {}\n");
        assert_eq!(edit.parses(), 0);
    }

    #[test]
    fn below_70_percent_overlap_falls_back_to_full_rebuild() {
        let parse_store: Arc<dyn ParseBlobStore> = Arc::new(InMemoryParseBlobStore::new());
        let mem_shards = Arc::new(InMemoryShardStore::new());
        let repo_id = "b".repeat(64);
        mem_shards.set_repo_lineage("/wt1", &repo_id);
        mem_shards.set_repo_lineage("/wt2", &repo_id);
        let shard_store: Arc<dyn IndexShardStore> = mem_shards.clone();

        let wt1_fs = DigestCountingFs::new(&repo_files("/wt1", 64));
        let mut wt1 = WorkspaceCodeSearch::new("/wt1")
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        wt1.index_workspace(&wt1_fs, None).unwrap();
        assert_eq!(mem_shards.writes(), 1);

        // Mutate 25 of 64 files (~60.9% overlap < 70%).
        let mut wt2_files = repo_files("/wt2", 64);
        for (i, (_, body)) in wt2_files.iter_mut().take(25).enumerate() {
            *body = format!("pub fn rewritten_{i:02}() -> usize {{ {i} }}\n");
        }
        let wt2_fs = DigestCountingFs::new(&wt2_files);
        let mut wt2 = WorkspaceCodeSearch::new("/wt2")
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        assert_eq!(wt2.index_workspace(&wt2_fs, None).unwrap().indexed, 64);
        assert_eq!(
            wt2_fs.reads.borrow().len(),
            64,
            "below 70% overlap must fall back to full read"
        );
        assert_eq!(mem_shards.writes(), 2, "full rebuild seals a fresh shard");
    }
}
