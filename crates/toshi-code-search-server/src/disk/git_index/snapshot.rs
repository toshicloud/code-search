//! Cache only the parsed index. Recheck access and working-tree filters on
//! every open, including tracked nested attributes discovered by the parser.

use super::*;
use crate::disk::disk_fs::SnapshotCache;

// The same index has different relative paths under different workspace roots.
// The repository identity and object format also affect the parsed result.
type ViewKey = (PathBuf, PathBuf, String, usize);
static INDEXES: SnapshotCache<ViewKey, GitIndexSnapshot> = SnapshotCache::new();

pub(in crate::disk) fn clear_snapshot_cache() {
    INDEXES.clear();
}

impl GitIndexSnapshot {
    #[cfg(test)]
    pub(crate) fn load(root: &Path) -> Option<Arc<Self>> {
        Self::load_readable(root, None)
    }

    pub(crate) fn load_readable(root: &Path, policy: Option<&ReadPolicy>) -> Option<Arc<Self>> {
        let real_root = std::fs::canonicalize(root).ok()?;
        let (dirs, worktree) = find_worktree(&real_root)?;
        let subdir = real_root.strip_prefix(worktree).ok()?.to_str()?;
        let index = dirs.gitdir.join("index");
        let real_index = index.canonicalize().ok();
        for name in [Some(worktree.join(".git/index")), Some(index), real_index]
            .iter()
            .flatten()
        {
            check_read(policy, &name.to_string_lossy()).ok()?;
        }
        let gitdir_fd = open_dir_nofollow(&dirs.gitdir).ok()?;
        let commondir_fd = open_dir_nofollow(&dirs.commondir).ok()?;
        if has_working_tree_filters(&real_root, worktree, &gitdir_fd, &commondir_fd, policy) {
            return None;
        }
        let oid_len = detect_oid_len(&commondir_fd);
        let file = File::from(open_at(gitdir_fd.as_raw_fd(), OsStr::new("index"), OPEN_FILE).ok()?);
        let key = (
            dirs.gitdir,
            real_root.clone(),
            dirs.repo_id.clone(),
            oid_len,
        );
        let view = INDEXES.load(key, file, MAX_INDEX_BYTES, |bytes, mtime| {
            let mut snapshot = parse_index_bytes(bytes, oid_len, dirs.repo_id, mtime)?;
            if !subdir.is_empty() {
                let prefix = format!("{subdir}/");
                snapshot
                    .nested_gitattributes
                    .retain(|rel| rel.starts_with(&prefix));
                snapshot.entries = snapshot
                    .entries
                    .into_iter()
                    .filter_map(|(path, entry)| {
                        Some((path.strip_prefix(&prefix)?.to_owned(), entry))
                    })
                    .collect();
            }
            Some(snapshot)
        })?;
        for rel in &view.nested_gitattributes {
            if nested_gitattributes_has_filters(worktree, rel, policy) {
                return None;
            }
        }
        Some(view)
    }
}
