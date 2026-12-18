//! Scoped root + nested `.gitignore` / `.ignore` matcher stack for [`WorkspaceCodeSearch`], matching Git's
//! deepest-folder precedence (within a folder `.ignore` overrides `.gitignore`, which overrides root
//! `.git/info/exclude`) with strict symlink/escape refusal on every ignore file.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

use crate::ReadPolicy;
use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};

use super::walk::{GIT_DIR, GITIGNORE, IGNORE, IndexStats, skip};
use super::{WorkspaceCodeSearch, is_same_or_descendant};
use crate::pack::fs::{Fs, is_not_found};
use crate::pack::{path, sandbox_fs};

/// Maximum bytes read from a nested `<dir>/.gitignore` or `.ignore` file.
pub(super) const MAX_NESTED_GITIGNORE_BYTES: usize = 256 * 1024;

fn is_extra_obvious_binary_ext(rel: &str) -> bool {
    const BINARY: &[&str] = &[
        "webp",
        "mp4",
        "ttf",
        "otf",
        "sqlite",
        "db",
        "parquet",
        "safetensors",
        "pyc",
        "jar",
        "rlib",
        "zst",
        "7z",
    ];
    rel.rsplit('/')
        .next()
        .and_then(|leaf| leaf.rsplit_once('.'))
        .is_some_and(|(_, ext)| BINARY.iter().any(|name| ext.eq_ignore_ascii_case(name)))
}

// The walk already checks exact names. Also reject case variants on macOS.
#[cfg(any(target_os = "macos", test))]
fn is_junk_dir_folded(rel: &str, case_insensitive: bool) -> bool {
    const JUNK_DIRS: &[&str] = &[
        "node_modules",
        "target",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".cache",
        ".cargo",
        ".rustup",
        ".next",
        ".nuxt",
        ".turbo",
        ".parcel-cache",
        ".tox",
        ".gradle",
        "bazel-out",
        "bazel-bin",
        ".bazel",
        "dist",
        "build",
        "coverage",
    ];
    rel.rsplit('/').next().is_some_and(|leaf| {
        JUNK_DIRS
            .iter()
            .any(|name| leaf == *name || (case_insensitive && leaf.eq_ignore_ascii_case(name)))
    })
}

fn scope_key(dir: &str) -> Cow<'_, str> {
    #[cfg(target_os = "macos")]
    if dir.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Cow::Owned(dir.to_ascii_lowercase());
    }
    Cow::Borrowed(dir)
}

/// Matchers scoped to one directory: `.ignore` overrides `.gitignore`.
#[derive(Default)]
struct Scope {
    gitignore: Option<Gitignore>,
    ignore: Option<Gitignore>,
}

/// Root `.gitignore`, root `.ignore`, root `.git/info/exclude`, plus nested `.gitignore` / `.ignore` matchers
/// discovered during a walk or edit.
#[derive(Default)]
pub(super) struct IgnoreStack {
    root_exclude: Option<Gitignore>,
    root: Option<Gitignore>,
    root_ignore: Option<Gitignore>,
    nested: BTreeMap<String, Scope>,
}

impl IgnoreStack {
    pub(super) fn has_root(&self) -> bool {
        self.root.is_some() || self.root_ignore.is_some() || self.root_exclude.is_some()
    }

    pub(super) fn clear(&mut self) {
        self.root = None;
        self.root_ignore = None;
        self.root_exclude = None;
        self.nested.clear();
    }

    pub(super) fn clear_root(&mut self) {
        self.root = None;
        self.root_ignore = None;
        self.root_exclude = None;
    }

    pub(super) fn clear_nested(&mut self) {
        self.nested.clear();
    }

    /// Replace the root `.gitignore` matcher with rules parsed from `text`.
    pub(super) fn set_root(&mut self, workspace_root: &str, text: &str) -> Result<(), String> {
        self.root = Some(build_matcher(workspace_root, GITIGNORE, text)?);
        Ok(())
    }

    /// Replace the root `.ignore` matcher with rules parsed from `text`.
    pub(super) fn set_root_ignore(
        &mut self,
        workspace_root: &str,
        text: &str,
    ) -> Result<(), String> {
        self.root_ignore = Some(build_matcher(workspace_root, IGNORE, text)?);
        Ok(())
    }

    /// Replace the root `.git/info/exclude` matcher with rules parsed from `text`.
    pub(super) fn set_root_exclude(
        &mut self,
        workspace_root: &str,
        text: &str,
    ) -> Result<(), String> {
        self.root_exclude = Some(build_matcher(workspace_root, ".git/info/exclude", text)?);
        Ok(())
    }

    /// Set or replace the nested `.gitignore` matcher scoped to root-relative folder `folder_rel`.
    pub(super) fn set_nested(&mut self, folder_rel: &str, text: &str) -> Result<(), String> {
        let dir = folder_rel.trim_matches('/');
        if dir.is_empty() {
            return Ok(());
        }
        let scope = self.nested.entry(scope_key(dir).into_owned()).or_default();
        scope.gitignore = Some(build_matcher("/", GITIGNORE, text)?);
        Ok(())
    }

    /// Set or replace the nested `.ignore` matcher scoped to root-relative folder `folder_rel`.
    pub(super) fn set_nested_ignore(&mut self, folder_rel: &str, text: &str) -> Result<(), String> {
        let dir = folder_rel.trim_matches('/');
        if dir.is_empty() {
            return Ok(());
        }
        let scope = self.nested.entry(scope_key(dir).into_owned()).or_default();
        scope.ignore = Some(build_matcher("/", IGNORE, text)?);
        Ok(())
    }

    /// Remove any nested matcher scoped to root-relative folder `folder_rel`.
    pub(super) fn remove_nested(&mut self, folder_rel: &str) -> bool {
        self.nested
            .remove(scope_key(folder_rel.trim_matches('/')).as_ref())
            .is_some()
    }

    /// Adopt `other`'s root matchers without discarding our nested matchers.
    pub(super) fn adopt_root(&mut self, other: &mut IgnoreStack) {
        self.root_exclude = other.root_exclude.take();
        self.root = other.root.take();
        self.root_ignore = other.root_ignore.take();
    }

    /// Replace nested matchers at or below `prefix` with those collected by a subtree walk.
    pub(super) fn merge_nested_under(&mut self, prefix: &str, other: IgnoreStack) {
        let prefix = &scope_key(prefix);
        self.nested
            .retain(|dir, _| !is_same_or_descendant(dir, prefix));
        for (dir, scope) in other.nested {
            if is_same_or_descendant(&dir, prefix) {
                self.nested.insert(dir, scope);
            }
        }
    }

    /// Whether root-relative `rel` (a folder when `dir`) is `.git` or ignored by root or any ancestor ignore file.
    /// As in git, nothing below an ignored ancestor folder is un-ignored by a deeper rule; otherwise the deepest
    /// folder with a matching rule decides (so a deeper `!negation` overrides a shallower ignore), and within one
    /// folder `.ignore` overrides `.gitignore`, which overrides `.git/info/exclude`.
    pub(super) fn ignored(&self, rel: &str, dir: bool) -> bool {
        if rel
            .split('/')
            .any(|part| part.eq_ignore_ascii_case(GIT_DIR))
            || (!dir && is_extra_obvious_binary_ext(rel))
        {
            return true;
        }
        #[cfg(target_os = "macos")]
        if dir && is_junk_dir_folded(rel, true) {
            return true;
        }
        if self.root.is_none()
            && self.root_ignore.is_none()
            && self.root_exclude.is_none()
            && self.nested.is_empty()
        {
            return false;
        }
        for (end, _) in rel.match_indices('/') {
            if self.path_ignored(&rel[..end], true) {
                return true;
            }
        }
        self.path_ignored(rel, dir)
    }

    fn path_ignored(&self, rel: &str, dir: bool) -> bool {
        if !self.nested.is_empty() {
            let mut cut = rel.rfind('/');
            while let Some(idx) = cut {
                let parent = &rel[..idx];
                if let Some(scope) = self.nested.get(scope_key(parent).as_ref())
                    && let Some(sub_rel) =
                        rel.strip_prefix(parent).and_then(|r| r.strip_prefix('/'))
                    && let Some(ignored) = matched(scope.ignore.as_ref(), sub_rel, dir)
                        .or_else(|| matched(scope.gitignore.as_ref(), sub_rel, dir))
                {
                    return ignored;
                }
                cut = parent.rfind('/');
            }
        }
        matched(self.root_ignore.as_ref(), rel, dir)
            .or_else(|| matched(self.root.as_ref(), rel, dir))
            .or_else(|| matched(self.root_exclude.as_ref(), rel, dir))
            .unwrap_or(false)
    }
}

/// `Some(ignored)` when `matcher` decides `rel`, `None` when it has no matching rule.
fn matched(matcher: Option<&Gitignore>, rel: &str, dir: bool) -> Option<bool> {
    match matcher?.matched(Path::new(rel), dir) {
        Match::Ignore(_) => Some(true),
        Match::Whitelist(_) => Some(false),
        Match::None => None,
    }
}

fn build_matcher(scope_root: &str, file_name: &str, text: &str) -> Result<Gitignore, String> {
    build_matcher_with_case(scope_root, file_name, text, cfg!(target_os = "macos"))
}

fn build_matcher_with_case(
    scope_root: &str,
    file_name: &str,
    text: &str,
    case_insensitive: bool,
) -> Result<Gitignore, String> {
    let mut builder = GitignoreBuilder::new(scope_root);
    builder
        .case_insensitive(case_insensitive)
        .map_err(|error| format!("{file_name}: {error}"))?;
    for line in text.lines() {
        let _ = builder.add_line(None, line);
    }
    builder
        .build()
        .map_err(|error| format!("{file_name}: {error}"))
}

/// One ignore file to probe: its escaped-map scope (`""` for root), its key name, and its absolute path.
struct IgnoreTarget<'a> {
    scope: &'a str,
    file_name: &'a str,
    at: &'a str,
}

/// Read an ignore file through `Fs`, refusing denied paths, symlinks or paths resolving elsewhere, files over the
/// size cap, and binary contents (a NUL byte).
fn read_ignore_file(
    search: &mut WorkspaceCodeSearch,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    target: &IgnoreTarget<'_>,
    stats: &mut IndexStats,
    silent_not_found: bool,
) -> Result<Option<String>, String> {
    if sandbox_fs::check_read(policy, target.at).is_err() {
        return Ok(None);
    }
    let stat = match fs.stat(target.at) {
        Ok(Some(stat)) => stat,
        Ok(None) => return Ok(None),
        Err(error) if silent_not_found && is_not_found(&error) => return Ok(None),
        Err(error) => return skip(stats, error).map(|()| None),
    };
    if stat.dir {
        return Ok(None);
    }
    if path::absolute(&stat.path).ok().as_deref() != Some(target.at) {
        let key = if target.scope.is_empty() {
            target.file_name.to_owned()
        } else {
            format!("{}/{}", target.scope, target.file_name)
        };
        search.escaped.insert(key);
        return Ok(None);
    }
    let cap = search.max_file_bytes.min(MAX_NESTED_GITIGNORE_BYTES);
    if stat.size > cap as u64 {
        return Ok(None);
    }
    let contents = match fs.read(target.at) {
        Ok(contents) => contents,
        Err(error) if silent_not_found && is_not_found(&error) => return Ok(None),
        Err(error) => return skip(stats, error).map(|()| None),
    };
    if contents.bytes.len() > cap || contents.bytes.contains(&0) {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&contents.bytes).into_owned()))
}

/// Read and install a nested `<folder_rel>/.gitignore` at `gitignore_at` if it is a plain, readable, non-escaped
/// regular file within the size cap. Symlinks or paths resolving elsewhere are recorded as escaped and refused.
pub(super) fn load_nested_gitignore(
    search: &mut WorkspaceCodeSearch,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    folder_rel: &str,
    gitignore_at: &str,
    stats: &mut IndexStats,
) -> Result<(), String> {
    let target = IgnoreTarget {
        scope: folder_rel,
        file_name: GITIGNORE,
        at: gitignore_at,
    };
    let Some(text) = read_ignore_file(search, fs, policy, &target, stats, false)? else {
        return Ok(());
    };
    search.gitignore.set_nested(folder_rel, &text)
}

/// Read and install a nested `<folder_rel>/.ignore` at `ignore_at` with the same security checks as `.gitignore`.
pub(super) fn load_nested_ignore(
    search: &mut WorkspaceCodeSearch,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    folder_rel: &str,
    ignore_at: &str,
    stats: &mut IndexStats,
) -> Result<(), String> {
    let target = IgnoreTarget {
        scope: folder_rel,
        file_name: IGNORE,
        at: ignore_at,
    };
    let Some(text) = read_ignore_file(search, fs, policy, &target, stats, false)? else {
        return Ok(());
    };
    search.gitignore.set_nested_ignore(folder_rel, &text)
}

/// Read and install the workspace root `.ignore` at `ignore_at` with the same security checks as `.gitignore`.
pub(super) fn load_root_ignore(
    search: &mut WorkspaceCodeSearch,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    ignore_at: &str,
    stats: &mut IndexStats,
) -> Result<(), String> {
    let workspace_root = search.workspace_root.clone();
    let target = IgnoreTarget {
        scope: "",
        file_name: IGNORE,
        at: ignore_at,
    };
    let Some(text) = read_ignore_file(search, fs, policy, &target, stats, false)? else {
        return Ok(());
    };
    search.gitignore.set_root_ignore(&workspace_root, &text)
}

/// Read and install the workspace root `.git/info/exclude`; a missing exclude file is silently skipped.
pub(super) fn load_root_git_exclude(
    search: &mut WorkspaceCodeSearch,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    stats: &mut IndexStats,
) -> Result<(), String> {
    let workspace_root = search.workspace_root.clone();
    let at = format!("{workspace_root}/{GIT_DIR}/info/exclude");
    let target = IgnoreTarget {
        scope: "",
        file_name: ".git/info/exclude",
        at: &at,
    };
    let Some(text) = read_ignore_file(search, fs, policy, &target, stats, true)? else {
        return Ok(());
    };
    search.gitignore.set_root_exclude(&workspace_root, &text)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::FsError;

    use super::*;
    use crate::pack::fs::{Contents, Stat, test_fs::MemFs};
    use crate::parse_cache::{InMemoryParseBlobStore, ParseBlobStore, content_hash_hex};
    use crate::shard_store::{InMemoryShardStore, IndexShardStore};

    #[test]
    fn git_components_and_extra_binary_files_are_always_ignored() {
        let stack = IgnoreStack::default();
        assert!(stack.ignored("nested/.GIT/config", false));
        assert!(stack.ignored(".Git", true));
        assert!(!stack.ignored(".GitHub", true));
        for ext in [
            "webp",
            "mp4",
            "ttf",
            "otf",
            "sqlite",
            "db",
            "parquet",
            "safetensors",
            "pyc",
            "jar",
            "rlib",
            "zst",
            "7z",
        ] {
            let file = format!("src/file.{}", ext.to_ascii_uppercase());
            assert!(stack.ignored(&file, false), "{file}");
            assert!(!stack.ignored(&file, true));
            assert!(!stack.ignored(&format!("{file}/main.rs"), false));
        }
    }

    #[test]
    fn junk_leaves_and_ignore_rules_follow_the_platform_case_policy() {
        for dir in [
            "Node_Modules",
            "src/TARGET",
            ".Ruff_Cache",
            "sub/Bazel-Bin",
            "Coverage",
        ] {
            assert!(is_junk_dir_folded(dir, true));
            assert!(!is_junk_dir_folded(dir, false));
        }
        assert!(!is_junk_dir_folded("Build/src", true));
        for folded in [true, false] {
            let matcher =
                build_matcher_with_case("/", GITIGNORE, "*.Tmp\n!keep.tmp", folded).unwrap();
            assert_eq!(
                matched(Some(&matcher), "drop.TMP", false),
                folded.then_some(true)
            );
            assert_eq!(
                matched(Some(&matcher), "KEEP.TMP", false),
                folded.then_some(false)
            );
        }
        let mut stack = IgnoreStack::default();
        stack.set_nested("Some/Path", "*.tmp").unwrap();
        assert_eq!(
            stack.ignored("some/path/drop.TMP", false),
            cfg!(target_os = "macos")
        );
        assert_eq!(stack.remove_nested("Some/PATH"), cfg!(target_os = "macos"));
    }

    struct LinkableFs {
        inner: MemFs,
        escaped_path: Option<(String, String)>,
    }

    impl Fs for LinkableFs {
        fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
            if let Some((link, target)) = &self.escaped_path
                && at == link
            {
                return Ok(Some(Stat {
                    path: target.clone(),
                    dir: false,
                    size: 10,
                    digest: String::new(),
                }));
            }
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

    #[test]
    fn nested_gitignore_scopes_rules_overrides_root_negation_and_refuses_symlinks() {
        let fs = LinkableFs {
            inner: MemFs::new(&[
                ("/w/.gitignore", "*.log\n"),
                ("/w/sub/.gitignore", "secret.txt\n!keep.log\n"),
                ("/w/sub/secret.txt", "xyzzyalpha"),
                ("/w/sub/keep.log", "quuxbeta"),
                ("/w/sub/drop.log", "plughgamma"),
                ("/w/other/secret.txt", "corgedelta"),
                ("/w/linked/.gitignore", "should_not_apply.txt\n"),
                ("/w/linked/should_not_apply.txt", "waldoepsilon"),
            ]),
            escaped_path: Some(("/w/linked/.gitignore".into(), "/outside/rules".into())),
        };
        let mut search = WorkspaceCodeSearch::new("/w").unwrap();
        search.index_workspace(&fs, None).unwrap();

        assert!(
            !search.has_file("sub/secret.txt"),
            "sub/.gitignore must exclude sub/secret.txt"
        );
        assert!(search.search("xyzzyalpha", 10).is_empty());
        assert!(
            search.has_file("other/secret.txt"),
            "sub/.gitignore must not affect other/secret.txt"
        );
        assert!(!search.search("corgedelta", 10).is_empty());
        assert!(
            search.has_file("sub/keep.log"),
            "sub/.gitignore !keep.log overrides root *.log"
        );
        assert!(!search.search("quuxbeta", 10).is_empty());
        assert!(
            !search.has_file("sub/drop.log"),
            "root *.log still ignores sub/drop.log"
        );
        assert!(search.search("plughgamma", 10).is_empty());
        assert!(
            search.is_known_escaped("/w/linked/.gitignore"),
            "escaped nested .gitignore must be refused"
        );
        assert!(
            search.has_file("linked/should_not_apply.txt"),
            "escaped nested .gitignore rules are not applied"
        );
        assert!(!search.search("waldoepsilon", 10).is_empty());
    }

    #[test]
    fn adding_nested_gitignore_tombstones_previously_sharded_file_on_reopen() {
        let parse_store: Arc<dyn ParseBlobStore> = Arc::new(InMemoryParseBlobStore::new());
        let mem_shards = Arc::new(InMemoryShardStore::new());
        let repo_id = "c".repeat(64);
        mem_shards.set_repo_lineage("/w", &repo_id);
        let shard_store: Arc<dyn IndexShardStore> = mem_shards;

        let mut files: Vec<(String, String)> = (0..64)
            .map(|i| {
                (
                    format!("/w/src/f{i:02}.rs"),
                    format!("pub fn keep_{i:02}() {{}}\n"),
                )
            })
            .collect();
        files.push((
            "/w/sub/secret.txt".into(),
            "grault_tombstoned_payload".into(),
        ));
        let fs1 = LinkableFs {
            inner: MemFs::from_owned(&files),
            escaped_path: None,
        };
        let mut s1 = WorkspaceCodeSearch::new("/w")
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        s1.index_workspace(&fs1, None).unwrap();
        assert!(s1.has_file("sub/secret.txt"));
        assert!(!s1.search("grault_tombstoned_payload", 10).is_empty());

        // Now add sub/.gitignore ignoring secret.txt and reopen from the sealed base shard!
        files.push(("/w/sub/.gitignore".into(), "secret.txt\n".into()));
        let fs2 = LinkableFs {
            inner: MemFs::from_owned(&files),
            escaped_path: None,
        };
        let mut s2 = WorkspaceCodeSearch::new("/w")
            .unwrap()
            .with_parse_cache(Arc::clone(&parse_store))
            .with_shard_store(Arc::clone(&shard_store));
        s2.index_workspace(&fs2, None).unwrap();
        assert!(s2.index.has_base_shard());
        assert!(!s2.has_file("sub/secret.txt"));
        assert!(
            s2.search("grault_tombstoned_payload", 10).is_empty(),
            "newly nested-gitignored file must be tombstoned out of reopened base shard"
        );
    }
}
