use crate::ReadPolicy;
use globset::{GlobBuilder, GlobMatcher};

use crate::pack::fs::Fs;
use crate::pack::path;
use crate::pack::sandbox_fs;

/// Maximum ancestor directories to probe when computing a missing-path hint.
const MAX_ANCESTOR_STEPS: usize = 64;

/// A glob as ripgrep's `--glob` matches it: anchored at the folder searched when it holds a slash before its
/// last character, a name at any depth when it holds none.
pub fn matcher(glob: &str) -> Result<GlobMatcher, String> {
    let anchored = glob.trim_end_matches('/').contains('/');
    let glob = glob.strip_prefix('/').unwrap_or(glob);
    let glob = if anchored {
        glob.to_owned()
    } else {
        format!("**/{glob}")
    };
    GlobBuilder::new(&glob)
        .literal_separator(true)
        .backslash_escape(true)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|e| format!("not a glob: {e}"))
}

/// Format a missing-`path_prefix` refusal for `code_search`, reporting the requested workspace-relative
/// path and the nearest existing in-scope ancestor directory when one exists safely below `workspace`.
pub fn missing_prefix_message(
    workspace: &str,
    folder: &str,
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
) -> String {
    let shown = path::below(workspace, folder).unwrap_or(folder);
    match nearest_existing_dir(fs, policy, Some(workspace), folder) {
        Some(dir) => {
            format!("code_search: path '{shown}' does not exist (nearest existing dir: '{dir}')")
        }
        None => format!("code_search: path '{shown}' does not exist"),
    }
}

/// Walk parent directories of the already-folded `target` to find the nearest existing directory
/// strictly below `workspace_root` that is readable under `policy` and `fs`.
///
/// Security invariants:
/// - Never probes (`fs.stat`) or discloses any directory equal to or outside `workspace_root`.
/// - Never probes or discloses any directory denied by `policy`.
/// - Stops immediately and returns `None` on any boundary exit, policy denial, symlink escape, or `Fs` error.
pub fn nearest_existing_dir(
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    workspace_root: Option<&str>,
    target: &str,
) -> Option<String> {
    let root = workspace_root
        .filter(|r| !r.is_empty())
        .and_then(|r| path::absolute(r).ok())?;
    if !root.starts_with('/') || !target.starts_with('/') {
        return None;
    }
    // `target` itself must lie strictly below `root` and be policy-readable before probing any ancestor.
    path::below(&root, target)?;
    if !policy_allows_read(policy, target) {
        return None;
    }

    let mut cur = parent_path(target)?;
    for _ in 0..MAX_ANCESTOR_STEPS {
        // Stop immediately upon reaching `root` or leaving `root`.
        let rel = path::below(&root, cur)?;
        if !policy_allows_read(policy, cur) {
            return None;
        }
        match fs.stat(cur) {
            Ok(Some(stat)) => {
                if !stat.path.is_empty() {
                    let canonical = path::absolute(&stat.path).ok()?;
                    if !(canonical == root || path::below(&root, &canonical).is_some()) {
                        return None;
                    }
                    if !policy_allows_read(policy, &canonical) {
                        return None;
                    }
                }
                if stat.dir {
                    return Some(rel.to_owned());
                }
            }
            Ok(None) => {}
            Err(_) => return None,
        }
        cur = parent_path(cur)?;
    }
    None
}

fn parent_path(folded: &str) -> Option<&str> {
    let (parent, _) = folded.rsplit_once('/')?;
    (!parent.is_empty()).then_some(parent)
}

pub fn policy_allows_read(policy: Option<&ReadPolicy>, candidate: &str) -> bool {
    sandbox_fs::check_read(policy, candidate).is_ok()
}
