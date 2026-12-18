//! The paths a tool names, folded as the kernel folds them before it routes and decides an effect: repeated `/`
//! collapsed, and `.` and `..` folded lexically into an absolute path. Folding is lexical only: the tool can't see a
//! link, so a path that leaves the backend through one is the kernel's to hold.
//!
//! Absolute paths and `agent://` paths are taken as written. A relative path is resolved against the session's
//! working directory where the tool's contract allows one (`glob`'s and `grep`'s `path`, `patch`'s headers);
//! where there is none to resolve against, as in `Tools/ScopeOf`, it is refused.

/// The scheme of the kernel's own namespaces (`agent://blob/<digest>`, `agent://<mount>/<path>`).
const AGENT: &str = "agent://";

/// `raw` folded, when it is absolute or an `agent://` path. `Err` says why it is refused.
pub fn absolute(raw: &str) -> Result<String, String> {
    check(raw)?;
    if let Some(rest) = raw.strip_prefix(AGENT) {
        // A `..` in the kernel's own namespace is refused, not folded: there is no folder above a mount to fold into.
        if rest.split('/').any(|part| part == "..") {
            return Err(format!("{raw}: an agent:// path holds no `..`"));
        }
        let parts: Vec<&str> = rest
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect();
        if parts.is_empty() {
            return Err(format!("{raw}: an agent:// path names something"));
        }
        return Ok(format!("{AGENT}{}", parts.join("/")));
    }
    if !raw.starts_with('/') {
        return Err(format!("{raw}: the path must be absolute"));
    }
    Ok(fold(raw))
}

/// `raw` folded, resolved against `cwd` when it is relative. With no `cwd` a relative path is refused.
pub fn resolve(raw: &str, cwd: Option<&str>) -> Result<String, String> {
    check(raw)?;
    if raw.starts_with('/') || raw.starts_with(AGENT) {
        return absolute(raw);
    }
    match cwd.filter(|cwd| !cwd.is_empty()) {
        Some(cwd) => absolute(&format!("{}/{raw}", cwd.trim_end_matches('/'))),
        None => Err(format!("{raw}: the path must be absolute")),
    }
}

/// `path` relative to `root`, with `/` between its parts; `None` when it is not below `root`.
pub fn below<'a>(root: &str, path: &'a str) -> Option<&'a str> {
    if root == "/" {
        return path.strip_prefix('/');
    }
    path.strip_prefix(root)?.strip_prefix('/')
}

/// The last part of `path`.
pub fn name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn check(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("the path is empty".to_owned());
    }
    if raw.contains('\0') {
        return Err("the path holds a NUL character".to_owned());
    }
    if raw.starts_with('~') {
        return Err(format!("{raw}: the path must be absolute"));
    }
    Ok(())
}

/// An absolute path with `//` collapsed and `.` and `..` folded; a `..` at the root stays at the root.
fn fold(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_paths_fold_lexically_and_relative_ones_are_refused() {
        assert_eq!(
            absolute("/w//src/./a/../b.rs").as_deref(),
            Ok("/w/src/b.rs")
        );
        assert_eq!(
            absolute("/w/../../etc/passwd").as_deref(),
            Ok("/etc/passwd"),
            "the kernel decides where it lands"
        );
        assert_eq!(absolute("/").as_deref(), Ok("/"));
        assert_eq!(absolute("/w/dir/").as_deref(), Ok("/w/dir"));
        assert!(absolute("src/a.rs").is_err());
        assert!(absolute("./a.rs").is_err());
        assert!(absolute("~/.ssh/id_ed25519").is_err());
        assert!(absolute("").is_err());
        assert!(absolute("/w/a\0b").is_err());
    }

    #[test]
    fn agent_paths_pass_and_hold_no_parent_step() {
        assert_eq!(
            absolute("agent://blob//abc").as_deref(),
            Ok("agent://blob/abc")
        );
        assert!(absolute("agent://work/../other").is_err());
        assert!(absolute("agent://").is_err());
    }

    #[test]
    fn a_relative_path_resolves_against_the_working_directory_only_when_there_is_one() {
        assert_eq!(resolve("src/../lib", Some("/w")).as_deref(), Ok("/w/lib"));
        assert_eq!(resolve("/abs", Some("/w")).as_deref(), Ok("/abs"));
        assert!(resolve("src", None).is_err());
        assert!(resolve("src", Some("")).is_err());
    }

    #[test]
    fn below_is_relative_to_the_root_and_none_outside_it() {
        assert_eq!(below("/w", "/w/src/a.rs"), Some("src/a.rs"));
        assert_eq!(
            below("/w", "/wx/a.rs"),
            None,
            "a sibling with the root as its prefix is not below it"
        );
        assert_eq!(below("/", "/a"), Some("a"));
    }
}
