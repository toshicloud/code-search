//! Read policy checks for lexical and canonical paths.
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::glob::fold_path;
pub use crate::policy::MatchMode;
use crate::policy::{LexicalReadPolicy, read_lists_digest};
use crate::{FsError, FsErrorKind};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadPolicy {
    pub read_denies: Vec<String>,
    pub read_exceptions: Vec<String>,
}

/// A policy's read lists compiled once via `LexicalReadPolicy`.
pub struct CompiledReadPolicy {
    inner: LexicalReadPolicy,
}

impl CompiledReadPolicy {
    pub fn new(policy: &ReadPolicy) -> Self {
        Self::with_mode(policy, MatchMode::platform())
    }

    pub(crate) fn with_mode(policy: &ReadPolicy, mode: MatchMode) -> Self {
        Self {
            inner: LexicalReadPolicy::new(&policy.read_denies, &policy.read_exceptions, mode),
        }
    }

    /// Whether the policy keeps the folded `path` from being read.
    fn denies(&self, path: &str) -> bool {
        self.inner.denies(path)
    }
}

/// The SHA-256 of `policy`'s read lists and nothing else, each list and string length-delimited, so two
/// policies share a digest only where they read alike, independent of the caller.
pub fn policy_read_digest(policy: &ReadPolicy) -> [u8; 32] {
    read_lists_digest(&policy.read_denies, &policy.read_exceptions)
}

/// How many compiled read policies are kept, the least recently used dropped first.
const COMPILED_SLOTS: usize = 64;

type CompiledKey = ([u8; 32], MatchMode);
type CompiledSlots = VecDeque<(CompiledKey, Arc<CompiledReadPolicy>)>;
type CompiledCache = Mutex<CompiledSlots>;

/// `policy`'s compiled read lists for `mode`, from the cache by `(policy_read_digest, mode)` or compiled and kept.
fn compiled_with_mode(policy: &ReadPolicy, mode: MatchMode) -> Arc<CompiledReadPolicy> {
    static CACHE: OnceLock<CompiledCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(COMPILED_SLOTS)));
    let key = (policy_read_digest(policy), mode);
    let lookup = |slots: &mut CompiledSlots| {
        let at = slots.iter().position(|(cached, _)| *cached == key)?;
        let hit = slots.remove(at)?;
        let found = Arc::clone(&hit.1);
        slots.push_back(hit);
        Some(found)
    };
    if let Some(found) = lookup(&mut cache.lock().unwrap_or_else(PoisonError::into_inner)) {
        return found;
    }
    let fresh = Arc::new(CompiledReadPolicy::with_mode(policy, mode));
    let mut slots = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = lookup(&mut slots) {
        return found;
    }
    while slots.len() >= COMPILED_SLOTS {
        slots.pop_front();
    }
    slots.push_back((key, Arc::clone(&fresh)));
    fresh
}

/// Whether the lists apply to `path` at all: a real path, not one of the kernel's `agent://` paths. A file path
/// that holds `://` elsewhere is still a real path.
fn applies(path: &str) -> bool {
    !path.starts_with("agent://")
}

/// Whether `policy` keeps `path` from being read (using the host platform's [`MatchMode`]).
pub fn read_denied(policy: &ReadPolicy, path: &str) -> bool {
    read_denied_with_mode(policy, path, MatchMode::platform())
}

pub fn read_denied_with_mode(policy: &ReadPolicy, path: &str, mode: MatchMode) -> bool {
    if !applies(path) || policy.read_denies.is_empty() {
        return false;
    }
    compiled_with_mode(policy, mode).denies(&fold_path(path))
}

fn refusal(path: &str, what: &str) -> FsError {
    FsError::new(
        FsErrorKind::PolicyDenied,
        format!("the session's sandbox policy denies {what} {path}"),
    )
}

/// `Ok` where `policy` lets `path` be read.
pub fn check_read(policy: Option<&ReadPolicy>, path: &str) -> Result<(), FsError> {
    match policy {
        Some(policy) if read_denied(policy, path) => Err(refusal(path, "reading")),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use crate::glob::path_holds;

    use super::*;

    fn policy() -> ReadPolicy {
        ReadPolicy {
            read_denies: vec!["/acct/u/.ssh".into(), "**/.env".into()],
            read_exceptions: vec!["/acct/u/.ssh/known_hosts".into()],
        }
    }

    #[test]
    fn denies_cover_paths_below_globs_and_dot_dot() {
        let policy = policy();
        assert!(read_denied(&policy, "/acct/u/.ssh"));
        assert!(read_denied(&policy, "/acct/u/.ssh/id_ed25519"));
        assert!(read_denied(&policy, "/acct/u/x/../.ssh/id_ed25519"));
        assert!(read_denied(&policy, "/repo/app/.env"));
        assert!(!read_denied(&policy, "/acct/u/.sshx"));
        assert!(!read_denied(&policy, "/acct/u/.ssh/known_hosts"));
        assert!(!read_denied(&policy, "agent://session/.env"));
    }

    #[test]
    fn apfs_denies_match_backend_runtime_case_firmlink_and_exception_semantics() {
        let policy = ReadPolicy {
            read_denies: [
                "/work/u/.ssh",
                "**/.env",
                "**/.env.*",
                "**/café",
                "**/a\u{301}\u{323}",
                "**/한글",
                "/System/Volumes/Data/work/secret",
            ]
            .map(str::to_owned)
            .into(),
            read_exceptions: vec![
                "/work/u/.ssh/known_hosts".into(),
                "/work/u/proj/.env.example".into(),
            ],
        };
        for denied in [
            "/WORK/u/.SSH/id_rsa",
            "/System/Volumes/Data/work/u/.ssh/id_rsa",
            "/System/Volumes/Data/WORK/u/.SSH/id_rsa",
            "/SYSTEM//volumes/Data//work/u/.SSH/id_rsa",
            "/WORK/u/proj/.ENV",
            "/work/u/proj/.Env.local",
            "/work/u/proj/.e\u{200b}nv",
            "/work/u/proj/cafe\u{301}",
            "/work/u/proj/CAFÉ",
            "/work/u/proj/a\u{323}\u{301}",
            "/work/u/proj/\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}",
            "/work/SECRET",
            "/work/u/.ssh/KNOWN_HOSTS",
            "/work/u/proj/.ENV.EXAMPLE",
        ] {
            assert!(
                read_denied_with_mode(&policy, denied, MatchMode::Apfs),
                "APFS must deny {denied}"
            );
        }
        for allowed in [
            "/work/u/.ssh/known_hosts",
            "/System/Volumes/Data/work/u/.ssh/known_hosts",
            "/work/u/proj/.env.example",
            "/System/Volumes/Data/work/u/proj/.env.example",
            "/System/Volumes/Data2/work/u/.ssh/id_rsa",
            "/work/u/proj/cafe",
        ] {
            assert!(
                !read_denied_with_mode(&policy, allowed, MatchMode::Apfs),
                "APFS must allow {allowed}"
            );
        }
        assert!(!read_denied_with_mode(
            &policy,
            "/work/u/proj/.ENV",
            MatchMode::Exact
        ));
        assert!(read_denied_with_mode(
            &policy,
            "/work/u/proj/.env",
            MatchMode::Exact
        ));
    }

    #[test]
    fn only_an_agent_path_is_outside_the_lists() {
        assert!(
            applies("/repo/a://b"),
            "a file path holding :// is still a real path"
        );
        assert!(!applies("agent://session/.env"));
        assert!(read_denied(&policy(), "/repo/a://b/.env"));
    }

    /// `covers` as it read before the compiled lists: every entry also tried as `<base>/**`.
    fn reference_covers(entry: &str, path: &str) -> bool {
        let entry = entry.trim();
        if entry.is_empty() {
            return false;
        }
        let base = entry.trim_end_matches('/');
        let base = if base.is_empty() { "/" } else { base };
        path_holds(entry, path)
            || path == base
            || (base == "/" && path.starts_with('/'))
            || path
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('/'))
            || path_holds(&format!("{base}/**"), path)
    }

    fn reference_read_denied(policy: &ReadPolicy, path: &str) -> bool {
        let path = fold_path(path);
        let any = |list: &[String]| list.iter().any(|entry| reference_covers(entry, &path));
        applies(&path) && any(&policy.read_denies) && !any(&policy.read_exceptions)
    }

    const PATTERNS: &[&str] = &[
        "**/.env.*",
        "**/id_rsa*",
        "**/*.p12/**",
        "**/.git/**",
        "/etc/shadow",
        "secrets/",
        "a/**/b",
        "***",
        "a**b",
        "[a]",
        "{a,b}",
        "a?b",
        "!neg",
        "/**",
        "/**/*.p12",
        "**/foo",
        "x/**",
        "x/**/",
        "/",
        "//",
        " ",
        "**",
        "**/**/c",
        "*",
        "*/**",
        "/etc/*",
        "a/*/b/**",
        "a//*",
        "a/../b/*",
        "./a/*",
        "http://*",
        "~/k/*",
        "**/*.",
        "**/x\\y*",
        " **/.env ",
        "/opt/**/**",
        "a/**b/c",
        "a**/b",
        "**/a,b*",
        "/r/{c}*/**",
    ];

    const PATHS: &[&str] = &[
        "",
        "/",
        "..",
        "../..",
        "a/..",
        "x/a.",
        "/etc/shadow",
        "/etc/shadow/x",
        "/etc/passwd",
        "/etc/a/b",
        "/repo/.env.local",
        "/repo/.env",
        ".env.x",
        "/h/.ssh/id_rsa",
        "/h/.ssh/id_rsa.pub",
        "/k/c.p12",
        "/k/c.p12/x",
        "/r/.git",
        "/r/.git/config",
        "/r/.gitx",
        "secrets",
        "secrets/x",
        "secretsx",
        "a/b",
        "a/x/y/b",
        "a/b/c",
        "a",
        "***",
        "a**b",
        "axb",
        "a*b",
        "[a]",
        "{a,b}",
        "a?b",
        "a!b",
        "!neg",
        "foo",
        "/foo",
        "foo/",
        "/z/foo",
        "x",
        "x/",
        "x/y",
        "xy",
        "c",
        "/c",
        "q/c",
        "/a/b/../c",
        "agent://session/.env",
        "/w/x\\y1",
        "/w/x\\\\y",
        "http://h/x",
        "http:/h",
        "~/k/a",
        "/opt",
        "/opt/a",
        "a/zb/c",
        "aq/b",
        "/u/a,b1",
        "/r/{c}9/z",
        "/r/c9",
        "/u/x/../.env.p",
        "/t/x./",
        "/t/../..",
        "rel/.git/..",
        "relative/.env.x/",
    ];

    fn listed(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| (*entry).to_owned()).collect()
    }

    #[test]
    fn compiled_read_lists_answer_as_the_entries_read_one_by_one() {
        let all = ReadPolicy {
            read_denies: listed(PATTERNS),
            ..Default::default()
        };
        let mut policies = vec![all.clone()];
        for pattern in PATTERNS {
            policies.push(ReadPolicy {
                read_denies: listed(&[pattern]),
                ..Default::default()
            });
            policies.push(ReadPolicy {
                read_exceptions: listed(&[pattern]),
                ..all.clone()
            });
        }
        for policy in &policies {
            for path in PATHS {
                assert_eq!(
                    read_denied_with_mode(policy, path, MatchMode::Exact),
                    reference_read_denied(policy, path),
                    "{path:?} under denies {:?} and exceptions {:?}",
                    policy.read_denies.get(..2),
                    policy.read_exceptions
                );
            }
        }
        assert!(
            read_denied(&all, "/repo/x/../.env.local"),
            "a `..` doesn't step around a deny"
        );
        assert!(
            !read_denied(&all, "agent://session/.env.local"),
            "the kernel's own paths"
        );
    }
}
