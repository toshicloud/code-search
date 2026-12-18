//! The report cache, sandbox-safe report discovery and loading. Every stat, listing and read goes through the
//! workspace's [`Fs`], after the path is folded, held below the workspace root and checked against the policy.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use crate::ReadPolicy;

use super::{
    MAX_REPORT_BYTES, ParsedReport, ReportSummary, TestReportIndex, fnv1a_hex, parse_report_bytes,
    safe_read_to_string,
};
use crate::pack::fs::{Fs, Stat};
use crate::pack::path::{absolute, below, name, resolve};
use crate::pack::sandbox_fs::check_read;

/// The default number of parsed reports the cache holds.
const DEFAULT_CAPACITY: usize = 64;

/// The most `target/nextest/<profile>` folders discovery looks into.
const MAX_NEXTEST_PROFILES: usize = 32;

/// The folder whose profile subfolders may each hold a nextest `junit.xml`.
const NEXTEST_DIR: &str = "target/nextest";

/// The report locations probed below every workspace root, relative to it.
const STANDARD_REPORTS: &[&str] = &[
    // Rust nextest
    "target/nextest/default/junit.xml",
    "target/nextest/ci/junit.xml",
    // JUnit / pytest
    "junit.xml",
    "test-results/junit.xml",
    "reports/junit.xml",
    ".pytest_cache/junit.xml",
    "pytest.xml",
    // Go
    "test-results/go-test.json",
    "go-test.json",
    "reports/go-test.json",
    // Jest / Vitest
    "test-results/jest.json",
    "jest-results.json",
    "vitest-results.json",
    "test-results/vitest.json",
    "reports/vitest.json",
    "reports/jest.json",
];

/// What a parse is cached under: the workspace, the report's path in it and the digest of its bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    workspace_root: String,
    rel_path: String,
    digest: String,
}

/// Parsed reports keyed by `(workspace_root, rel_path, digest)`, so an unchanged report is not read or parsed
/// again. Bounded: when full, the least recently used entry is dropped.
#[derive(Clone, Debug)]
pub struct TestReportCache {
    capacity: usize,
    entries: HashMap<CacheKey, ParsedReport>,
    /// The keys from least to most recently used.
    order: VecDeque<CacheKey>,
}

impl Default for TestReportCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TestReportCache {
    /// An empty cache of the default capacity.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }

    /// An empty cache that holds at most `capacity` reports (at least one).
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// The most reports the cache holds.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The number of cached reports.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache holds no report.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drop every cached report.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    /// The report cached for `key`, marked as the most recently used.
    fn get(&mut self, key: &CacheKey) -> Option<ParsedReport> {
        let parsed = self.entries.get(key)?.clone();
        self.touch(key);
        Some(parsed)
    }

    /// Hold `report` under `key`. An older digest of the same report is dropped, and when the cache is full the
    /// least recently used entry is too.
    fn insert(&mut self, key: CacheKey, report: ParsedReport) {
        let stale: Vec<CacheKey> = self
            .order
            .iter()
            .filter(|k| {
                k.workspace_root == key.workspace_root && k.rel_path == key.rel_path && **k != key
            })
            .cloned()
            .collect();
        for old in &stale {
            self.entries.remove(old);
            self.order.retain(|k| k != old);
        }
        if self.entries.contains_key(&key) {
            self.touch(&key);
        } else {
            while self.entries.len() >= self.capacity {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.entries.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, report);
    }

    fn touch(&mut self, key: &CacheKey) {
        if let Some(pos) = self.order.iter().position(|k| k == key)
            && let Some(k) = self.order.remove(pos)
        {
            self.order.push_back(k);
        }
    }
}

/// The process-wide report cache the tools share.
pub fn global_report_cache() -> &'static Mutex<TestReportCache> {
    static CACHE: OnceLock<Mutex<TestReportCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(TestReportCache::new()))
}

/// The folded absolute path of `raw` (relative paths against `workspace_root`) and its part below the root,
/// when it stays inside the root and the policy lets it be read; `None` otherwise.
fn contained(
    policy: Option<&ReadPolicy>,
    workspace_root: &str,
    raw: &str,
) -> Option<(String, String)> {
    let root = absolute(workspace_root).ok()?;
    let abs = resolve(raw, Some(&root)).ok()?;
    let rel = below(&root, &abs)?.to_owned();
    if rel.is_empty() {
        return None;
    }
    check_read(policy, &abs).ok()?;
    Some((abs, rel))
}

/// The stat of the report file at `raw`, with its absolute path, and its path below the root: `None` when it
/// escapes the root, the policy denies it, nothing is there, it is a folder, or it exceeds [`MAX_REPORT_BYTES`].
fn probe_report(
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    workspace_root: &str,
    raw: &str,
) -> Option<(Stat, String)> {
    let (abs, rel) = contained(policy, workspace_root, raw)?;
    let mut stat = fs.stat(&abs).ok()??;
    let max = u64::try_from(MAX_REPORT_BYTES).unwrap_or(u64::MAX);
    if stat.dir || stat.size > max {
        return None;
    }
    stat.path = abs;
    Some((stat, rel))
}

/// The `target/nextest/<profile>/junit.xml` candidates: the first [`MAX_NEXTEST_PROFILES`] profile folders by
/// name.
fn nextest_profile_reports(
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    workspace_root: &str,
) -> Vec<String> {
    let Some((abs, _)) = contained(policy, workspace_root, NEXTEST_DIR) else {
        return Vec::new();
    };
    let Ok(entries) = fs.list(&abs) else {
        return Vec::new();
    };
    let profiles: BTreeSet<&str> = entries
        .iter()
        .filter(|entry| entry.dir)
        .map(|entry| name(entry.path.trim_end_matches('/')))
        .filter(|profile| !profile.is_empty() && *profile != "." && *profile != "..")
        .collect();
    profiles
        .into_iter()
        .take(MAX_NEXTEST_PROFILES)
        .map(|profile| format!("{NEXTEST_DIR}/{profile}/junit.xml"))
        .collect()
}

/// The workspace-relative paths, sorted and without repeats, of the report files found under `workspace_root`:
/// the standard locations, each `target/nextest/<profile>/junit.xml`, and `extra_rel_paths`. A path that escapes
/// the root, that the policy denies, that holds nothing or a folder, or that exceeds [`MAX_REPORT_BYTES`] is left
/// out; each is checked before the `Fs` is asked about it.
pub fn discover_reports(
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    workspace_root: &str,
    extra_rel_paths: &[String],
) -> Vec<String> {
    let mut candidates: Vec<String> = STANDARD_REPORTS.iter().map(|p| (*p).to_owned()).collect();
    candidates.extend(nextest_profile_reports(fs, policy, workspace_root));
    candidates.extend(extra_rel_paths.iter().cloned());
    let mut probed = BTreeSet::new();
    let mut found = BTreeSet::new();
    for raw in candidates {
        let Some((_, rel)) = contained(policy, workspace_root, &raw) else {
            continue;
        };
        if probed.insert(rel.clone())
            && let Some((_, rel)) = probe_report(fs, policy, workspace_root, &rel)
        {
            found.insert(rel);
        }
    }
    found.into_iter().collect()
}

/// The index of every report [`discover_reports`] finds, each read through the workspace's `Fs` and policy,
/// and parsed or taken from `cache` when its digest is unchanged. When the stat names a digest the cache already
/// holds, the report is not read at all. A report that can't be read or parsed is left out.
pub fn load_test_reports(
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    workspace_root: &str,
    extra_rel_paths: &[String],
    mut cache: Option<&mut TestReportCache>,
) -> TestReportIndex {
    let mut index = TestReportIndex::new();
    for rel_path in discover_reports(fs, policy, workspace_root, extra_rel_paths) {
        let Some((stat, rel_path)) = probe_report(fs, policy, workspace_root, &rel_path) else {
            continue;
        };
        let key = |digest: &str| CacheKey {
            workspace_root: workspace_root.to_owned(),
            rel_path: rel_path.clone(),
            digest: digest.to_owned(),
        };
        let cached = match cache.as_deref_mut() {
            Some(cache) if !stat.digest.is_empty() => cache.get(&key(&stat.digest)),
            _ => None,
        };
        let (parsed, digest, from_cache) = match cached {
            Some(parsed) => (parsed, stat.digest.clone(), true),
            None => {
                // Re-checks containment, the policy, the kind and the size before `Fs::read`.
                let Some(text) =
                    safe_read_to_string(fs, policy, workspace_root, &stat.path, MAX_REPORT_BYTES)
                else {
                    continue;
                };
                let digest = if stat.digest.is_empty() {
                    fnv1a_hex(text.as_bytes())
                } else {
                    stat.digest.clone()
                };
                let hit = cache
                    .as_deref_mut()
                    .and_then(|cache| cache.get(&key(&digest)));
                match hit {
                    Some(parsed) => (parsed, digest, true),
                    None => {
                        let Some(parsed) = parse_report_bytes(
                            text.as_bytes(),
                            &rel_path,
                            workspace_root,
                            Some(fs),
                            policy,
                            None,
                        ) else {
                            continue;
                        };
                        if let Some(cache) = cache.as_deref_mut() {
                            cache.insert(key(&digest), parsed.clone());
                        }
                        (parsed, digest, false)
                    }
                }
            }
        };
        let summary = ReportSummary {
            report_path: rel_path,
            digest,
            ecosystem: parsed.ecosystem,
            format: parsed.format,
            test_count: parsed.records.len(),
            failed_count: parsed
                .records
                .iter()
                .filter(|r| r.outcome.is_failure())
                .count(),
            observed_at_ms: parsed.observed_at_ms,
            from_cache,
        };
        index.insert_report(summary, parsed.records);
    }
    index
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::fs::test_fs::{DigestKind, MemFs};

    const NEXTEST: &str = r#"<testsuites name="nextest-run"><testsuite name="crate::bin">
        <testcase name="m::ok" classname="crate::bin" time="0.5"/>
        <testcase name="m::bad" classname="crate::bin" time="1"><failure/></testcase>
        </testsuite></testsuites>"#;

    fn strings(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn discovery_finds_standard_nextest_profile_and_extra_reports() {
        let fs = MemFs::new(&[
            ("/ws/junit.xml", "x"),
            ("/ws/test-results/go-test.json", "x"),
            ("/ws/target/nextest/default/junit.xml", "x"),
            ("/ws/target/nextest/nightly/junit.xml", "x"),
            ("/ws/target/nextest/empty/other.txt", "x"),
            ("/ws/custom/out.xml", "x"),
            ("/ws/reports/vitest.json/nested", "x"),
            ("/ws/reports/jest.json", "x"),
            ("/outside/junit.xml", "x"),
        ])
        .with_oversize("/ws/reports/jest.json", (MAX_REPORT_BYTES + 1) as u64);
        let extra = strings(&[
            "custom/out.xml",
            "./custom//out.xml",
            "../outside/junit.xml",
            "/outside/junit.xml",
        ]);
        let found = discover_reports(&fs, None, "/ws", &extra);
        let want = [
            "custom/out.xml",
            "junit.xml",
            "target/nextest/default/junit.xml",
            "target/nextest/nightly/junit.xml",
            "test-results/go-test.json",
        ];
        assert_eq!(found, strings(&want));
        assert!(
            !fs.touched("/outside/junit.xml"),
            "an escaping path is never asked about"
        );
        assert_eq!(fs.reads().len(), 0, "discovery reads no report");
    }

    #[test]
    fn cache_hit_skips_the_read_and_a_new_digest_invalidates_it() {
        let fs = MemFs::new(&[("/ws/target/nextest/default/junit.xml", NEXTEST)])
            .with_digest_kind(DigestKind::Fnv);
        let mut cache = TestReportCache::new();
        let first = load_test_reports(&fs, None, "/ws", &[], Some(&mut cache));
        assert_eq!(first.reports().len(), 1);
        assert!(!first.reports()[0].from_cache);
        assert_eq!(
            (
                first.reports()[0].test_count,
                first.reports()[0].failed_count
            ),
            (2, 1)
        );
        assert_eq!(fs.reads().len(), 1);

        let second = load_test_reports(&fs, None, "/ws", &[], Some(&mut cache));
        assert!(second.reports()[0].from_cache);
        assert_eq!(second.records().len(), 2);
        assert_eq!(fs.reads().len(), 1, "a matching stat digest skips Fs::read");

        fs.put(
            "/ws/target/nextest/default/junit.xml",
            &NEXTEST.replace("m::ok", "m::fine"),
        );
        let third = load_test_reports(&fs, None, "/ws", &[], Some(&mut cache));
        assert!(!third.reports()[0].from_cache);
        assert_ne!(third.reports()[0].digest, first.reports()[0].digest);
        assert_eq!(fs.reads().len(), 2);
        assert_eq!(cache.len(), 1, "the stale digest is dropped");

        let uncached = load_test_reports(&fs, None, "/ws", &[], None);
        assert!(!uncached.reports()[0].from_cache);
        assert_eq!(fs.reads().len(), 3);
    }

    #[test]
    fn without_stat_digests_the_content_hash_still_hits() {
        let fs = MemFs::new(&[("/ws/pytest.xml", NEXTEST)]).with_empty_digests();
        let mut cache = TestReportCache::new();
        let first = load_test_reports(&fs, None, "/ws", &[], Some(&mut cache));
        let second = load_test_reports(&fs, None, "/ws", &[], Some(&mut cache));
        assert_eq!(first.reports()[0].digest, fnv1a_hex(NEXTEST.as_bytes()));
        assert!(second.reports()[0].from_cache);
        assert_eq!(fs.reads().len(), 2);
    }

    #[test]
    fn denied_and_escaping_reports_are_skipped_unread() {
        let fs = MemFs::new(&[
            ("/ws/junit.xml", NEXTEST),
            ("/ws/pytest.xml", NEXTEST),
            ("/escape.xml", NEXTEST),
        ])
        .with_digest_kind(DigestKind::Fnv);
        let policy = ReadPolicy {
            read_denies: strings(&["/ws/junit.xml"]),
            ..Default::default()
        };
        let extra = strings(&["../escape.xml", "sub/../../escape.xml"]);
        let index = load_test_reports(&fs, Some(&policy), "/ws", &extra, None);
        let paths: Vec<&str> = index
            .reports()
            .iter()
            .map(|r| r.report_path.as_str())
            .collect();
        assert_eq!(paths, ["pytest.xml"]);
        assert!(
            !fs.touched("/ws/junit.xml"),
            "a denied path is never stat'd or read"
        );
        assert!(
            !fs.touched("/escape.xml"),
            "an escaping path is never stat'd or read"
        );
        assert_eq!(fs.reads(), ["/ws/pytest.xml"]);
    }

    #[test]
    fn a_full_cache_drops_the_least_recently_used_entry() {
        let parsed = parse_report_bytes(NEXTEST.as_bytes(), "junit.xml", "/ws", None, None, None)
            .expect("parses");
        let key = |rel: &str| CacheKey {
            workspace_root: "/ws".into(),
            rel_path: rel.into(),
            digest: "d".into(),
        };
        let mut cache = TestReportCache::with_capacity(2);
        cache.insert(key("a"), parsed.clone());
        cache.insert(key("b"), parsed.clone());
        assert!(cache.get(&key("a")).is_some());
        cache.insert(key("c"), parsed);
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&key("b")).is_none());
        assert!(cache.get(&key("a")).is_some() && cache.get(&key("c")).is_some());
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(
            global_report_cache().lock().map(|c| c.capacity()).ok(),
            Some(DEFAULT_CAPACITY)
        );
    }
}
