//! Test reports already on disk, read without running a test runner: `cargo nextest` and `pytest` JUnit XML,
//! `go test -json` NDJSON, and Jest/Vitest JSON, each normalized into [`TestOutcomeRecord`]s (a canonical id, the
//! last outcome and the duration in milliseconds) so a later step can order the tests it suggests by first
//! failure soonest.
//!
//! Every read and stat of the workspace goes through [`crate::pack::fs::Fs`], held to the session's
//! `ReadPolicy` by [`crate::pack::sandbox_fs::check_read`] and to the workspace root by
//! [`crate::pack::path`]: a path that folds outside the root is never read. Each parser is bounded by
//! [`MAX_REPORT_BYTES`], [`MAX_REPORT_RECORDS`] and [`MAX_XML_DEPTH`], and answers `None` past a bound.

pub mod cache;
pub mod commands;
pub mod manifest_cache;
pub mod parsers;
#[cfg(test)]
mod tests;
pub mod xml;

use std::collections::BTreeMap;

use crate::ReadPolicy;
use serde::{Deserialize, Serialize};

use crate::pack::fs::{Fs, Stat};
use crate::pack::path::{absolute, below, resolve};
use crate::pack::sandbox_fs::check_read;

pub use cache::*;
pub use commands::*;
pub use manifest_cache::{build_verify_commands_cached, clear_verify_manifest_cache};
pub use parsers::*;
pub use xml::parse_junit_xml;

/// The provider prompt cache's idle TTL: a command that runs longer risks a cold cache on the next turn.
pub const PROMPT_CACHE_TTL_MS: u64 = 300_000;
/// The largest report read or parsed, in bytes.
pub const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;
/// The most test records one report yields; a report with more is refused.
pub const MAX_REPORT_RECORDS: usize = 50_000;
/// The deepest element nesting a JUnit XML report may hold.
pub const MAX_XML_DEPTH: usize = 64;
/// The most bytes kept of one suite, test, class or path field; a longer one is cut at a char boundary.
pub const MAX_FIELD_BYTES: usize = 4096;
/// The most string bytes one parse may emit across its records; a report past it is refused with `None`.
pub const MAX_DECODED_BYTES: usize = 32 * 1024 * 1024;
/// The label on a suggested subset of tests: it is ordered, not complete.
pub const RANKED_SUBSET_LABEL: &str = "ranked subset (not exhaustive)";
/// The note on a command whose estimated duration exceeds [`PROMPT_CACHE_TTL_MS`].
pub const TTL_WARNING_NOTE: &str = "estimated duration exceeds 5m prompt-cache TTL";

/// The language ecosystem a test belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    Rust,
    Python,
    Go,
    JsTs,
}

impl Ecosystem {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Go => "go",
            Self::JsTs => "js_ts",
        }
    }
}

/// The on-disk format a report was parsed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    NextestJunit,
    PytestJunit,
    GoTestJson,
    JestVitestJson,
}

impl ReportFormat {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NextestJunit => "nextest_junit",
            Self::PytestJunit => "pytest_junit",
            Self::GoTestJson => "go_test_json",
            Self::JestVitestJson => "jest_vitest_json",
        }
    }
}

/// A test's last recorded outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestOutcome {
    Passed,
    Failed,
    Skipped,
    Error,
}

impl TestOutcome {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::Error => "error",
        }
    }

    /// Whether the test did not pass: `Failed` or `Error`.
    pub fn is_failure(self) -> bool {
        matches!(self, Self::Failed | Self::Error)
    }
}

/// One test's last recorded run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestOutcomeRecord {
    /// The id unique within its ecosystem (`<binary>::<path>`, `<file>::<class>::<name>`, `<package>/<Test>`).
    pub canonical_id: String,
    pub ecosystem: Ecosystem,
    /// The workspace-relative test file, where the report names one inside the workspace.
    pub file_hint: Option<String>,
    /// The leaf test name.
    pub test_name: String,
    /// The name with its classes, modules or describe blocks.
    pub qualified_name: String,
    /// The binary, class, package or file that holds the test.
    pub container: Option<String>,
    pub duration_ms: Option<u64>,
    pub outcome: TestOutcome,
    /// When the run was recorded, in Unix milliseconds.
    pub observed_at_ms: Option<u64>,
    pub line: Option<u32>,
}

/// One loaded report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    /// The workspace-relative path of the report.
    pub report_path: String,
    /// The digest of the report's bytes.
    pub digest: String,
    pub ecosystem: Ecosystem,
    pub format: ReportFormat,
    pub test_count: usize,
    pub failed_count: usize,
    pub observed_at_ms: Option<u64>,
    /// Whether the records came from the cache rather than a fresh parse.
    pub from_cache: bool,
}

/// What one parser makes of one report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedReport {
    pub ecosystem: Ecosystem,
    pub format: ReportFormat,
    pub records: Vec<TestOutcomeRecord>,
    pub observed_at_ms: Option<u64>,
}

/// The records of every loaded report, looked up by test file and name. Where two reports hold the same
/// canonical id, the later observation wins.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReportIndex {
    reports: Vec<ReportSummary>,
    records: Vec<TestOutcomeRecord>,
    /// The `report_path` each record came from, one per record.
    owners: Vec<String>,
}

impl TestReportIndex {
    /// An empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the index holds no record.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The loaded reports, in insertion order.
    pub fn reports(&self) -> &[ReportSummary] {
        &self.reports
    }

    /// Every record, in insertion order.
    pub fn records(&self) -> &[TestOutcomeRecord] {
        &self.records
    }

    /// Add a report and its records, replacing an earlier report at the same `report_path`.
    pub fn insert_report(&mut self, summary: ReportSummary, records: Vec<TestOutcomeRecord>) {
        let path = summary.report_path.clone();
        if let Some(pos) = self.reports.iter().position(|r| r.report_path == path) {
            self.reports.remove(pos);
            let old_records = std::mem::take(&mut self.records);
            let old_owners = std::mem::take(&mut self.owners);
            (self.records, self.owners) = old_records
                .into_iter()
                .zip(old_owners)
                .filter(|(_, owner)| *owner != path)
                .unzip();
        }
        self.reports.push(summary);
        self.owners.extend(std::iter::repeat_n(path, records.len()));
        self.records.extend(records);
    }

    /// The newest record of `ecosystem` for the test file `rel_path` named `test_name` (its leaf name, qualified
    /// name or canonical id), or of any test in the file with no `test_name`. On equal or missing observation
    /// times a failure wins, then the longer duration.
    pub fn lookup(
        &self,
        ecosystem: Ecosystem,
        rel_path: &str,
        test_name: Option<&str>,
    ) -> Option<&TestOutcomeRecord> {
        newest(
            self.records
                .iter()
                .filter(|r| r.ecosystem == ecosystem && matches_file(r, rel_path))
                .filter(|r| test_name.is_none_or(|name| names(r, name))),
        )
    }

    /// The newest record of `ecosystem` named `test_name` in the scope `scope_hint` (see [`Self::scope_summary`]),
    /// ranked as [`Self::lookup`] ranks.
    pub fn lookup_in_scope(
        &self,
        ecosystem: Ecosystem,
        scope_hint: &str,
        test_name: &str,
    ) -> Option<&TestOutcomeRecord> {
        newest(
            self.records
                .iter()
                .filter(|r| r.ecosystem == ecosystem && matches_scope(r, scope_hint))
                .filter(|r| names(r, test_name)),
        )
    }

    /// Every record, of any ecosystem, for the test file `rel_path`.
    pub fn lookup_by_file(&self, rel_path: &str) -> Vec<&TestOutcomeRecord> {
        self.records
            .iter()
            .filter(|r| matches_file(r, rel_path))
            .collect()
    }

    /// The file `rel_path`'s outcome and summed known duration over its latest record per test (see
    /// `summarize`). `None` when it has no record.
    pub fn file_summary(
        &self,
        ecosystem: Ecosystem,
        rel_path: &str,
    ) -> Option<(TestOutcome, Option<u64>)> {
        summarize(
            self.records
                .iter()
                .filter(|r| r.ecosystem == ecosystem && matches_file(r, rel_path)),
        )
    }

    /// The outcome and summed known duration of the scope `scope_hint` over its latest record per test (see
    /// `summarize`): the records of `ecosystem` whose container is `scope_hint` (a Go import path, a nextest
    /// binary id), or for Rust, a crate name without `::`, any of its binaries (`<crate>::<binary>`). `None` when
    /// no record matches.
    pub fn scope_summary(
        &self,
        ecosystem: Ecosystem,
        scope_hint: &str,
    ) -> Option<(TestOutcome, Option<u64>)> {
        summarize(
            self.records
                .iter()
                .filter(|r| r.ecosystem == ecosystem && matches_scope(r, scope_hint)),
        )
    }
}

/// The outcome and summed known duration over the latest of `records` per canonical id: `Failed` when any
/// failed, else `Error` when any errored, else `Passed` when any passed, else `Skipped`. `None` for none.
fn summarize<'a>(
    records: impl Iterator<Item = &'a TestOutcomeRecord>,
) -> Option<(TestOutcome, Option<u64>)> {
    let mut latest: BTreeMap<&str, &TestOutcomeRecord> = BTreeMap::new();
    for r in records {
        let slot = latest.entry(r.canonical_id.as_str()).or_insert(r);
        if r.observed_at_ms >= slot.observed_at_ms {
            *slot = r;
        }
    }
    if latest.is_empty() {
        return None;
    }
    let any = |outcome: TestOutcome| latest.values().any(|r| r.outcome == outcome);
    let outcome = [TestOutcome::Failed, TestOutcome::Error, TestOutcome::Passed]
        .into_iter()
        .find(|o| any(*o))
        .unwrap_or(TestOutcome::Skipped);
    let duration = latest
        .values()
        .filter_map(|r| r.duration_ms)
        .fold(None, |acc: Option<u64>, d| {
            Some(acc.unwrap_or(0).saturating_add(d))
        });
    Some((outcome, duration))
}

/// Whether `record` belongs to the test file `rel_path`.
fn matches_file(record: &TestOutcomeRecord, rel_path: &str) -> bool {
    record.file_hint.as_deref() == Some(rel_path) || record.container.as_deref() == Some(rel_path)
}

/// Whether `record`'s container is the scope `scope_hint`, or for a Rust crate name, one of its binaries.
fn matches_scope(record: &TestOutcomeRecord, scope_hint: &str) -> bool {
    let Some(container) = record.container.as_deref() else {
        return false;
    };
    !scope_hint.is_empty()
        && (container == scope_hint
            || (record.ecosystem == Ecosystem::Rust
                && !scope_hint.contains("::")
                && container
                    .strip_prefix(scope_hint)
                    .is_some_and(|rest| rest.starts_with("::"))))
}

/// Whether `record` is the test `name`: its leaf name, qualified name or canonical id.
fn names(record: &TestOutcomeRecord, name: &str) -> bool {
    record.test_name == name || record.qualified_name == name || record.canonical_id == name
}

/// The best of `records` by [`rank`]; the later one on a full tie.
fn newest<'a>(
    records: impl Iterator<Item = &'a TestOutcomeRecord>,
) -> Option<&'a TestOutcomeRecord> {
    records.fold(None, |best: Option<&TestOutcomeRecord>, r| match best {
        Some(b) if rank(b) > rank(r) => Some(b),
        _ => Some(r),
    })
}

/// The order [`TestReportIndex::lookup`] prefers: the newest observation, then a failure, then the longer run.
fn rank(record: &TestOutcomeRecord) -> (Option<u64>, bool, Option<u64>) {
    (
        record.observed_at_ms,
        record.outcome.is_failure(),
        record.duration_ms,
    )
}

/// `field` cut to at most [`MAX_FIELD_BYTES`] at a char boundary.
pub(crate) fn cap_field(field: &str) -> &str {
    let mut end = field.len().min(MAX_FIELD_BYTES);
    while !field.is_char_boundary(end) {
        end -= 1;
    }
    field.get(..end).unwrap_or_default()
}

/// The string bytes one parse has emitted, held to [`MAX_DECODED_BYTES`].
#[derive(Default)]
pub(crate) struct DecodedBudget(usize);

impl DecodedBudget {
    /// Count `bytes` more; `None` once the total passes [`MAX_DECODED_BYTES`].
    pub(crate) fn charge(&mut self, bytes: usize) -> Option<()> {
        self.0 = self.0.saturating_add(bytes);
        (self.0 <= MAX_DECODED_BYTES).then_some(())
    }

    /// Count the string fields of `record`.
    pub(crate) fn charge_record(&mut self, record: &TestOutcomeRecord) -> Option<()> {
        self.charge(
            record.canonical_id.len()
                + record.test_name.len()
                + record.qualified_name.len()
                + record.file_hint.as_ref().map_or(0, String::len)
                + record.container.as_ref().map_or(0, String::len),
        )
    }
}

/// Whether `duration_ms` exceeds the prompt-cache TTL.
pub fn exceeds_prompt_cache_ttl(duration_ms: u64) -> bool {
    duration_ms > PROMPT_CACHE_TTL_MS
}

/// A duration for agent output: `42ms`, `1.4s`, `3s`, `5m12s`.
pub fn format_duration_ms(duration_ms: u64) -> String {
    if duration_ms < 1_000 {
        format!("{duration_ms}ms")
    } else if duration_ms < 60_000 {
        if duration_ms.is_multiple_of(1_000) {
            format!("{}s", duration_ms / 1_000)
        } else {
            format!("{}.{}s", duration_ms / 1_000, (duration_ms % 1_000) / 100)
        }
    } else {
        let secs = duration_ms / 1_000;
        format!("{}m{}s", secs / 60, secs % 60)
    }
}

/// The folded absolute path of `raw` (relative paths against `workspace_root`) and its part below the root;
/// `None` when it folds outside the root or either path is refused.
fn contain(workspace_root: &str, raw: &str) -> Option<(String, String)> {
    let root = absolute(workspace_root).ok()?;
    let abs = resolve(raw, Some(&root)).ok()?;
    let rel = below(&root, &abs)?.to_owned();
    (!rel.is_empty()).then_some((abs, rel))
}

/// `raw` (absolute, or relative to `workspace_root`, with `\` read as `/`) as a workspace-relative path; `None`
/// when it escapes the workspace.
pub fn normalize_workspace_path(workspace_root: &str, raw: &str) -> Option<String> {
    let raw = raw.trim().replace('\\', "/");
    contain(workspace_root, &raw).map(|(_, rel)| rel)
}

/// Seconds as whole milliseconds; `None` for a negative or non-finite value.
pub(crate) fn secs_to_ms(secs: f64) -> Option<u64> {
    ms_float_to_u64(secs * 1_000.0)
}

/// Fractional milliseconds rounded; `None` for a negative or non-finite value.
pub(crate) fn ms_float_to_u64(ms: f64) -> Option<u64> {
    (ms.is_finite() && ms >= 0.0).then(|| ms.round() as u64)
}

/// The digits of `s[range]` as a number; `None` unless every byte is an ASCII digit.
fn digits(s: &str, range: std::ops::Range<usize>) -> Option<i64> {
    let part = s.get(range)?;
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

/// An RFC 3339 timestamp (`2024-05-01T12:00:00.250+02:00`) as Unix milliseconds. A timestamp with no offset, as
/// pytest writes, is read as UTC. `None` when malformed or before 1970.
pub(crate) fn parse_rfc3339_ms(s: &str) -> Option<u64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (year, month, day) = (digits(s, 0..4)?, digits(s, 5..7)?, digits(s, 8..10)?);
    let (hour, min, sec) = (digits(s, 11..13)?, digits(s, 14..16)?, digits(s, 17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let mut rest = s.get(19..)?;
    let mut frac_ms = 0;
    if let Some(frac) = rest.strip_prefix('.') {
        let len = frac.bytes().take_while(u8::is_ascii_digit).count();
        if len == 0 {
            return None;
        }
        let head = &frac[..len.min(3)];
        frac_ms = digits(head, 0..head.len())? * 10_i64.pow(3 - u32::try_from(head.len()).ok()?);
        rest = &frac[len..];
    }
    let offset_secs = match rest {
        "" | "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let tz = rest[1..].replace(':', "");
            if tz.len() != 4 {
                return None;
            }
            let (oh, om) = (digits(&tz, 0..2)?, digits(&tz, 2..4)?);
            sign * (oh * 3_600 + om * 60)
        }
    };
    let days = days_from_civil(year, month as u32, day as u32);
    let secs = days * 86_400 + hour * 3_600 + min * 60 + sec - offset_secs;
    u64::try_from(secs.checked_mul(1_000)?.checked_add(frac_ms)?).ok()
}

/// The 64-bit FNV-1a hash of `bytes` as 16 hex digits: a cache key, not a security digest.
pub(crate) fn fnv1a_hex(bytes: &[u8]) -> String {
    let hash = bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}

/// The UTF-8 text of the file at `abs_path`, when it lies inside `workspace_root`, the policy lets it be read,
/// it is a file and it holds at most `max_bytes`; `None` otherwise.
pub(crate) fn safe_read_to_string(
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    workspace_root: &str,
    abs_path: &str,
    max_bytes: usize,
) -> Option<String> {
    let stat = safe_stat(fs, policy, workspace_root, abs_path)?;
    if stat.dir || stat.size > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
        return None;
    }
    let contents = fs.read(&stat.path).ok()?;
    if contents.bytes.len() > max_bytes {
        return None;
    }
    String::from_utf8(contents.bytes).ok()
}

/// The stat of `abs_path` (or a path relative to `workspace_root`), when it lies inside the workspace and the
/// policy lets it be read; `None` otherwise or when nothing is there.
pub(crate) fn safe_stat(
    fs: &dyn Fs,
    policy: Option<&ReadPolicy>,
    workspace_root: &str,
    abs_path: &str,
) -> Option<Stat> {
    let (abs, _) = contain(workspace_root, abs_path)?;
    check_read(policy, &abs).ok()?;
    let mut stat = fs.stat(&abs).ok()??;
    stat.path = abs;
    Some(stat)
}

/// Howard Hinnant's days-from-civil algorithm, the inverse of [`civil_from_days`]: converts a
/// proleptic Gregorian `(year, month, day)` to a day count since `1970-01-01`. `month` is `1..=12`
/// and `day` is `1..=31`; neither is checked against the month's length.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let (month, day) = (i64::from(month), i64::from(day));
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y - era * 400;
    let month_position = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_position + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}
