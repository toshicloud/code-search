//! A zero-dependency, bounded JUnit XML reader for `cargo nextest` and `pytest --junit-xml` reports.
//!
//! The scanner reads `<testsuites>`, `<testsuite>`, `<testcase>`, `<failure>`, `<error>` and `<skipped>`, and
//! skips comments, CDATA, processing instructions and declarations. It never panics: every slice is cut at an
//! ASCII byte, and a document larger than [`MAX_REPORT_BYTES`], nested deeper than [`MAX_XML_DEPTH`] or holding
//! more than [`MAX_REPORT_RECORDS`] test cases is refused with `None`.

use crate::ReadPolicy;

use super::{
    DecodedBudget, Ecosystem, MAX_REPORT_BYTES, MAX_REPORT_RECORDS, MAX_XML_DEPTH, ParsedReport,
    ReportFormat, TestOutcome, TestOutcomeRecord, cap_field, normalize_workspace_path,
    parse_rfc3339_ms, safe_stat, secs_to_ms,
};
use crate::pack::fs::Fs;

/// The most attributes kept from one tag; the rest are scanned past and dropped.
const MAX_ATTRS: usize = 64;

enum XmlToken<'a> {
    Start {
        name: &'a str,
        attrs: Vec<(&'a str, String)>,
        self_closing: bool,
    },
    End(&'a str),
}

struct XmlScanner<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

impl<'a> XmlScanner<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    /// The bytes from `pos` up to the first byte `stop` matches (or the end), with `pos` moved past them.
    fn take_until(&mut self, stop: impl Fn(u8) -> bool) -> &'a str {
        let start = self.pos;
        while self.pos < self.bytes.len() && !stop(self.bytes[self.pos]) {
            self.pos += 1;
        }
        &self.src[start..self.pos]
    }

    /// Move `pos` past the next `marker`; `false` when there is none.
    fn skip_past(&mut self, marker: &str) -> bool {
        match self.src[self.pos..].find(marker) {
            Some(end) => {
                self.pos += end + marker.len();
                true
            }
            None => false,
        }
    }

    fn next_token(&mut self) -> Option<XmlToken<'a>> {
        while self.pos < self.bytes.len() {
            self.pos += self.src[self.pos..].find('<')?;
            let rest = &self.src[self.pos..];
            let skip = [
                ("<!--", "-->"),
                ("<![CDATA[", "]]>"),
                ("<?", "?>"),
                ("<!", ">"),
            ]
            .into_iter()
            .find(|(open, _)| rest.starts_with(open));
            if let Some((_, close)) = skip {
                if !self.skip_past(close) {
                    return None;
                }
                continue;
            }
            if rest.starts_with("</") {
                self.pos += 2;
                let name = self.take_until(|b| b == b'>' || is_ws(b));
                if !self.skip_past(">") {
                    self.pos = self.bytes.len();
                }
                return Some(XmlToken::End(strip_xml_ns(name)));
            }
            self.pos += 1;
            self.skip_ws();
            let name = strip_xml_ns(self.take_until(|b| b == b'>' || b == b'/' || is_ws(b)));
            let mut attrs = Vec::new();
            let mut self_closing = false;
            loop {
                self.skip_ws();
                let Some(&b) = self.bytes.get(self.pos) else {
                    break;
                };
                match b {
                    b'>' => {
                        self.pos += 1;
                        break;
                    }
                    b'/' => {
                        self.pos += 1;
                        if self.bytes.get(self.pos) == Some(&b'>') {
                            self.pos += 1;
                            self_closing = true;
                        }
                        break;
                    }
                    _ => {
                        let attr_name = strip_xml_ns(
                            self.take_until(|b| matches!(b, b'=' | b'>' | b'/') || is_ws(b)),
                        );
                        if attr_name.is_empty() {
                            // A stray `=`: step past it so the scan always moves.
                            self.pos += 1;
                            continue;
                        }
                        self.skip_ws();
                        if self.bytes.get(self.pos) == Some(&b'=') {
                            self.pos += 1;
                            self.skip_ws();
                            let value = self.read_attr_value();
                            if attrs.len() < MAX_ATTRS {
                                attrs.push((attr_name, value));
                            }
                        }
                    }
                }
            }
            if !name.is_empty() {
                return Some(XmlToken::Start {
                    name,
                    attrs,
                    self_closing,
                });
            }
        }
        None
    }

    fn skip_ws(&mut self) {
        while self.bytes.get(self.pos).is_some_and(|&b| is_ws(b)) {
            self.pos += 1;
        }
    }

    fn read_attr_value(&mut self) -> String {
        match self.bytes.get(self.pos) {
            Some(&quote @ (b'"' | b'\'')) => {
                self.pos += 1;
                let raw = self.take_until(|b| b == quote);
                if self.pos < self.bytes.len() {
                    self.pos += 1;
                }
                unescape_xml(raw)
            }
            Some(_) => unescape_xml(self.take_until(|b| b == b'>' || b == b'/' || is_ws(b))),
            None => String::new(),
        }
    }
}

fn strip_xml_ns(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let Some(semi) = rest.find(';') else {
            out.push('&');
            break;
        };
        let entity = &rest[..semi];
        rest = &rest[semi + 1..];
        let numeric = if let Some(hex) = entity
            .strip_prefix("#x")
            .or_else(|| entity.strip_prefix("#X"))
        {
            Some(u32::from_str_radix(hex, 16).ok().and_then(char::from_u32))
        } else {
            entity
                .strip_prefix('#')
                .map(|dec| dec.parse::<u32>().ok().and_then(char::from_u32))
        };
        match (entity, numeric) {
            (_, Some(ch)) => out.extend(ch),
            ("amp", None) => out.push('&'),
            ("lt", None) => out.push('<'),
            ("gt", None) => out.push('>'),
            ("quot", None) => out.push('"'),
            ("apos", None) => out.push('\''),
            (other, None) => {
                out.push('&');
                out.push_str(other);
                out.push(';');
            }
        }
    }
    out.push_str(rest);
    out
}

fn attr<'a>(attrs: &'a [(&'a str, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find_map(|(k, v)| (*k == key).then_some(v.as_str()))
}

/// The trimmed, non-empty attribute `key`, cut to [`super::MAX_FIELD_BYTES`].
fn attr_nonempty(attrs: &[(&str, String)], key: &str) -> Option<String> {
    attr(attrs, key)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| cap_field(s).to_owned())
}

struct RawTestCase {
    suite_name: Option<String>,
    classname: Option<String>,
    name: String,
    file: Option<String>,
    line: Option<u32>,
    duration_ms: Option<u64>,
    observed_at_ms: Option<u64>,
    failed: bool,
    errored: bool,
    skipped: bool,
}

impl RawTestCase {
    /// The string bytes the case holds.
    fn string_bytes(&self) -> usize {
        [&self.suite_name, &self.classname, &self.file]
            .into_iter()
            .map(|s| s.as_ref().map_or(0, String::len))
            .sum::<usize>()
            + self.name.len()
    }

    fn outcome(&self) -> TestOutcome {
        if self.failed {
            TestOutcome::Failed
        } else if self.errored {
            TestOutcome::Error
        } else if self.skipped {
            TestOutcome::Skipped
        } else {
            TestOutcome::Passed
        }
    }
}

/// The workspace stats the classifier and the pytest resolver may make: none without an `Fs`.
struct Probe<'a> {
    fs: Option<&'a dyn Fs>,
    policy: Option<&'a ReadPolicy>,
    root: &'a str,
}

impl Probe<'_> {
    fn is_file(&self, rel: &str) -> bool {
        self.fs
            .and_then(|fs| safe_stat(fs, self.policy, self.root, rel))
            .is_some_and(|stat| !stat.dir)
    }
}

/// Push `item` of `bytes` string bytes unless `list` already holds [`MAX_REPORT_RECORDS`] or `budget` runs out;
/// `None` past either bound.
fn push_bounded<T>(
    list: &mut Vec<T>,
    budget: &mut DecodedBudget,
    bytes: usize,
    item: T,
) -> Option<()> {
    if list.len() >= MAX_REPORT_RECORDS {
        return None;
    }
    budget.charge(bytes)?;
    list.push(item);
    Some(())
}

/// [`push_bounded`] for a test case.
fn push_case(
    cases: &mut Vec<RawTestCase>,
    budget: &mut DecodedBudget,
    case: RawTestCase,
) -> Option<()> {
    let bytes = case.string_bytes();
    push_bounded(cases, budget, bytes, case)
}

/// A JUnit XML document's records, classified as `cargo nextest` or `pytest` unless `forced_format` names one.
/// `None` when it holds no JUnit element or passes a bound.
pub fn parse_junit_xml(
    content: &str,
    workspace_root: &str,
    fs: Option<&dyn Fs>,
    policy: Option<&ReadPolicy>,
    forced_format: Option<ReportFormat>,
) -> Option<ParsedReport> {
    if content.len() > MAX_REPORT_BYTES {
        return None;
    }
    let probe = Probe {
        fs,
        policy,
        root: workspace_root,
    };
    let mut scanner = XmlScanner::new(content);
    let mut depth = 0_usize;
    let mut root_name: Option<String> = None;
    let mut current_suite: Option<String> = None;
    let mut suite_names: Vec<String> = Vec::new();
    let mut observed_at_ms: Option<u64> = None;
    let mut cases: Vec<RawTestCase> = Vec::new();
    let mut active_case: Option<RawTestCase> = None;
    let mut saw_junit = false;
    let mut budget = DecodedBudget::default();

    while let Some(token) = scanner.next_token() {
        match token {
            XmlToken::Start {
                name,
                attrs,
                self_closing,
            } => {
                if !self_closing {
                    depth += 1;
                    if depth > MAX_XML_DEPTH {
                        return None;
                    }
                }
                let stamp = attr(&attrs, "timestamp").and_then(parse_rfc3339_ms);
                match name {
                    "testsuites" | "testsuite" | "testcase" => {
                        saw_junit = true;
                        observed_at_ms = observed_at_ms.or(stamp);
                    }
                    _ => {}
                }
                match name {
                    "testsuites" => root_name = root_name.or_else(|| attr_nonempty(&attrs, "name")),
                    "testsuite" => {
                        let suite = attr_nonempty(&attrs, "name");
                        if let Some(s) = &suite {
                            push_bounded(&mut suite_names, &mut budget, s.len(), s.clone())?;
                        }
                        if !self_closing {
                            current_suite = suite;
                        }
                    }
                    "testcase" => {
                        let Some(tc_name) = attr_nonempty(&attrs, "name") else {
                            continue;
                        };
                        let raw = RawTestCase {
                            suite_name: current_suite.clone(),
                            classname: attr_nonempty(&attrs, "classname"),
                            name: tc_name,
                            file: attr_nonempty(&attrs, "file"),
                            line: attr(&attrs, "line").and_then(|v| v.trim().parse().ok()),
                            duration_ms: attr(&attrs, "time")
                                .and_then(|v| v.trim().parse::<f64>().ok())
                                .and_then(secs_to_ms),
                            observed_at_ms: stamp,
                            failed: false,
                            errored: false,
                            skipped: false,
                        };
                        if self_closing {
                            push_case(&mut cases, &mut budget, raw)?;
                        } else if let Some(prev) = active_case.replace(raw) {
                            push_case(&mut cases, &mut budget, prev)?;
                        }
                    }
                    "failure" => active_case.iter_mut().for_each(|tc| tc.failed = true),
                    "error" => active_case.iter_mut().for_each(|tc| tc.errored = true),
                    "skipped" => active_case.iter_mut().for_each(|tc| tc.skipped = true),
                    _ => {}
                }
            }
            XmlToken::End(name) => {
                depth = depth.saturating_sub(1);
                match name {
                    "testcase" => {
                        if let Some(tc) = active_case.take() {
                            push_case(&mut cases, &mut budget, tc)?;
                        }
                    }
                    "testsuite" => current_suite = None,
                    _ => {}
                }
            }
        }
    }
    if let Some(tc) = active_case.take() {
        push_case(&mut cases, &mut budget, tc)?;
    }
    if !saw_junit {
        return None;
    }

    let format = match forced_format {
        Some(format @ (ReportFormat::NextestJunit | ReportFormat::PytestJunit)) => format,
        Some(_) => return None,
        None => classify_junit_format(root_name.as_deref(), &suite_names, &cases, &probe),
    };
    let records = cases
        .into_iter()
        .map(|tc| {
            let mut record = match format {
                ReportFormat::PytestJunit => normalize_pytest_case(tc, &probe),
                _ => normalize_nextest_case(tc),
            };
            record.observed_at_ms = record.observed_at_ms.or(observed_at_ms);
            budget.charge_record(&record)?;
            Some(record)
        })
        .collect::<Option<Vec<_>>>()?;
    let ecosystem = match format {
        ReportFormat::PytestJunit => Ecosystem::Python,
        _ => Ecosystem::Rust,
    };
    Some(ParsedReport {
        ecosystem,
        format,
        records,
        observed_at_ms,
    })
}

fn classify_junit_format(
    root_name: Option<&str>,
    suite_names: &[String],
    cases: &[RawTestCase],
    probe: &Probe<'_>,
) -> ReportFormat {
    if let Some(name) = root_name {
        let lower = name.to_ascii_lowercase();
        if lower.contains("nextest") {
            return ReportFormat::NextestJunit;
        }
        if lower.contains("pytest") {
            return ReportFormat::PytestJunit;
        }
    }
    if suite_names.iter().any(|s| s.eq_ignore_ascii_case("pytest"))
        || cases
            .iter()
            .any(|c| c.file.as_deref().is_some_and(|f| f.ends_with(".py")))
    {
        return ReportFormat::PytestJunit;
    }
    if suite_names.iter().any(|s| s.contains("::"))
        || cases.iter().any(|c| {
            c.classname.as_deref().is_some_and(|cn| cn.contains("::")) || c.name.contains("::")
        })
    {
        return ReportFormat::NextestJunit;
    }
    if cases
        .iter()
        .any(|c| c.classname.as_deref().is_some_and(|cn| cn.contains('.')) || c.name.contains('['))
    {
        return ReportFormat::PytestJunit;
    }
    infer_environment_from_tests(probe).unwrap_or(ReportFormat::NextestJunit)
}

/// The format the workspace's manifests imply when the test cases leave it open: `Cargo.toml` alone means
/// nextest, `pyproject.toml` or `pytest.ini` alone means pytest. Each stat goes through [`safe_stat`].
fn infer_environment_from_tests(probe: &Probe<'_>) -> Option<ReportFormat> {
    let has_cargo = probe.is_file("Cargo.toml");
    let has_py = probe.is_file("pyproject.toml") || probe.is_file("pytest.ini");
    match (has_cargo, has_py) {
        (true, false) => Some(ReportFormat::NextestJunit),
        (false, true) => Some(ReportFormat::PytestJunit),
        _ => None,
    }
}

fn normalize_nextest_case(tc: RawTestCase) -> TestOutcomeRecord {
    let outcome = tc.outcome();
    let binary_id = tc.classname.or(tc.suite_name).unwrap_or_default();
    let canonical_id = if binary_id.is_empty() {
        tc.name.clone()
    } else {
        format!("{binary_id}::{}", tc.name)
    };
    let leaf = tc.name.rsplit("::").next().unwrap_or(&tc.name).to_owned();
    TestOutcomeRecord {
        canonical_id,
        ecosystem: Ecosystem::Rust,
        file_hint: tc.file,
        test_name: leaf,
        qualified_name: tc.name,
        container: (!binary_id.is_empty()).then_some(binary_id),
        duration_ms: tc.duration_ms,
        outcome,
        observed_at_ms: tc.observed_at_ms,
        line: tc.line,
    }
}

fn strip_pytest_phase_suffix(name: &str) -> &str {
    ["|run", "|setup", "|teardown"]
        .into_iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .unwrap_or(name)
}

fn normalize_pytest_case(tc: RawTestCase, probe: &Probe<'_>) -> TestOutcomeRecord {
    let outcome = tc.outcome();
    let clean_name = strip_pytest_phase_suffix(&tc.name).to_owned();
    let base_name = clean_name
        .split_once('[')
        .map_or(clean_name.as_str(), |(base, _)| base)
        .to_owned();
    let classname = tc.classname.as_deref().unwrap_or("");

    let file = tc
        .file
        .as_deref()
        .and_then(|raw| normalize_workspace_path(probe.root, raw));
    let (file_hint, class_chain) = match file {
        Some(rel) => {
            let chain = extract_pytest_class_from_file(&rel, classname);
            (Some(rel), chain)
        }
        None if !classname.is_empty() => resolve_pytest_classname(classname, probe),
        None => (None, Vec::new()),
    };

    let qualified_name = if class_chain.is_empty() {
        clean_name.clone()
    } else {
        format!("{}::{clean_name}", class_chain.join("::"))
    };
    let canonical_id = match &file_hint {
        Some(file) => format!("{file}::{qualified_name}"),
        None if !classname.is_empty() => format!("{classname}::{clean_name}"),
        None => clean_name,
    };
    TestOutcomeRecord {
        canonical_id,
        ecosystem: Ecosystem::Python,
        file_hint,
        test_name: base_name,
        qualified_name,
        container: (!classname.is_empty()).then(|| classname.to_owned()),
        duration_ms: tc.duration_ms,
        outcome,
        observed_at_ms: tc.observed_at_ms,
        line: tc.line,
    }
}

fn extract_pytest_class_from_file(rel_file: &str, classname: &str) -> Vec<String> {
    if classname.is_empty() {
        return Vec::new();
    }
    let module_dotted = rel_file
        .strip_suffix(".py")
        .unwrap_or(rel_file)
        .replace('/', ".");
    if classname == module_dotted {
        return Vec::new();
    }
    if let Some(rest) = classname.strip_prefix(&format!("{module_dotted}.")) {
        return rest
            .split('.')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    // pytest's rootdir may differ from the workspace's (a `src/` prefix left out of `classname`): anchor on the
    // file's stem inside `classname`.
    let stem = rel_file.rsplit('/').next().unwrap_or(rel_file);
    let stem = stem.strip_suffix(".py").unwrap_or(stem);
    let parts: Vec<&str> = classname.split('.').collect();
    match parts.iter().rposition(|p| !stem.is_empty() && *p == stem) {
        Some(idx) => parts[idx + 1..]
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (*s).to_owned())
            .collect(),
        None => Vec::new(),
    }
}

fn resolve_pytest_classname(classname: &str, probe: &Probe<'_>) -> (Option<String>, Vec<String>) {
    let parts: Vec<&str> = classname.split('.').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return (None, Vec::new());
    }
    let tail = |split: usize| parts[split..].iter().map(|s| (*s).to_owned()).collect();
    // The longest dotted prefix that is a `.py` file in the workspace.
    for split in (1..=parts.len()).rev() {
        let candidate = format!("{}.py", parts[..split].join("/"));
        if probe.is_file(&candidate) {
            return (
                normalize_workspace_path(probe.root, &candidate),
                tail(split),
            );
        }
    }
    // Without a file on disk: classes start with an ASCII capital (`tests.test_auth.TestLogin`).
    let split = parts
        .iter()
        .skip(1)
        .position(|seg| seg.starts_with(|ch: char| ch.is_ascii_uppercase()))
        .map_or(parts.len(), |idx| idx + 1);
    let file = normalize_workspace_path(probe.root, &format!("{}.py", parts[..split].join("/")));
    (file, tail(split))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_reports::{MAX_XML_DEPTH, ReportFormat};
    #[test]
    fn junit_reads_nextest_and_pytest_and_refuses_a_nesting_bomb() {
        let nextest = r#"<testsuites name="nextest-run"><testsuite name="crate::bin">
            <testcase name="m::ok" classname="crate::bin" time="0.5"/>
            <testcase name="m::bad" classname="crate::bin" time="1"><failure/></testcase>
            </testsuite></testsuites>"#;
        let report = parse_junit_xml(nextest, "/ws", None, None, None).expect("nextest");
        assert_eq!(report.format, ReportFormat::NextestJunit);
        let outcomes: Vec<_> = report.records.iter().map(|r| r.outcome).collect();
        assert_eq!(outcomes, [TestOutcome::Passed, TestOutcome::Failed]);
        assert_eq!(report.records[1].canonical_id, "crate::bin::m::bad");

        let pytest = r#"<testsuites><testsuite name="pytest" timestamp="2024-01-01T00:00:00">
            <testcase classname="tests.test_a.TestX" name="test_y[1]" file="tests/test_a.py" time="0.1"><error/></testcase>
            <testcase classname="tests.test_a" name="test_z" file="../escape.py"><skipped/></testcase>
            </testsuite></testsuites>"#;
        let report = parse_junit_xml(pytest, "/ws", None, None, None).expect("pytest");
        assert_eq!(report.ecosystem, Ecosystem::Python);
        let first = &report.records[0];
        assert_eq!(first.canonical_id, "tests/test_a.py::TestX::test_y[1]");
        assert_eq!(
            (first.test_name.as_str(), first.outcome),
            ("test_y", TestOutcome::Error)
        );
        assert_eq!(
            report.records[1].file_hint.as_deref(),
            Some("tests/test_a.py")
        );
        assert_eq!(report.records[1].outcome, TestOutcome::Skipped);

        let bomb = format!("<testsuites>{}", "<a>".repeat(MAX_XML_DEPTH + 1));
        assert_eq!(parse_junit_xml(&bomb, "/ws", None, None, None), None);
        assert_eq!(
            parse_junit_xml("<testsuites><testcase name=\"x", "/ws", None, None, None)
                .map(|r| r.records.len()),
            Some(1)
        );
    }
}
