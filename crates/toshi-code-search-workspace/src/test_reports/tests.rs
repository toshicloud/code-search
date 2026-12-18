//! Unit tests for the test-report parsers, the index and the verify-command builder, over an in-memory `Fs`.

use std::cell::RefCell;
use std::collections::BTreeMap;

use crate::FsError;
use crate::{FsErrorKind, ReadPolicy};

use super::*;
use crate::pack::fs::{Contents, Fs, Stat};

const ROOT: &str = "/ws";

/// An in-memory tree of files, recording every path stated or read.
#[derive(Default)]
struct TreeFs {
    files: BTreeMap<String, Vec<u8>>,
    touched: RefCell<Vec<String>>,
}

impl TreeFs {
    fn with(files: &[(&str, &str)]) -> Self {
        Self {
            files: files
                .iter()
                .map(|(path, body)| (format!("{ROOT}/{path}"), body.as_bytes().to_vec()))
                .collect(),
            touched: RefCell::default(),
        }
    }

    fn touched(&self, rel_path: &str) -> bool {
        let abs = format!("{ROOT}/{rel_path}");
        self.touched.borrow().contains(&abs)
    }
}

impl Fs for TreeFs {
    fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
        self.touched.borrow_mut().push(path.to_owned());
        if let Some(bytes) = self.files.get(path) {
            return Ok(Some(Stat {
                path: path.to_owned(),
                dir: false,
                size: bytes.len() as u64,
                digest: String::new(),
            }));
        }
        let prefix = format!("{path}/");
        Ok(self
            .files
            .keys()
            .any(|key| key.starts_with(&prefix))
            .then(|| Stat {
                path: path.to_owned(),
                dir: true,
                size: 0,
                digest: String::new(),
            }))
    }

    fn read(&self, path: &str) -> Result<Contents, FsError> {
        self.touched.borrow_mut().push(path.to_owned());
        let bytes = self
            .files
            .get(path)
            .cloned()
            .ok_or_else(|| FsError::new(FsErrorKind::NotFound, path.to_owned()))?;
        Ok(Contents {
            bytes,
            digest: String::new(),
            media_type: String::new(),
        })
    }

    fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
        Err(FsError::new(FsErrorKind::NotFound, path.to_owned()))
    }

    fn write(&self, path: &str, _bytes: &[u8], _if_digest: &str) -> Result<String, FsError> {
        Err(FsError::new(FsErrorKind::PolicyDenied, path.to_owned()))
    }

    fn delete(&self, path: &str, _if_digest: &str) -> Result<(), FsError> {
        Err(FsError::new(FsErrorKind::PolicyDenied, path.to_owned()))
    }
}

fn record(
    ecosystem: Ecosystem,
    file: &str,
    name: &str,
    outcome: TestOutcome,
    duration_ms: Option<u64>,
) -> TestOutcomeRecord {
    TestOutcomeRecord {
        canonical_id: format!("{file}::{name}"),
        ecosystem,
        file_hint: Some(file.to_owned()),
        test_name: name.to_owned(),
        qualified_name: name.to_owned(),
        container: None,
        duration_ms,
        outcome,
        observed_at_ms: Some(1),
        line: None,
    }
}

fn index_of(records: Vec<TestOutcomeRecord>) -> TestReportIndex {
    let mut index = TestReportIndex::new();
    let summary = ReportSummary {
        report_path: "report.xml".to_owned(),
        digest: String::new(),
        ecosystem: Ecosystem::Python,
        format: ReportFormat::PytestJunit,
        test_count: records.len(),
        failed_count: 0,
        observed_at_ms: None,
        from_cache: false,
    };
    index.insert_report(summary, records);
    index
}

fn target(rel_path: &str) -> VerifyTarget {
    let ecosystem = match rel_path.rsplit('.').next() {
        Some("rs") => Ecosystem::Rust,
        Some("go") => Ecosystem::Go,
        Some("py") => Ecosystem::Python,
        _ => Ecosystem::JsTs,
    };
    VerifyTarget {
        ecosystem,
        rel_path: rel_path.to_owned(),
        test_name: None,
    }
}

fn build(
    fs: &TreeFs,
    policy: Option<&ReadPolicy>,
    index: &TestReportIndex,
    paths: &[&str],
) -> Vec<VerifyCommand> {
    let targets: Vec<VerifyTarget> = paths.iter().map(|p| target(p)).collect();
    build_verify_commands(fs, policy, ROOT, index, &targets)
}

fn commands(built: &[VerifyCommand]) -> Vec<&str> {
    built.iter().map(|c| c.command.as_str()).collect()
}

fn deny(rel_path: &str) -> ReadPolicy {
    ReadPolicy {
        read_denies: vec![format!("{ROOT}/{rel_path}")],
        ..Default::default()
    }
}

// --- parsers -------------------------------------------------------------------------------------------------

#[test]
fn junit_reads_nextest_and_pytest_outcomes_and_durations() {
    let nextest = r#"<?xml version="1.0"?><testsuites name="nextest-run">
        <testsuite name="crate-a::integration">
        <testcase name="m::ok" classname="crate-a::integration" time="0.25"/>
        <testcase name="m::bad" classname="crate-a::integration" time="1.5"><failure message="x"/></testcase>
        <testcase name="m::skip" classname="crate-a::integration" time="0"><skipped/></testcase>
        </testsuite></testsuites>"#;
    let report = parse_report_bytes(
        nextest.as_bytes(),
        "target/nextest/junit.xml",
        ROOT,
        None,
        None,
        None,
    )
    .expect("nextest junit");
    assert_eq!(report.format, ReportFormat::NextestJunit);
    let got: Vec<_> = report
        .records
        .iter()
        .map(|r| (r.test_name.as_str(), r.outcome, r.duration_ms))
        .collect();
    assert_eq!(
        got,
        [
            ("ok", TestOutcome::Passed, Some(250)),
            ("bad", TestOutcome::Failed, Some(1_500)),
            ("skip", TestOutcome::Skipped, Some(0)),
        ]
    );

    let pytest = r#"<testsuites><testsuite name="pytest">
        <testcase classname="tests.test_a" name="test_ok" file="tests/test_a.py" time="0.1"/>
        <testcase classname="tests.test_a" name="test_err" file="tests/test_a.py" time="0.2"><error/></testcase>
        </testsuite></testsuites>"#;
    let report = parse_report_bytes(pytest.as_bytes(), "pytest.xml", ROOT, None, None, None)
        .expect("pytest junit");
    assert_eq!(
        (report.ecosystem, report.format),
        (Ecosystem::Python, ReportFormat::PytestJunit)
    );
    assert_eq!(report.records[1].outcome, TestOutcome::Error);
    assert_eq!(
        report.records[0].file_hint.as_deref(),
        Some("tests/test_a.py")
    );
}

#[test]
fn junit_refuses_non_junit_and_survives_truncation() {
    assert_eq!(
        parse_junit_xml("<html><body/></html>", ROOT, None, None, None),
        None
    );
    assert_eq!(
        parse_report_bytes(b"", "junit.xml", ROOT, None, None, None),
        None
    );
    assert_eq!(
        parse_report_bytes(&[0xff, 0xfe, b'<'], "junit.xml", ROOT, None, None, None),
        None
    );
    // A truncated report keeps what it read before the cut; it never panics.
    let truncated = r#"<testsuites><testsuite name="s"><testcase name="a" classname="c" time="0.1"/><testcase name="b" cl"#;
    let parsed = parse_junit_xml(
        truncated,
        ROOT,
        None,
        None,
        Some(ReportFormat::NextestJunit),
    );
    assert!(parsed.is_none_or(|r| r.records.iter().any(|t| t.test_name == "a")));
}

#[test]
fn junit_bounds_depth_bytes_and_records() {
    let bomb = format!("<testsuites>{}", "<testsuite>".repeat(MAX_XML_DEPTH + 1));
    assert_eq!(parse_junit_xml(&bomb, ROOT, None, None, None), None);

    let oversized = format!("<testsuites>{}</testsuites>", " ".repeat(MAX_REPORT_BYTES));
    assert_eq!(
        parse_report_bytes(oversized.as_bytes(), "junit.xml", ROOT, None, None, None),
        None
    );
    assert_eq!(parse_junit_xml(&oversized, ROOT, None, None, None), None);

    let cases = |n: usize| {
        let body: String = (0..n)
            .map(|i| format!("<testcase name=\"t{i}\" classname=\"c\"/>"))
            .collect();
        format!("<testsuites><testsuite name=\"c\">{body}</testsuite></testsuites>")
    };
    let at_cap = parse_junit_xml(
        &cases(MAX_REPORT_RECORDS),
        ROOT,
        None,
        None,
        Some(ReportFormat::NextestJunit),
    );
    assert_eq!(at_cap.map(|r| r.records.len()), Some(MAX_REPORT_RECORDS));
    let past_cap = parse_junit_xml(
        &cases(MAX_REPORT_RECORDS + 1),
        ROOT,
        None,
        None,
        Some(ReportFormat::NextestJunit),
    );
    assert_eq!(past_cap, None);
}

#[test]
fn go_test_json_reads_pass_fail_skip_and_skips_malformed_lines() {
    let ndjson = concat!(
        "{\"Action\":\"run\",\"Package\":\"m/p\",\"Test\":\"TestA\"}\n",
        "{\"Action\":\"pass\",\"Package\":\"m/p\",\"Test\":\"TestA\",\"Elapsed\":0.2}\n",
        "not json at all\n",
        "{\"Action\":\"fail\",\"Package\":\"m/p\",\"Test\":\"TestB\",\"Elapsed\":1.5}\n",
        "{\"Action\":\"skip\",\"Package\":\"m/p\",\"Test\":\"TestC\",\"Elapsed\":0}\n",
        "{\"Action\":\"pass\",\"Pack\n",
        "{\"Action\":\"pass\",\"Package\":\"m/p\",\"Elapsed\":2}\n",
    );
    let report = parse_go_test_json(ndjson).expect("go test -json");
    assert_eq!(report.format, ReportFormat::GoTestJson);
    let mut got: Vec<_> = report
        .records
        .iter()
        .map(|r| (r.canonical_id.as_str(), r.outcome, r.duration_ms))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            ("m/p/TestA", TestOutcome::Passed, Some(200)),
            ("m/p/TestB", TestOutcome::Failed, Some(1_500)),
            ("m/p/TestC", TestOutcome::Skipped, Some(0)),
        ]
    );
    assert_eq!(parse_go_test_json("garbage\n{\"x\":1}\n"), None);
}

#[test]
fn jest_and_vitest_json_read_nested_titles_and_refuse_malformed_json() {
    let jest = r#"{"startTime":1000,"testResults":[
        {"name":"/ws/src/a.test.ts","assertionResults":[
          {"ancestorTitles":["Outer","Inner"],"title":"works","status":"passed","duration":3},
          {"ancestorTitles":["Outer"],"title":"breaks","status":"failed","duration":12},
          {"title":"later","status":"pending"}]}]}"#;
    let report = parse_jest_vitest_json(jest, ROOT).expect("jest json");
    assert_eq!(report.format, ReportFormat::JestVitestJson);
    assert_eq!(
        report.records[0].canonical_id,
        "src/a.test.ts::Outer > Inner > works"
    );
    assert_eq!(
        report.records.iter().map(|r| r.outcome).collect::<Vec<_>>()[..2],
        [TestOutcome::Passed, TestOutcome::Failed]
    );
    assert_eq!(report.records[1].duration_ms, Some(12));
    assert!(
        report
            .records
            .iter()
            .all(|r| r.file_hint.as_deref() == Some("src/a.test.ts"))
    );

    assert_eq!(
        parse_jest_vitest_json("{\"testResults\":[{\"name\":", ROOT),
        None
    );
    assert_eq!(parse_jest_vitest_json("{\"numTotalTests\":1}", ROOT), None);
}

// --- ordering ------------------------------------------------------------------------------------------------

#[test]
fn ordering_puts_failed_before_unknown_before_passed_each_fastest_first() {
    use TestOutcome::{Error, Failed, Passed, Skipped};
    let py = Ecosystem::Python;
    let index = index_of(vec![
        record(py, "pass_slow.py", "t", Passed, Some(900)),
        record(py, "pass_fast.py", "t", Passed, Some(100)),
        record(py, "skip_mid.py", "t", Skipped, Some(500)),
        record(py, "fail_slow.py", "t", Failed, Some(5_000)),
        record(py, "fail_fast.py", "t", Error, Some(10)),
        record(py, "fail_nodur.py", "t", Failed, None),
        record(py, "pass_nodur.py", "t", Passed, None),
    ]);
    let fs = TreeFs::default();
    let built = build(
        &fs,
        None,
        &index,
        &[
            "pass_nodur.py",
            "pass_slow.py",
            "unknown.py",
            "pass_fast.py",
            "skip_mid.py",
            "fail_nodur.py",
            "fail_slow.py",
            "fail_fast.py",
        ],
    );
    assert_eq!(
        commands(&built),
        [
            "pytest fail_fast.py",
            "pytest fail_slow.py",
            "pytest fail_nodur.py",
            "pytest unknown.py",
            "pytest pass_fast.py",
            "pytest skip_mid.py",
            "pytest pass_slow.py",
            "pytest pass_nodur.py",
        ]
    );
    assert_eq!(built[3].last_outcome, None);
    assert_eq!(built[0].last_outcome, Some(Error));
}

#[test]
fn equal_rank_and_duration_break_ties_by_test_file_then_command() {
    let py = Ecosystem::Python;
    let index = index_of(vec![
        record(py, "b.py", "t", TestOutcome::Passed, Some(100)),
        record(py, "a.py", "t", TestOutcome::Passed, Some(100)),
    ]);
    let fs = TreeFs::default();
    let built = build(
        &fs,
        None,
        &index,
        &["z_unknown.py", "b.py", "a_unknown.py", "a.py"],
    );
    assert_eq!(
        commands(&built),
        [
            "pytest a_unknown.py",
            "pytest z_unknown.py",
            "pytest a.py",
            "pytest b.py"
        ]
    );
    // The order is the same whatever order the targets came in.
    let reversed = build(
        &fs,
        None,
        &index,
        &["a.py", "a_unknown.py", "b.py", "z_unknown.py"],
    );
    assert_eq!(built, reversed);
}

#[test]
fn a_shared_command_is_kept_once_at_its_highest_priority() {
    let fs = TreeFs::with(&[("crates/a/Cargo.toml", "[package]\nname = \"crate-a\"\n")]);
    let rs = Ecosystem::Rust;
    let index = index_of(vec![
        record(
            rs,
            "crates/a/src/lib.rs",
            "ok",
            TestOutcome::Passed,
            Some(40),
        ),
        record(
            rs,
            "crates/a/src/other.rs",
            "bad",
            TestOutcome::Failed,
            Some(900),
        ),
        record(Ecosystem::Python, "t.py", "t", TestOutcome::Passed, Some(1)),
    ]);
    let built = build(
        &fs,
        None,
        &index,
        &["crates/a/src/lib.rs", "t.py", "crates/a/src/other.rs"],
    );
    assert_eq!(
        commands(&built),
        ["cargo nextest run -p crate-a", "pytest t.py"]
    );
    let kept = &built[0];
    assert_eq!(kept.last_outcome, Some(TestOutcome::Failed));
    assert_eq!(kept.test_file, "crates/a/src/other.rs");
    let paths: Vec<_> = kept.targets.iter().map(|t| t.rel_path.as_str()).collect();
    assert_eq!(paths, ["crates/a/src/other.rs", "crates/a/src/lib.rs"]);
}

#[test]
fn a_named_test_is_looked_up_before_the_file_summary() {
    let py = Ecosystem::Python;
    let index = index_of(vec![
        record(py, "t.py", "slow_fail", TestOutcome::Failed, Some(2_000)),
        record(py, "t.py", "fast_ok", TestOutcome::Passed, Some(5)),
    ]);
    let fs = TreeFs::default();
    let named = VerifyTarget {
        test_name: Some("fast_ok".into()),
        ..target("t.py")
    };
    let built = build_verify_commands(&fs, None, ROOT, &index, &[named]);
    assert_eq!(
        (built[0].last_outcome, built[0].estimated_duration_ms),
        (Some(TestOutcome::Passed), Some(5))
    );
    let missing = VerifyTarget {
        test_name: Some("gone".into()),
        ..target("t.py")
    };
    let built = build_verify_commands(&fs, None, ROOT, &index, &[missing]);
    assert_eq!(
        (built[0].last_outcome, built[0].estimated_duration_ms),
        (Some(TestOutcome::Failed), Some(2_005))
    );
}

// --- the prompt-cache TTL ------------------------------------------------------------------------------------

#[test]
fn one_command_past_the_ttl_is_flagged() {
    let py = Ecosystem::Python;
    let index = index_of(vec![
        record(
            py,
            "slow.py",
            "t",
            TestOutcome::Passed,
            Some(PROMPT_CACHE_TTL_MS + 1),
        ),
        record(
            py,
            "edge.py",
            "t",
            TestOutcome::Failed,
            Some(PROMPT_CACHE_TTL_MS),
        ),
    ]);
    let fs = TreeFs::default();
    let built = build(&fs, None, &index, &["edge.py", "slow.py"]);
    assert_eq!(commands(&built), ["pytest edge.py", "pytest slow.py"]);
    assert!(!built[0].exceeds_cache_ttl);
    assert!(built[1].exceeds_cache_ttl);
    assert_eq!(
        built[1].cumulative_duration_ms,
        Some(2 * PROMPT_CACHE_TTL_MS + 1)
    );
}

#[test]
fn the_running_sum_of_fast_commands_crossing_the_ttl_is_flagged() {
    let py = Ecosystem::Python;
    let index = index_of(
        ["a.py", "b.py", "c.py", "d.py"]
            .into_iter()
            .map(|f| record(py, f, "t", TestOutcome::Passed, Some(100_000)))
            .collect(),
    );
    let fs = TreeFs::default();
    let built = build(
        &fs,
        None,
        &index,
        &["d.py", "c.py", "unknown.py", "b.py", "a.py"],
    );
    let got: Vec<_> = built
        .iter()
        .map(|c| (c.cumulative_duration_ms, c.exceeds_cache_ttl))
        .collect();
    assert_eq!(
        got,
        [
            (None, false),
            (Some(100_000), false),
            (Some(200_000), false),
            (Some(300_000), false),
            (Some(400_000), true),
        ]
    );
    assert!(built.iter().all(|c| {
        c.estimated_duration_ms
            .is_none_or(|ms| !exceeds_prompt_cache_ttl(ms))
    }));
}

// --- ecosystem commands, the sandbox and the workspace root --------------------------------------------------

#[test]
fn rust_commands_name_the_package_and_integration_binary() {
    let fs = TreeFs::with(&[
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n[workspace.package]\nname = \"nope\"\n",
        ),
        (
            "crates/a/Cargo.toml",
            "[package]\nversion = \"0.1.0\"\nname = \"crate-a\"\n[dependencies]\n",
        ),
    ]);
    let index = TestReportIndex::new();
    let built = build(
        &fs,
        None,
        &index,
        &[
            "crates/a/tests/integration.rs",
            "crates/a/tests/suite/main.rs",
            "crates/a/src/lib.rs",
            "src/main.rs",
        ],
    );
    let mut got = commands(&built);
    got.sort_unstable();
    assert_eq!(
        got,
        [
            "cargo nextest run -p crate-a",
            "cargo nextest run -p crate-a --test integration",
            "cargo nextest run -p crate-a --test suite",
            "cargo test",
        ]
    );
}

#[test]
fn a_denied_cargo_manifest_falls_back_without_being_read() {
    let fs = TreeFs::with(&[
        ("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n"),
        ("crates/a/Cargo.toml", "[package]\nname = \"crate-a\"\n"),
    ]);
    let policy = deny("crates/a/Cargo.toml");
    let built = build(
        &fs,
        Some(&policy),
        &TestReportIndex::new(),
        &["crates/a/tests/it.rs"],
    );
    assert_eq!(commands(&built), ["cargo test"]);
    assert!(!fs.touched("crates/a/Cargo.toml"));
    assert!(fs.touched("Cargo.toml"));
}

#[test]
fn js_commands_follow_the_nearest_package_json_and_default_to_vitest() {
    let fs = TreeFs::with(&[
        ("package.json", "{\"devDependencies\":{\"vitest\":\"1\"}}"),
        ("web/package.json", "{\"scripts\":{\"test\":\"jest --ci\"}}"),
        ("lib/package.json", "{\"name\":\"lib\"}"),
        ("app/package.json", "{\"dependencies\":{\"jest\":\"29\"}}"),
    ]);
    let index = TestReportIndex::new();
    let one = |path: &str, policy: Option<&ReadPolicy>| {
        build(&fs, policy, &index, &[path])[0].command.clone()
    };
    assert_eq!(one("web/src/a.test.ts", None), "npx jest web/src/a.test.ts");
    assert_eq!(one("app/b.spec.jsx", None), "npx jest app/b.spec.jsx");
    assert_eq!(one("lib/c.test.mts", None), "npx vitest run lib/c.test.mts");
    assert_eq!(
        one("web/my tests/d.test.ts", None),
        "npx jest 'web/my tests/d.test.ts'"
    );

    let policy = deny("app/package.json");
    let denied = TreeFs::with(&[("app/package.json", "{\"dependencies\":{\"jest\":\"29\"}}")]);
    let built = build(&denied, Some(&policy), &index, &["app/b.spec.cjs"]);
    assert_eq!(commands(&built), ["npx vitest run app/b.spec.cjs"]);
    assert!(!denied.touched("app/package.json"));
}

#[test]
fn go_commands_run_the_package_from_its_module_root() {
    let fs = TreeFs::with(&[("go.mod", "module m\n"), ("svc/go.mod", "module svc\n")]);
    let index = TestReportIndex::new();
    let one = |path: &str| build(&fs, None, &index, &[path])[0].command.clone();
    assert_eq!(one("x_test.go"), "go test .");
    assert_eq!(one("pkg/util/y_test.go"), "go test ./pkg/util");
    assert_eq!(one("svc/z_test.go"), "cd svc && go test .");
    assert_eq!(one("svc/api/v1/w_test.go"), "cd svc && go test ./api/v1");
    let bare = TreeFs::default();
    assert_eq!(
        build(&bare, None, &index, &["a/b_test.go"])[0].command,
        "go test ./a"
    );
}

#[test]
fn python_paths_are_shell_quoted() {
    let fs = TreeFs::default();
    let built = build(
        &fs,
        None,
        &TestReportIndex::new(),
        &["tests/it's a test.py", "tests/test_ok.py"],
    );
    let mut got = commands(&built);
    got.sort_unstable();
    assert_eq!(
        got,
        [
            "pytest 'tests/it'\\''s a test.py'",
            "pytest tests/test_ok.py"
        ]
    );
    assert_eq!(shell_quote("a;rm -rf /"), "'a;rm -rf /'");
    assert_eq!(shell_quote(""), "''");
}

#[test]
fn a_path_outside_the_workspace_or_without_a_runner_is_skipped() {
    let fs = TreeFs::with(&[("Cargo.toml", "[package]\nname = \"root\"\n")]);
    let built = build(
        &fs,
        None,
        &TestReportIndex::new(),
        &[
            "../outside.rs",
            "/etc/evil.rs",
            "src/../../escape.py",
            "README.md",
            "src/ok.rs",
        ],
    );
    assert_eq!(commands(&built), ["cargo nextest run -p root"]);
    assert!(fs.touched.borrow().iter().all(|p| p.starts_with("/ws/")));
}

// --- format_verify_lines -------------------------------------------------------------------------------------

#[test]
fn verify_lines_tag_outcome_and_duration_and_warn_past_the_ttl() {
    let py = Ecosystem::Python;
    let index = index_of(vec![
        record(py, "fail.py", "t", TestOutcome::Failed, Some(1_200)),
        record(py, "ok.py", "t", TestOutcome::Passed, Some(450)),
        record(
            py,
            "slow.py",
            "t",
            TestOutcome::Passed,
            Some(PROMPT_CACHE_TTL_MS),
        ),
    ]);
    let fs = TreeFs::default();
    let built = build(
        &fs,
        None,
        &index,
        &["slow.py", "ok.py", "new.py", "fail.py"],
    );
    let lines = format_verify_lines(&built, 10);
    assert_eq!(
        lines,
        [
            format!("verify commands, {RANKED_SUBSET_LABEL}: 4 of 4"),
            "1. pytest fail.py [failed 1.2s]".to_owned(),
            "2. pytest new.py [unknown]".to_owned(),
            "3. pytest ok.py [passed 450ms]".to_owned(),
            format!("4. pytest slow.py [passed 5m0s] ({TTL_WARNING_NOTE}; cumulative ~5m1s)"),
        ]
    );

    let capped = format_verify_lines(&built, 2);
    assert_eq!(capped.len(), 4);
    assert!(capped[0].ends_with(": 2 of 4"));
    assert_eq!(capped[3], "... 2 more not shown");
    assert!(format_verify_lines(&[], 5).is_empty());
}

// --- review regressions --------------------------------------------------------------------------------------

fn named(ecosystem: Ecosystem, rel_path: &str, name: &str) -> VerifyTarget {
    VerifyTarget {
        ecosystem,
        rel_path: rel_path.to_owned(),
        test_name: Some(name.to_owned()),
    }
}

#[test]
fn junit_caps_oversized_fields_and_refuses_past_the_decoded_budget() {
    let suite = "s".repeat(MAX_FIELD_BYTES * 4);
    let doc = |cases: usize| {
        let body: String = (0..cases)
            .map(|n| format!("<testcase name=\"t{n}\"/>"))
            .collect();
        format!(
            "<testsuites name=\"nextest-run\"><testsuite name=\"{suite}\">{body}</testsuite></testsuites>"
        )
    };
    let small = parse_junit_xml(&doc(3), ROOT, None, None, None).expect("bounded");
    assert_eq!(small.records.len(), 3);
    assert!(small.records.iter().all(|r| {
        r.container
            .as_ref()
            .is_some_and(|c| c.len() == MAX_FIELD_BYTES)
    }));
    let cases = MAX_DECODED_BYTES / MAX_FIELD_BYTES;
    assert!(cases < MAX_REPORT_RECORDS);
    assert!(parse_junit_xml(&doc(cases), ROOT, None, None, None).is_none());
}

#[test]
fn go_packages_and_nextest_binaries_match_targets_without_a_file_hint() {
    let fs = TreeFs::with(&[
        ("go.mod", "module example.com/app // app\n\ngo 1.22\n"),
        (
            "crates/my-crate/Cargo.toml",
            "[package]\nname = \"my-crate\"\n",
        ),
    ]);
    let scoped = |ecosystem, container: &str, name: &str, outcome, ms| TestOutcomeRecord {
        canonical_id: format!("{container}/{name}"),
        ecosystem,
        file_hint: None,
        test_name: name.to_owned(),
        qualified_name: name.to_owned(),
        container: Some(container.to_owned()),
        duration_ms: Some(ms),
        outcome,
        observed_at_ms: Some(1),
        line: None,
    };
    let (go, rs) = (Ecosystem::Go, Ecosystem::Rust);
    let index = index_of(vec![
        scoped(go, "example.com/app/pkg", "TestOk", TestOutcome::Passed, 30),
        scoped(rs, "my-crate::int_test", "breaks", TestOutcome::Failed, 900),
        scoped(rs, "my-crate::int_test", "works", TestOutcome::Passed, 100),
    ]);
    let built = build(
        &fs,
        None,
        &index,
        &[
            "pkg/foo_test.go",
            "crates/my-crate/tests/int_test.rs",
            "t.py",
        ],
    );
    assert_eq!(
        commands(&built),
        [
            "cargo nextest run -p my-crate --test int_test",
            "pytest t.py",
            "go test ./pkg"
        ]
    );
    let seen = |c: &VerifyCommand| (c.last_outcome, c.estimated_duration_ms);
    assert_eq!(seen(&built[0]), (Some(TestOutcome::Failed), Some(1_000)));
    assert_eq!(seen(&built[2]), (Some(TestOutcome::Passed), Some(30)));

    let crate_wide = build(&fs, None, &index, &["crates/my-crate/src/lib.rs"]);
    assert_eq!(
        seen(&crate_wide[0]),
        (Some(TestOutcome::Failed), Some(1_000))
    );
    let one = [named(rs, "crates/my-crate/tests/int_test.rs", "works")];
    let built = build_verify_commands(&fs, None, ROOT, &index, &one);
    assert_eq!(seen(&built[0]), (Some(TestOutcome::Passed), Some(100)));
}

#[test]
fn a_newer_pass_supersedes_an_older_failure_of_the_same_test() {
    let py = Ecosystem::Python;
    let newer = TestOutcomeRecord {
        observed_at_ms: Some(2),
        ..record(py, "t.py", "flaky", TestOutcome::Passed, Some(40))
    };
    let older = TestOutcomeRecord {
        observed_at_ms: Some(1),
        ..record(py, "t.py", "flaky", TestOutcome::Failed, Some(50))
    };
    let index = index_of(vec![newer, older]);
    let found = index.lookup(py, "t.py", Some("flaky")).map(|r| r.outcome);
    assert_eq!(found, Some(TestOutcome::Passed));
    let targets = [named(py, "t.py", "flaky"), target("u.py")];
    let built = build_verify_commands(&TreeFs::default(), None, ROOT, &index, &targets);
    assert_eq!(commands(&built), ["pytest u.py", "pytest t.py"]);
    assert_eq!(built[1].last_outcome, Some(TestOutcome::Passed));
}

#[test]
fn targets_sharing_a_command_sum_distinct_durations_against_the_ttl() {
    let fs = TreeFs::with(&[("crates/a/Cargo.toml", "[package]\nname = \"crate-a\"\n")]);
    let (py, rs) = (Ecosystem::Python, Ecosystem::Rust);
    let passed = TestOutcome::Passed;
    let index = index_of(vec![
        record(py, "t.py", "a", passed, Some(160_000)),
        record(py, "t.py", "b", passed, Some(160_000)),
        record(rs, "crates/a/src/lib.rs", "x", passed, Some(160_000)),
        record(rs, "crates/a/src/other.rs", "y", passed, Some(160_000)),
    ]);
    let targets = [
        named(py, "t.py", "a"),
        named(py, "t.py", "b"),
        named(py, "t.py", "a"),
        target("t.py"),
        target("crates/a/src/lib.rs"),
        target("crates/a/src/other.rs"),
        target("crates/a/src/lib.rs"),
    ];
    let built = build_verify_commands(&fs, None, ROOT, &index, &targets);
    assert_eq!(
        commands(&built),
        ["cargo nextest run -p crate-a", "pytest t.py"]
    );
    let totals: Vec<_> = built
        .iter()
        .map(|c| {
            (
                c.estimated_duration_ms,
                c.cumulative_duration_ms,
                c.exceeds_cache_ttl,
            )
        })
        .collect();
    assert_eq!(
        totals,
        [
            (Some(320_000), Some(320_000), true),
            (Some(320_000), Some(640_000), true)
        ]
    );
}
