//! The JSON report parsers, `go test -json` NDJSON and Jest/Vitest JSON, and [`parse_report_bytes`], which picks
//! a parser from the report's name and content. Each is bounded by [`MAX_REPORT_BYTES`] and
//! [`MAX_REPORT_RECORDS`] and answers `None` past a bound.

use std::collections::BTreeMap;

use crate::ReadPolicy;
use serde_json::Value;

use super::{
    DecodedBudget, Ecosystem, MAX_REPORT_BYTES, MAX_REPORT_RECORDS, ParsedReport, ReportFormat,
    TestOutcome, TestOutcomeRecord, cap_field, ms_float_to_u64, normalize_workspace_path,
    parse_rfc3339_ms, secs_to_ms, xml,
};
use crate::pack::fs::Fs;

/// A report's records, its format taken from `hint` or detected from `rel_path` and the content. `None` for a
/// report larger than [`MAX_REPORT_BYTES`], not UTF-8, empty, or in no format a parser reads.
pub fn parse_report_bytes(
    bytes: &[u8],
    rel_path: &str,
    workspace_root: &str,
    fs: Option<&dyn Fs>,
    policy: Option<&ReadPolicy>,
    hint: Option<ReportFormat>,
) -> Option<ParsedReport> {
    if bytes.len() > MAX_REPORT_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?.trim_start();
    if text.is_empty() {
        return None;
    }
    if let Some(format) = hint {
        return match format {
            ReportFormat::NextestJunit | ReportFormat::PytestJunit => {
                xml::parse_junit_xml(text, workspace_root, fs, policy, Some(format))
            }
            ReportFormat::GoTestJson => parse_go_test_json(text),
            ReportFormat::JestVitestJson => parse_jest_vitest_json(text, workspace_root),
        };
    }
    let lower = rel_path.to_ascii_lowercase();
    if text.starts_with('<') || lower.ends_with(".xml") {
        let xml_hint = if lower.contains("nextest") {
            Some(ReportFormat::NextestJunit)
        } else if lower.contains("pytest") {
            Some(ReportFormat::PytestJunit)
        } else {
            None
        };
        return xml::parse_junit_xml(text, workspace_root, fs, policy, xml_hint);
    }
    // One JSON document with `testResults` is Jest or Vitest; anything else is tried as `go test -json`.
    if text.starts_with('{')
        && let Some(parsed) = parse_jest_vitest_json(text, workspace_root)
    {
        return Some(parsed);
    }
    parse_go_test_json(text)
}

/// The trimmed, non-empty string at `key`, cut to [`super::MAX_FIELD_BYTES`].
fn nonempty_str<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(cap_field)
}

/// The later of two optional instants.
fn latest(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.max(b)
}

/// `go test -json` events, one JSON object per line. A `pass`, `fail` or `skip` event naming a `Test` becomes a
/// record, keyed `<Package>/<Test>` so a later run of the same test replaces an earlier one; package-level
/// outcomes only mark the stream as Go's. `None` when no line is a Go outcome event, or past a bound.
pub fn parse_go_test_json(content: &str) -> Option<ParsedReport> {
    if content.len() > MAX_REPORT_BYTES {
        return None;
    }
    let mut saw_go_event = false;
    let mut observed_at_ms: Option<u64> = None;
    let mut by_id: BTreeMap<String, TestOutcomeRecord> = BTreeMap::new();
    let mut budget = DecodedBudget::default();

    for line in content
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('{'))
    {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let (Some(action), Some(package)) = (
            value.get("Action").and_then(Value::as_str),
            nonempty_str(&value, "Package"),
        ) else {
            continue;
        };
        let outcome = match action {
            "pass" => TestOutcome::Passed,
            "fail" => TestOutcome::Failed,
            "skip" => TestOutcome::Skipped,
            _ => continue,
        };
        saw_go_event = true;
        let at = value
            .get("Time")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_ms);
        observed_at_ms = latest(observed_at_ms, at);
        let Some(test) = nonempty_str(&value, "Test") else {
            continue;
        };
        let canonical_id = format!("{package}/{test}");
        if !by_id.contains_key(&canonical_id) && by_id.len() >= MAX_REPORT_RECORDS {
            return None;
        }
        let record = TestOutcomeRecord {
            canonical_id: canonical_id.clone(),
            ecosystem: Ecosystem::Go,
            file_hint: None,
            test_name: test.split('/').next().unwrap_or(test).to_owned(),
            qualified_name: test.to_owned(),
            container: Some(package.to_owned()),
            duration_ms: value
                .get("Elapsed")
                .and_then(Value::as_f64)
                .and_then(secs_to_ms),
            outcome,
            observed_at_ms: at,
            line: None,
        };
        budget.charge_record(&record)?;
        by_id.insert(canonical_id, record);
    }

    saw_go_event.then(|| ParsedReport {
        ecosystem: Ecosystem::Go,
        format: ReportFormat::GoTestJson,
        records: by_id.into_values().collect(),
        observed_at_ms,
    })
}

/// Jest (`jest --json`) and Vitest (`vitest run --reporter=json`) output: `testResults[]`, each a file (`name`)
/// with `assertionResults[]` (`ancestorTitles`, `title`, `status`, `duration` in ms). A file outside the
/// workspace is dropped. A file that failed to load (no assertions, `status: failed`) becomes one file-level
/// failure. `None` when the document has no `testResults` or more than [`MAX_REPORT_RECORDS`] records.
pub fn parse_jest_vitest_json(content: &str, workspace_root: &str) -> Option<ParsedReport> {
    if content.len() > MAX_REPORT_BYTES {
        return None;
    }
    let root: Value = serde_json::from_str(content).ok()?;
    let suites = root.get("testResults")?.as_array()?;
    let mut observed_at_ms = root.get("startTime").and_then(Value::as_u64);
    let mut records = Vec::new();
    let mut budget = DecodedBudget::default();

    for suite in suites {
        let Some(rel_file) = nonempty_str(suite, "name")
            .and_then(|raw| normalize_workspace_path(workspace_root, raw))
        else {
            continue;
        };
        let start = suite.get("startTime").and_then(Value::as_u64);
        let end = suite.get("endTime").and_then(Value::as_u64);
        observed_at_ms = latest(observed_at_ms, end);
        let suite_at = end.or(start);
        let assertions = suite
            .get("assertionResults")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();

        if assertions.is_empty() {
            if nonempty_str(suite, "status").is_some_and(|s| s.eq_ignore_ascii_case("failed")) {
                if records.len() >= MAX_REPORT_RECORDS {
                    return None;
                }
                budget.charge(rel_file.len() * 3)?;
                records.push(TestOutcomeRecord {
                    canonical_id: rel_file.clone(),
                    ecosystem: Ecosystem::JsTs,
                    file_hint: Some(rel_file.clone()),
                    test_name: String::new(),
                    qualified_name: String::new(),
                    container: Some(rel_file),
                    duration_ms: start.zip(end).and_then(|(s, e)| e.checked_sub(s)),
                    outcome: TestOutcome::Failed,
                    observed_at_ms: suite_at,
                    line: None,
                });
            }
            continue;
        }

        for assertion in assertions {
            let outcome = match assertion
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
            {
                "passed" => TestOutcome::Passed,
                "failed" => TestOutcome::Failed,
                "pending" | "skipped" | "todo" | "disabled" => TestOutcome::Skipped,
                _ => continue,
            };
            let Some(title) = nonempty_str(assertion, "title") else {
                continue;
            };
            let ancestors: Vec<&str> = assertion
                .get("ancestorTitles")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(cap_field)
                        .collect()
                })
                .unwrap_or_default();
            let qualified_name = if ancestors.is_empty() {
                title.to_owned()
            } else {
                let joined = format!("{} > {title}", ancestors.join(" > "));
                cap_field(&joined).to_owned()
            };
            if records.len() >= MAX_REPORT_RECORDS {
                return None;
            }
            budget.charge(3 * rel_file.len() + title.len() + 2 * qualified_name.len() + 2)?;
            records.push(TestOutcomeRecord {
                canonical_id: format!("{rel_file}::{qualified_name}"),
                ecosystem: Ecosystem::JsTs,
                file_hint: Some(rel_file.clone()),
                test_name: title.to_owned(),
                qualified_name,
                container: Some(rel_file.clone()),
                duration_ms: assertion
                    .get("duration")
                    .and_then(Value::as_f64)
                    .and_then(ms_float_to_u64),
                outcome,
                observed_at_ms: suite_at,
                line: assertion
                    .get("location")
                    .and_then(|loc| loc.get("line"))
                    .and_then(Value::as_u64)
                    .and_then(|l| u32::try_from(l).ok()),
            });
        }
    }

    Some(ParsedReport {
        ecosystem: Ecosystem::JsTs,
        format: ReportFormat::JestVitestJson,
        records,
        observed_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use crate::test_reports::*;
    #[test]
    fn a_path_that_folds_outside_the_workspace_is_refused() {
        assert_eq!(
            normalize_workspace_path("/ws", "/ws/tests/a.py").as_deref(),
            Some("tests/a.py")
        );
        assert_eq!(
            normalize_workspace_path("/ws/", "./src\\b.ts").as_deref(),
            Some("src/b.ts")
        );
        assert_eq!(normalize_workspace_path("/ws", "../etc/passwd"), None);
        assert_eq!(normalize_workspace_path("/ws", "/ws/../etc/passwd"), None);
        assert_eq!(normalize_workspace_path("/ws", "/ws"), None);
    }

    #[test]
    fn rfc3339_reads_offsets_fractions_and_pytest_local_stamps() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:01Z"), Some(1_000));
        assert_eq!(
            parse_rfc3339_ms("2024-02-29T12:00:00.25+02:00"),
            Some(1_709_200_800_250)
        );
        assert_eq!(
            parse_rfc3339_ms("2024-02-29T10:00:00.250123"),
            Some(1_709_200_800_250)
        );
        assert_eq!(parse_rfc3339_ms("1969-12-31T23:59:59Z"), None);
        assert_eq!(parse_rfc3339_ms("2024-13-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_ms("2024-01-01T00:00:+1Z"), None);
        assert_eq!(format_duration_ms(1_400), "1.4s");
        assert_eq!(format_duration_ms(312_000), "5m12s");
        assert!(exceeds_prompt_cache_ttl(300_001) && !exceeds_prompt_cache_ttl(300_000));
    }

    #[test]
    fn json_reports_parse_go_and_jest_and_index_them() {
        let go = concat!(
            "{\"Time\":\"2024-01-01T00:00:00Z\",\"Action\":\"pass\",\"Package\":\"m/p\",\"Test\":\"TestA\",\"Elapsed\":0.2}\n",
            "{\"Action\":\"fail\",\"Package\":\"m/p\",\"Test\":\"TestB/sub\",\"Elapsed\":1.5}\n",
            "{\"Action\":\"pass\",\"Package\":\"m/p\",\"Elapsed\":2}\n",
        );
        let r = parse_report_bytes(go.as_bytes(), "go.json", "/ws", None, None, None).expect("go");
        assert_eq!(
            (r.records.len(), r.records[1].test_name.as_str()),
            (2, "TestB")
        );

        let jest = r#"{"startTime":1000,"testResults":[
            {"name":"/ws/src/a.test.ts","endTime":2000,"assertionResults":[
              {"ancestorTitles":["A"],"title":"works","status":"passed","duration":3},
              {"title":"breaks","status":"failed","duration":4.6}]},
            {"name":"/elsewhere/b.test.ts","assertionResults":[{"title":"t","status":"passed"}]}]}"#;
        let report = parse_report_bytes(jest.as_bytes(), "jest.json", "/ws", None, None, None)
            .expect("jest");
        assert_eq!(report.records.len(), 2);
        assert_eq!(report.records[0].canonical_id, "src/a.test.ts::A > works");

        let mut index = TestReportIndex::new();
        let summary = ReportSummary {
            report_path: "jest.json".into(),
            digest: fnv1a_hex(jest.as_bytes()),
            ecosystem: report.ecosystem,
            format: report.format,
            test_count: 2,
            failed_count: 1,
            observed_at_ms: report.observed_at_ms,
            from_cache: false,
        };
        index.insert_report(summary.clone(), report.records.clone());
        index.insert_report(summary, report.records);
        assert_eq!((index.reports().len(), index.records().len()), (1, 2));
        assert_eq!(
            index
                .lookup(Ecosystem::JsTs, "src/a.test.ts", None)
                .map(|r| r.test_name.as_str()),
            Some("breaks")
        );
        assert_eq!(
            index.file_summary(Ecosystem::JsTs, "src/a.test.ts"),
            Some((TestOutcome::Failed, Some(8)))
        );
    }
}
