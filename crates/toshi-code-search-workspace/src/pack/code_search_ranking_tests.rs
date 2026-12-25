//! Ranking and payload rules of `code_search`: production code before test code unless the query asks for tests,
//! four matched symbols at most, no inline test block in a production window, and a hard cap on the answer.

use std::sync::{Mutex, RwLock};

use crate::ReadPolicy;

use super::format::SEARCH_MAX_BYTES;
use super::{CodeSearchArgs, CodeSearchServices, run_code_search, run_code_search_with};
use crate::code_search::{CodeSearchCache, SearchHit, WorkspaceCodeSearch};
use crate::pack::fs::test_fs::MemFs;
use crate::test_reports::TestReportCache;

fn search_for(files: &[(&str, &str)], query: &str, limit: Option<u64>) -> String {
    let fs = MemFs::new(files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let args = CodeSearchArgs {
        query: query.to_owned(),
        limit,
        ..CodeSearchArgs::default()
    };
    run_code_search(
        &search,
        &CodeSearchCache::default(),
        &args,
        &fs,
        "s",
        None,
        Some("/w"),
    )
    .expect("answered")
    .text
}

fn headers(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains(" (score "))
        .collect()
}

#[test]
fn capped_ranked_and_auto_answers_keep_graph_and_verify_before_multibyte_body() {
    let line = format!("    label = '{}'\n", "解析🚀".repeat(15));
    let body = format!("def ResolveGate():\n{}    return 1\n", line.repeat(18));
    let fs = MemFs::new(&[
        ("/w/src/gate.py", &body),
        ("/w/src/use.py", "def drive():\n    ResolveGate()\n"),
        (
            "/w/tests/test_gate.py",
            "def test_gate():\n    ResolveGate()\n",
        ),
        (
            "/w/junit.xml",
            r#"<testsuites><testsuite name="pytest"><testcase classname="tests.test_gate" name="test_gate" file="tests/test_gate.py" time="0.1"/></testsuite></testsuites>"#,
        ),
        ("/w/.gitignore", "junit.xml\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let cache = CodeSearchCache::default();
    let reports = Mutex::new(TestReportCache::new());
    let answer = |mode: Option<&str>, max_bytes| {
        let args = CodeSearchArgs {
            query: "ResolveGate".into(),
            mode: mode.map(str::to_owned),
            max_bytes,
            ..Default::default()
        };
        let services = CodeSearchServices {
            test_reports: Some(&reports),
            ..CodeSearchServices::indexes(&search, &cache)
        };
        run_code_search_with(services, &args, &fs, "s", None, Some("/w"))
            .unwrap()
            .text
    };
    for mode in [Some("search"), None] {
        let full = answer(mode, None);
        assert!(full.contains("caller_check:"), "{mode:?}: {full}");
        assert!(!full.contains("... (capped at"), "{full}");
        assert_eq!(answer(mode, Some(32768)), full);
        for cap in [1200, 2048, 2049] {
            let out = answer(mode, Some(cap));
            assert!(
                out.len() <= cap && out.ends_with(&format!("... (capped at {cap} bytes)")),
                "{mode:?}: {out}"
            );
            let (head, body) = out
                .split_once("1: def ResolveGate():")
                .unwrap_or_else(|| panic!("{mode:?}: {out}"));
            for label in [
                "src/gate.py:",
                "callers: ",
                "tests: ",
                "verify commands, ",
                "pytest tests/test_gate.py",
            ] {
                assert!(head.contains(label), "{mode:?} missing {label}: {out}");
            }
            assert_eq!(
                head.contains("caller_check:"),
                mode.is_none() || cap > 2048,
                "{out}"
            );
            assert!(
                body.contains("解析🚀") && !body.contains("return 1"),
                "{out}"
            );
            for label in body.lines().filter(|row| row.contains("label =")) {
                assert!(label.ends_with(line.trim_end()), "{out}");
            }
        }
    }
}

#[test]
fn capped_search_keeps_the_ranked_hit_and_callers_before_contracts() {
    let env = format!("/w/{}/.env.example", "deployment".repeat(12));
    let fs = MemFs::new(&[
        (
            "/w/src/config.py",
            "def DB_HOST():\n    return os.getenv('DB_HOST')\n",
        ),
        ("/w/src/use.py", "def connect():\n    DB_HOST()\n"),
        (&env, "DB_HOST=localhost\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").unwrap());
    let answer = |max_bytes| {
        let args = CodeSearchArgs {
            mode: Some("search".into()),
            query: "DB_HOST".into(),
            max_bytes,
            ..Default::default()
        };
        run_code_search(
            &search,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s",
            None,
            Some("/w"),
        )
        .unwrap()
        .text
    };
    let full = answer(None);
    let (_, contracts) = full
        .split_once("contracts:\n")
        .unwrap_or_else(|| panic!("{full}"));
    assert!(
        contracts.contains(".env.example") && contracts.len() + "contracts:\n".len() < 256,
        "{full}"
    );
    let capped = answer(Some(256));
    assert!(
        headers(&capped)
            .iter()
            .any(|h| h.starts_with("src/config.py:")),
        "{capped}"
    );
    assert!(
        capped
            .lines()
            .any(|l| l.starts_with("callers: ") && l.contains("use.py")),
        "{capped}"
    );
    assert!(!capped.contains("contracts:"), "{capped}");
    assert!(
        capped.len() <= 256 && capped.ends_with("... (capped at 256 bytes)"),
        "{capped}"
    );
}

#[test]
fn capped_broad_search_reports_omitted_directory_hints_even_when_the_hit_fits() {
    let search = WorkspaceCodeSearch::new("/w").unwrap();
    let fs = MemFs::default();
    let scope = super::trace::Scope::new(None, &[], None, &fs);
    let dir = "long_directory_".repeat(12);
    let hits: Vec<_> = (0..7)
        .map(|i| SearchHit {
            path: if i == 0 {
                "src/a.txt".into()
            } else {
                format!("{dir}/{i}.txt")
            },
            score: 1.0,
            matched_symbols: Vec::new(),
            snippet: "widget".into(),
            snippet_start_line: 1,
            snippet_end_line: 1,
            total_lines: 1,
            is_test_file: false,
            demoted: false,
        })
        .collect();
    let answer = |max_bytes| {
        let args = CodeSearchArgs {
            mode: Some("search".into()),
            query: "widget".into(),
            limit: Some(1),
            max_bytes,
            ..Default::default()
        };
        super::format_ranked(&search, &args, &hits, "", &scope)
    };
    let full = answer(None);
    let (shown, _) = full
        .split_once("dirs (7 total, 6 dropped)")
        .unwrap_or_else(|| panic!("{full}"));
    assert!(
        shown.contains("widget") && shown.contains("Showing 1 of 7 matches"),
        "{full}"
    );
    let capped = answer(Some(256));
    assert_eq!(capped, format!("{shown}... (capped at 256 bytes)"));
    assert!(capped.len() <= 256);
}

#[test]
fn every_specialized_view_caps_the_final_answer_only_when_needed() {
    let mut source =
        String::from("pub fn compute(input: i32) -> i32 {\n    let scaled = input * 2;\n");
    for n in 0..12 {
        source.push_str(&format!("    report(scaled + {n});\n"));
    }
    source.push_str("    scaled\n}\n");
    for n in 0..12 {
        source.push_str(&format!("pub fn other_symbol_{n}() {{}}\n"));
    }
    let mut files = vec![("/w/src/calc.rs".to_owned(), source)];
    let mut diff = String::from("+++ b/src/calc.rs\n");
    for n in 0..8 {
        let path = format!("module_{n}/example.rs");
        diff.push_str(&format!("+++ b/{path}\n"));
        files.push((format!("/w/{path}"), format!("pub fn example_{n}() {{}}\n")));
    }
    let fs = MemFs::from_owned(&files);
    let mut search = WorkspaceCodeSearch::new("/w").unwrap();
    search.index_workspace(&fs, None).unwrap();
    for (mode, query, change, marker) in [
        (Some("trace"), "compute", None, "src/calc.rs:"),
        (Some("skeleton"), "src/calc.rs", None, "src/calc.rs ("),
        (Some("atlas"), "", None, "Repository atlas"),
        (Some("slice"), "src/calc.rs:2 scaled", None, "slice:"),
        (None, "", Some("working"), "diff (working)"),
        (
            None,
            "thread 'main' panicked at src/calc.rs:3:5:\nboom",
            None,
            "stacktrace:",
        ),
    ] {
        let answer = |max_bytes| {
            let args = CodeSearchArgs {
                query: query.into(),
                mode: mode.map(str::to_owned),
                diff: change.map(str::to_owned),
                max_bytes,
                ..Default::default()
            };
            let scope = super::trace::Scope::new(None, &[], None, &fs)
                .with_diff_source(super::DiffSource::Fetched(Some(diff.clone())));
            let hits = super::trace::ranked(&search, &args, args.display_limit(), &scope);
            scope.read_back_as_indexed(&hits);
            super::format_hits(&search, &args, &hits, "", &scope)
        };
        let full = answer(None);
        assert!(
            full.starts_with(marker) && full.len() > 256,
            "{marker}: {full}"
        );
        assert_eq!(answer(Some(full.len())), full, "{marker}");
        let capped = answer(Some(256));
        assert!(
            capped.len() <= 256 && capped.starts_with(marker),
            "{marker}: {capped}"
        );
        let prefix = capped
            .strip_suffix("\n... (capped at 256 bytes)")
            .unwrap_or_else(|| panic!("{marker}: {capped}"));
        assert!(
            full.starts_with(&format!("{prefix}\n")),
            "{marker}: {capped}"
        );
    }
}

/// The paths of the hits `text` shows, in order.
fn paths(text: &str) -> Vec<&str> {
    headers(text)
        .into_iter()
        .filter_map(|line| line.split(':').next())
        .collect()
}

/// How many lines the hit of `header` shows.
fn span(header: &str) -> usize {
    let range = header
        .split(':')
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .expect("a range");
    let (start, end) = range.split_once('-').expect("start-end");
    end.parse::<usize>().expect("end") - start.parse::<usize>().expect("start") + 1
}

#[test]
fn kept_hits_applies_the_prefix_gone_and_the_policy_before_the_limit() {
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    for at in [
        "other/a.rs",
        "src/denied/a.rs",
        "src/gone.rs",
        "src/y.rs",
        "src/z.rs",
    ] {
        search
            .upsert_on_edit(&format!("/w/{at}"), "pub fn needle() {}\n", None)
            .expect("indexed");
    }
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/denied".into()],
        ..Default::default()
    };
    let gone = ["src/gone.rs".to_owned()];
    let hits = super::kept_hits(&search, "needle", 2, Some("src"), Some(&policy), &gone);
    assert_eq!(
        hits.iter().map(|hit| hit.path.as_str()).collect::<Vec<_>>(),
        ["src/y.rs", "src/z.rs"]
    );
}

#[test]
fn production_code_outranks_a_test_file_and_an_inline_test() {
    let files = [
        (
            "/w/src/effects.rs",
            "pub fn effects_of_a_call() -> usize {\n    0\n}\n",
        ),
        (
            "/w/src/log.rs",
            "pub fn record() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_call_with_no_effects_is_not_logged() {}\n}\n",
        ),
        (
            "/w/tests/effects.rs",
            "fn effects_of_a_call() {\n    effects_of_a_call();\n    effects_of_a_call();\n}\n",
        ),
    ];
    let text = search_for(&files, "call with no effects", None);
    assert_eq!(paths(&text)[0], "src/effects.rs", "{text}");
    assert!(
        text.contains("(2 prod, 1 test; tests down-ranked)."),
        "{text}"
    );
}

#[test]
fn a_query_asking_for_tests_is_answered_without_demotion() {
    let files = [
        ("/w/src/store.rs", "pub fn store() {}\n"),
        (
            "/w/tests/mock_store.rs",
            "pub fn mock_store() {}\n\npub fn fixture_store() {}\n",
        ),
    ];
    for query in ["mock store", "store fixture", "store tests/"] {
        let text = search_for(&files, query, None);
        assert_eq!(paths(&text)[0], "tests/mock_store.rs", "{query}: {text}");
        assert!(!text.contains("down-ranked"), "{query}: {text}");
    }
}

#[test]
fn a_hit_names_four_symbols_at_most_production_first_and_its_file_length() {
    let mut source = "#[cfg(test)]\nmod tests {\n    #[test]\n    fn needle() {}\n}\n".to_owned();
    for name in ["a", "b", "c", "d", "e"] {
        source.push_str(&format!("pub fn needle_{name}() {{}}\n"));
    }
    let text = search_for(&[("/w/src/lib.rs", source.as_str())], "needle", None);
    let header = headers(&text)[0];
    assert!(
        header.contains(" (file: 10 lines) [needle_a, needle_b, needle_c, needle_d]"),
        "{text}"
    );
}

#[test]
fn a_production_window_stops_before_the_inline_test_block() {
    let source = "pub fn ledger_total() -> u32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn sums() {\n        \
                  assert_eq!(super::ledger_total(), 1);\n    }\n}\n";
    for count in [1, 7] {
        let files: Vec<(String, &str)> = (0..count)
            .map(|i| (format!("/w/src/f{i}.rs"), source))
            .collect();
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(at, text)| (at.as_str(), *text))
            .collect();
        let text = search_for(&files, "ledger_total", None);
        assert!(
            !text.contains("cfg(test)") && !text.contains("assert_eq"),
            "{count}: {text}"
        );
    }
    let asked = search_for(&[("/w/src/f.rs", source)], "ledger_total test", None);
    assert!(asked.contains("assert_eq"), "{asked}");
}

#[test]
fn a_broad_answer_widens_the_two_best_production_hits() {
    let mut source = "pub fn broad_needle() {\n".to_owned();
    for line in 0..60 {
        source.push_str(&format!("    let v{line} = {line};\n"));
    }
    source.push_str("}\n");
    let files: Vec<(String, &str)> = (0..7)
        .map(|i| (format!("/w/src/f{i}.rs"), source.as_str()))
        .collect();
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(at, text)| (at.as_str(), *text))
        .collect();
    let text = search_for(&files, "broad_needle", None);
    let headers = headers(&text);
    assert_eq!(headers.len(), 7, "{text}");
    // The first is the symbol, folded; the second a window; the rest compact.
    assert!(span(headers[0]) > 25, "{text}");
    assert!(span(headers[1]) > 25 && span(headers[1]) <= 40, "{text}");
    assert!(
        headers[2..].iter().all(|header| span(header) <= 6),
        "{text}"
    );
}

#[test]
fn broad_fanout_widens_second_production_hit_after_an_interleaved_test_hit() {
    // Hits in ranked order with a test hit interleaved at index 1: the widen budget counts widened
    // hits, not positions, so both production hits around it widen and the test hit stays compact.
    let specs = [
        ("prod_a", false),
        ("test_widget", true),
        ("prod_b", false),
        ("prod_c", false),
        ("prod_d", false),
        ("prod_e", false),
    ];
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    for (name, _) in &specs {
        let content = format!(
            "pub fn widget() {{\n    let {name}_body_marker = 1;\n    {name}_body_marker\n}}\n"
        );
        search
            .upsert_on_edit(&format!("/w/src/{name}.rs"), &content, None)
            .expect("indexed");
    }
    let hits: Vec<SearchHit> = specs
        .iter()
        .enumerate()
        .map(|(idx, (name, is_test))| SearchHit {
            path: format!("src/{name}.rs"),
            score: 10.0 - idx as f64,
            matched_symbols: Vec::new(),
            snippet: "pub fn widget() {}".to_owned(),
            snippet_start_line: 1,
            snippet_end_line: 1,
            total_lines: 4,
            is_test_file: *is_test,
            demoted: false,
        })
        .collect();
    let fs = MemFs::default();
    let scope = super::trace::Scope::new(None, &[], None, &fs);
    let args = CodeSearchArgs {
        query: "widget".to_owned(),
        ..CodeSearchArgs::default()
    };
    let text = super::format_ranked(&search, &args, &hits, "", &scope);
    assert!(text.contains("prod_a_body_marker"), "{text}");
    assert!(text.contains("prod_b_body_marker"), "{text}");
    assert!(!text.contains("test_widget_body_marker"), "{text}");
    assert!(!text.contains("prod_c_body_marker"), "{text}");
}

#[test]
fn an_answer_never_passes_the_byte_cap_and_says_what_it_left_out() {
    let wide = "x".repeat(300);
    let source = format!(
        "pub fn capped_needle() {{\n    // {wide}\n    // {wide}\n    // {wide}\n    // {wide}\n}}\n"
    );
    let files: Vec<(String, &str)> = (0..30)
        .map(|i| (format!("/w/src/f{i:02}.rs"), source.as_str()))
        .collect();
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(at, text)| (at.as_str(), *text))
        .collect();
    let text = search_for(&files, "capped_needle", Some(25));
    assert!(text.len() <= SEARCH_MAX_BYTES, "{} bytes", text.len());
    let shown = headers(&text).len();
    assert!(shown > 0 && shown < 25, "{text}");
    assert!(
        text.contains(&format!(
            "\nShowing {shown} of 30 matches (30 prod, 0 test).\n"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!("... +{} more matches across src/", 30 - shown)),
        "{text}"
    );
}

#[test]
fn limit_zero_uses_the_default_limit_instead_of_returning_no_matches() {
    let files: Vec<(String, &str)> = (0..12)
        .map(|i| {
            (
                format!("/w/src/f{i:02}.rs"),
                "pub fn zero_limit_needle() {}\n",
            )
        })
        .collect();
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(at, text)| (at.as_str(), *text))
        .collect();
    let zero = search_for(&files, "zero_limit_needle", Some(0));
    let default = search_for(&files, "zero_limit_needle", None);
    assert_eq!(zero, default);
    assert_eq!(headers(&zero).len(), super::DEFAULT_LIMIT, "{zero}");
}

#[test]
fn bare_generic_ident_with_competing_defs_emits_few_discriminator_instead_of_false_exact() {
    let files = [
        (
            "/w/src/lexer.rs",
            "pub struct Lexer;\nimpl Lexer {\n    pub fn parse(&self) -> usize { 1 }\n}\n",
        ),
        (
            "/w/src/schema.rs",
            "pub struct parse {\n    pub id: usize,\n}\n",
        ),
    ];
    let text = search_for(&files, "parse", None);
    assert!(
        text.contains("2 comparable defs:"),
        "expected Few 1-line discriminator: {text}"
    );
    assert!(
        text.contains("src/lexer.rs [fn Lexer]") && text.contains("src/schema.rs [struct]"),
        "discriminator must distinguish path/container/kind: {text}"
    );
    assert!(
        !text.contains("caller_check:"),
        "false-exact guard must keep competing bare generic defs out of HighConfidence: {text}"
    );
    assert!(text.len() <= SEARCH_MAX_BYTES, "{} bytes", text.len());
}

#[test]
fn high_fan_in_across_many_dirs_emits_top_dir_counts_and_concrete_retry_hint() {
    let dirs = ["crates/core", "crates/api", "crates/cli", "crates/db"];
    let files: Vec<(String, String)> = (0..18)
        .map(|i| {
            let dir = dirs[i % dirs.len()];
            (
                format!("/w/{dir}/m{i:02}.rs"),
                format!("pub fn use_hub_{i}() {{ hub_dispatch(); }}\n"),
            )
        })
        .collect();
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let text = search_for(&borrowed, "hub_dispatch", Some(5));
    assert!(text.len() <= SEARCH_MAX_BYTES, "{} bytes", text.len());
    assert!(
        text.contains("retry with path_prefix=\"crates/") && text.contains("or mode=\"trace\""),
        "expected concrete HighFanIn retry hint: {text}"
    );
    assert!(text.contains("... +13 more matches across "), "{text}");

    // When all hits fit in limit, HighFanIn still surfaces its hub summary + retry hint.
    let all = search_for(&borrowed, "hub_dispatch", Some(25));
    assert!(all.contains("high fan-in: 18 matches across "), "{all}");
    assert!(all.contains("retry with path_prefix=\"crates/"), "{all}");

    // Session cwd below shared index root gets a cwd-valid retry prefix (without duplicating `sub/`).
    let sub_dirs = ["sub/alpha", "sub/beta", "sub/gamma", "sub/delta"];
    let sub_files: Vec<(String, String)> = (0..16)
        .map(|i| {
            (
                format!("/w/{}/m{i:02}.rs", sub_dirs[i % sub_dirs.len()]),
                format!("pub fn sub_hub_{i}() {{ sub_dispatch(); }}\n"),
            )
        })
        .collect();
    let sub_fs = MemFs::from_owned(&sub_files);
    let shared = RwLock::new(WorkspaceCodeSearch::new("/w").expect("root"));
    shared
        .write()
        .expect("lock")
        .index_workspace(&sub_fs, None)
        .expect("indexed");
    let sub_out = run_code_search(
        &shared,
        &CodeSearchCache::default(),
        &CodeSearchArgs {
            query: "sub_dispatch".into(),
            limit: Some(4),
            ..CodeSearchArgs::default()
        },
        &sub_fs,
        "s",
        None,
        Some("/w/sub"),
    )
    .expect("answered")
    .text;
    assert!(
        sub_out.contains("retry with path_prefix=\"alpha\"")
            || sub_out.contains("retry with path_prefix=\"beta\"")
            || sub_out.contains("retry with path_prefix=\"gamma\"")
            || sub_out.contains("retry with path_prefix=\"delta\""),
        "expected cwd-relative retry prefix without leading sub/: {sub_out}"
    );
    assert!(!sub_out.contains("path_prefix=\"sub/"), "{sub_out}");
}

#[test]
fn zero_hit_search_emits_bounded_uncertainty_only_when_diagnosable_and_never_leaks_denied_paths() {
    let files = [
        ("/w/src/a.rs", "pub fn alpha() {}\n"),
        ("/w/other/b.rs", "pub fn outside_target() {}\n"),
        ("/w/secret/c.rs", "pub fn vaultedneedle() {}\n"),
    ];
    let fs = MemFs::new(&files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    search
        .write()
        .expect("lock")
        .index_workspace(&fs, None)
        .expect("indexed");
    let cache = CodeSearchCache::default();
    let policy = ReadPolicy {
        read_denies: vec!["/w/secret".into()],
        ..Default::default()
    };

    // 1 & 2. Prefix narrowing emits a non-confirming broadening hint that is indistinguishable
    // between an allowed outside file, a policy-denied file, a backend-refused file, and an absent symbol.
    let fs_b = MemFs::new(&files).refusing("/w/other/b.rs");
    let ask_prefix = |q: &str| {
        run_code_search(
            &search,
            &cache,
            &CodeSearchArgs {
                query: q.into(),
                path_prefix: Some("src".into()),
                ..CodeSearchArgs::default()
            },
            &fs_b,
            "s",
            Some(&policy),
            Some("/w"),
        )
        .expect("answered")
        .text
    };
    let narrowed = ask_prefix("outside_target");
    let denied = ask_prefix("vaultedneedle");
    let absent = ask_prefix("totallyabsent");
    for out in [&narrowed, &denied, &absent] {
        assert!(out.starts_with("No indexed file matches"), "{out}");
        assert!(
            !out.contains("other/b.rs") && !out.contains("secret"),
            "{out}"
        );
    }
    let u_narrowed = narrowed
        .lines()
        .find(|l| l.starts_with("uncertainty: "))
        .expect("uncertainty line");
    let u_denied = denied
        .lines()
        .find(|l| l.starts_with("uncertainty: "))
        .expect("uncertainty line");
    let u_absent = absent
        .lines()
        .find(|l| l.starts_with("uncertainty: "))
        .expect("uncertainty line");
    assert!(
        u_narrowed.contains("path_prefix") && u_narrowed.chars().count() <= 140,
        "{u_narrowed}"
    );
    assert_eq!(u_narrowed, u_denied, "no policy existence oracle");
    assert_eq!(u_narrowed, u_absent, "no cross-backend existence oracle");

    // 3. Regex / literal code syntax -> suggests grep.
    let regex = search_for(&files, "xyz.*-> NotFound", None);
    let uline = regex
        .lines()
        .find(|l| l.starts_with("uncertainty: "))
        .expect("syntax uncertainty");
    assert!(
        uline.contains("grep") && uline.chars().count() <= 140,
        "{uline}"
    );

    // 4. Plain single unmatched word -> stays clean without uncertainty noise.
    let plain = search_for(&files, "frobnicate", None);
    assert_eq!(plain, "No indexed file matches \"frobnicate\".");
}

#[test]
fn gate_style_search_anchors_on_real_function_not_pub_mod_stub() {
    let mut gate = String::from(
        "use crate::permission::Action;\nuse crate::permission::Decision;\n\npub mod permission;\n\n",
    );
    for i in 0..20 {
        gate.push_str(&format!("// filler line {i}\n"));
    }
    gate.push_str("\n/// Decide whether the action is allowed.\npub fn decide(action: Action) -> Decision {\n    let _ = action;\n    Decision::Allow\n}\n");
    let files = [
        ("/w/src/gate.rs", gate.as_str()),
        (
            "/w/src/caller.rs",
            "pub fn run() -> bool {\n    crate::gate::decide(Action::Read) == Decision::Allow\n}\n",
        ),
    ];
    let text = search_for(&files, "permission.decide", None);
    assert!(
        text.contains("pub fn decide(action: Action) -> Decision"),
        "{text}"
    );
    assert!(
        !text.contains("pub mod permission;"),
        "the stub must not be the rendered body: {text}"
    );
    assert!(
        !text.contains("use crate::permission"),
        "the import block must not be the rendered body: {text}"
    );
    let callers = text
        .lines()
        .find(|line| line.starts_with("callers: "))
        .expect("a callers line");
    assert!(callers.contains("src/caller.rs"), "{text}");
}

fn big_python_function(name: &str, marker: &str) -> String {
    let mut src = format!("def {name}(items):\n    marker_{marker} = 1\n    total = len(items)\n");
    for i in 0..38 {
        src.push_str(&format!(
            "    total += len(items) + {i:02}  # padding to make the body several kilobytes long\n"
        ));
    }
    src.push_str("    return total\n");
    src
}

#[test]
fn ambiguous_cluster_enriches_top_three_hits_with_bodies_callers_and_verify_fairly() {
    let workspace = vec![
        ("/w/src/alpha.py".to_owned(), big_python_function("process_alpha", "alpha")),
        ("/w/src/beta.py".to_owned(), big_python_function("process_beta", "beta")),
        ("/w/src/gamma.py".to_owned(), big_python_function("process_gamma", "gamma")),
        (
            "/w/src/caller.py".to_owned(),
            "def drive():\n    process_alpha([])\n    process_beta([])\n    process_gamma([])\n".to_owned(),
        ),
        (
            "/w/tests/test_all.py".to_owned(),
            "def test_all():\n    process_alpha([])\n    process_beta([])\n    process_gamma([])\n".to_owned(),
        ),
        (
            "/w/junit.xml".to_owned(),
            "<testsuites><testsuite name=\"pytest\">\n<testcase classname=\"tests.test_all\" name=\"test_all\" file=\"tests/test_all.py\" time=\"0.1\"/>\n</testsuite></testsuites>".to_owned(),
        ),
        ("/w/.gitignore".to_owned(), "junit.xml\n".to_owned()),
    ];
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    search
        .index_workspace(&MemFs::from_owned(&workspace), None)
        .expect("indexed");
    let search = RwLock::new(search);
    let cache = CodeSearchCache::default();
    let reports = Mutex::new(TestReportCache::new());
    let fs = MemFs::from_owned(&workspace);
    let services = CodeSearchServices {
        test_reports: Some(&reports),
        ..CodeSearchServices::indexes(&search, &cache)
    };
    let args = CodeSearchArgs {
        query: "process".to_owned(),
        ..CodeSearchArgs::default()
    };
    let text = run_code_search_with(services, &args, &fs, "s", None, Some("/w"))
        .expect("answered")
        .text;
    assert!(text.len() <= SEARCH_MAX_BYTES, "{} bytes", text.len());
    assert!(text.contains("3 comparable defs:"), "{text}");
    for (path, name, marker) in [
        ("src/alpha.py", "process_alpha", "marker_alpha"),
        ("src/beta.py", "process_beta", "marker_beta"),
        ("src/gamma.py", "process_gamma", "marker_gamma"),
    ] {
        assert!(text.contains(path), "hit {path} must be shown: {text}");
        assert!(
            text.contains(&format!("def {name}")),
            "body of {name} must be shown: {text}"
        );
        assert!(
            text.contains(marker),
            "body of {name} must keep its start: {text}"
        );
    }
    assert_eq!(text.matches("callers: ").count(), 3, "{text}");
    assert_eq!(
        text.matches("verify commands, ").count(),
        1,
        "verify commands are emitted once: {text}"
    );
    assert!(text.contains("pytest tests/test_all.py"), "{text}");
    assert!(
        !text.contains("caller_check:"),
        "an ambiguous cluster emits no caller_check: {text}"
    );
}

#[test]
fn ambiguous_cluster_trims_large_trailers_and_keeps_header_range_in_sync() {
    let deep = "crates/very/deeply/nested/area/module/with/a/long/name/for/deep/paths/that/ensure/large/graph/trailers/across/callers/checks/and/callees/in/the/footer/with/more/segments/and/more/segments/again";
    let mut workspace = Vec::new();
    let (mut callers_src, mut callees_src, mut test_src) =
        (String::new(), String::new(), String::new());
    let mut junit = String::from("<testsuites><testsuite name=\"pytest\">\n");
    for (name, marker) in [("alpha", "alpha"), ("beta", "beta"), ("gamma", "gamma")] {
        let mut src = format!(
            "def process_{name}(items):\n    marker_{marker} = 1\n    total = len(items)\n"
        );
        for i in 0..6 {
            src.push_str(&format!("    callee_{name}_{i}(items)\n"));
            callees_src.push_str(&format!(
                "def callee_{name}_{i}(items):\n    return len(items)\n\n"
            ));
        }
        for i in 0..45 {
            src.push_str(&format!("    total += len(items) + {i:02}  # padding to make the body several kilobytes long\n"));
        }
        src.push_str("    return total\n");
        workspace.push((format!("/w/src/{name}.py"), src));
        for i in 0..6 {
            callers_src.push_str(&format!(
                "def call_{name}_{i}():\n    process_{name}([])\n\n"
            ));
        }
        for i in 0..4 {
            test_src.push_str(&format!(
                "def test_{name}_{i}():\n    process_{name}([])\n\n"
            ));
            junit.push_str(&format!("<testcase classname=\"tests.test_all\" name=\"test_{name}_{i}\" file=\"tests/{deep}/test_all.py\" time=\"0.1\"/>\n"));
        }
    }
    junit.push_str("</testsuite></testsuites>");
    workspace.push((format!("/w/{deep}/caller.py"), callers_src));
    workspace.push((format!("/w/{deep}/callees.py"), callees_src));
    workspace.push((format!("/w/tests/{deep}/test_all.py"), test_src));
    workspace.push(("/w/junit.xml".to_owned(), junit));
    workspace.push(("/w/.gitignore".to_owned(), "junit.xml\n".to_owned()));
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    search
        .index_workspace(&MemFs::from_owned(&workspace), None)
        .expect("indexed");
    let search = RwLock::new(search);
    let cache = CodeSearchCache::default();
    let reports = Mutex::new(TestReportCache::new());
    let fs = MemFs::from_owned(&workspace);
    let services = CodeSearchServices {
        test_reports: Some(&reports),
        ..CodeSearchServices::indexes(&search, &cache)
    };
    let args = CodeSearchArgs {
        query: "process".to_owned(),
        ..CodeSearchArgs::default()
    };
    let text = run_code_search_with(services, &args, &fs, "s", None, Some("/w"))
        .expect("answered")
        .text;
    assert!(text.len() <= SEARCH_MAX_BYTES, "{} bytes", text.len());
    assert!(text.contains("3 comparable defs:"), "{text}");
    for path in ["src/alpha.py", "src/beta.py", "src/gamma.py"] {
        assert!(text.contains(path), "hit {path} must be shown: {text}");
    }
    assert_eq!(
        text.matches("callers: ").count(),
        3,
        "every hit keeps its callers footer: {text}"
    );
    let mut headers: Vec<(String, usize, usize)> = Vec::new();
    let mut bodies: Vec<Vec<String>> = Vec::new();
    for line in text.lines() {
        if line.contains(" (score ") && !line.starts_with('L') {
            let parsed = line
                .split(" (score ")
                .next()
                .and_then(|h| h.rsplit_once(':'))
                .and_then(|(path, range)| {
                    let (s, e) = range.split_once('-')?;
                    Some((path, s.parse::<usize>().ok()?, e.parse::<usize>().ok()?))
                });
            if let Some((path, start, end)) = parsed {
                headers.push((path.to_owned(), start, end));
                bodies.push(Vec::new());
                continue;
            }
        }
        let Some(body) = bodies.last_mut() else {
            continue;
        };
        if line.starts_with("callers: ")
            || line.starts_with("tests: ")
            || line.starts_with("callees: ")
            || line.starts_with("caller_check: ")
            || line.starts_with("verify ")
            || line.starts_with("Showing ")
            || line.starts_with("dirs (")
            || line.starts_with("... +")
        {
            continue;
        }
        if !line.trim().is_empty() {
            body.push(line.to_owned());
        }
    }
    let main_hits = headers
        .iter()
        .filter(|(p, _, _)| ["src/alpha.py", "src/beta.py", "src/gamma.py"].contains(&p.as_str()))
        .count();
    assert_eq!(main_hits, 3, "three hit headers parsed:\n{text}");
    for ((path, start, end), body) in headers.iter().zip(&bodies) {
        let mut rendered_end = start.saturating_sub(1);
        for line in body {
            if let Some(n) = line
                .trim_start()
                .split_once(": ")
                .and_then(|(head, _)| head.strip_prefix('L').unwrap_or(head).parse::<usize>().ok())
            {
                rendered_end = n;
            } else if let Some(n) = line
                .trim_start()
                .strip_prefix("# ... ")
                .or_else(|| line.trim_start().strip_prefix("// ... "))
                .and_then(|r| r.split_whitespace().next())
                .and_then(|n| n.parse::<usize>().ok())
            {
                rendered_end += n;
            } else {
                rendered_end += 1;
            }
        }
        assert_eq!(
            *end, rendered_end,
            "header end must match the last rendered line ({path}:{start}-{end}):\n{text}"
        );
    }
    for line in text.lines().filter(|line| line.starts_with("callers: ")) {
        assert!(
            line.contains("caller.py"),
            "callers footer keeps its path: {line}"
        );
        assert!(
            line.len() > 500,
            "large callers footer was not dropped entirely: {line}"
        );
    }
}
