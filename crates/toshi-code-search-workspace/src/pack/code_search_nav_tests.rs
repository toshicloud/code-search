//! `code_search` over the router's services: the verify commands the reports on disk order for the tests an answer
//! names, read once per call and cached.

use std::sync::{Mutex, RwLock};

use crate::ReadPolicy;

use super::trace::Scope;
use super::{CodeSearchArgs, CodeSearchServices, run_code_search_with, stacktrace};
use crate::code_search::{CodeSearchCache, WorkspaceCodeSearch};
use crate::pack::fs::test_fs::MemFs;
use crate::test_reports::TestReportCache;

fn owned(files: &[(&str, &str)]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|(at, text)| ((*at).to_owned(), (*text).to_owned()))
        .collect()
}

/// A shared index of `files` below `/w`, walked with no policy.
fn indexed(files: &[(&str, &str)]) -> RwLock<WorkspaceCodeSearch> {
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    search
        .write()
        .expect("lock")
        .index_workspace(&MemFs::new(files), None)
        .expect("indexed");
    search
}

fn asked(query: &str, path_prefix: Option<&str>, mode: Option<&str>) -> CodeSearchArgs {
    CodeSearchArgs {
        query: query.to_owned(),
        path_prefix: path_prefix.map(str::to_owned),
        mode: mode.map(str::to_owned),
        ..CodeSearchArgs::default()
    }
}

fn answer(
    services: CodeSearchServices<'_>,
    fs: &MemFs,
    args: &CodeSearchArgs,
    policy: Option<&ReadPolicy>,
) -> String {
    run_code_search_with(services, args, fs, "s", policy, Some("/w"))
        .expect("answered")
        .text
}

fn line_of<'t>(text: &'t str, label: &str) -> &'t str {
    text.lines()
        .find(|line| line.starts_with(label))
        .unwrap_or_default()
}

// --- verify commands ---------------------------------------------------------------------------------------------

const JUNIT: &str = r#"<testsuites><testsuite name="pytest">
<testcase classname="tests.test_slow" name="test_slow" file="tests/test_slow.py" time="2.0"/>
<testcase classname="tests.test_fast" name="test_fast" file="tests/test_fast.py" time="0.1"/>
<testcase classname="tests.test_broken" name="test_broken" file="tests/test_broken.py" time="0.5"><failure/></testcase>
</testsuite></testsuites>"#;

fn billing(dir: &str) -> Vec<(String, String)> {
    let mut files = vec![(
        format!("/w/{dir}billing.py"),
        "def tally_invoice(items):\n    return len(items)\n".to_owned(),
    )];
    for name in ["slow", "fast", "broken"] {
        let text = format!(
            "from billing import tally_invoice\n\n\ndef test_{name}():\n    assert tally_invoice([]) == 0\n"
        );
        files.push((format!("/w/{dir}tests/test_{name}.py"), text));
    }
    files.push(("/w/junit.xml".to_owned(), JUNIT.to_owned()));
    // Unindexed, so only report discovery reads it.
    files.push(("/w/.gitignore".to_owned(), "junit.xml\n".to_owned()));
    files
}

fn borrowed(files: &[(String, String)]) -> Vec<(&str, &str)> {
    files
        .iter()
        .map(|(at, text)| (at.as_str(), text.as_str()))
        .collect()
}

/// The `verify commands` block of `text`: its header and each numbered command.
fn verify_block(text: &str) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(at) = lines
        .iter()
        .position(|line| line.starts_with("verify commands, "))
    else {
        return Vec::new();
    };
    lines[at..]
        .iter()
        .take_while(|line| line.starts_with("verify ") || line.contains(". pytest "))
        .copied()
        .collect()
}

#[test]
fn trace_and_tier_one_search_name_their_tests_verify_commands_failed_then_fastest_first_from_cached_reports()
 {
    let files = billing("");
    let files = borrowed(&files);
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let reports = Mutex::new(TestReportCache::new());
    let services = CodeSearchServices {
        test_reports: Some(&reports),
        ..CodeSearchServices::indexes(&search, &cache)
    };
    let fs = MemFs::new(&files);
    let expected = [
        "verify commands, ranked subset (not exhaustive): 3 of 3",
        "1. pytest tests/test_broken.py [failed 500ms]",
        "2. pytest tests/test_fast.py [passed 100ms]",
        "3. pytest tests/test_slow.py [passed 2s]",
    ];
    let traced = answer(
        services,
        &fs,
        &asked("tally_invoice", None, Some("trace")),
        None,
    );
    assert_eq!(verify_block(&traced), expected, "{traced}");
    let check = traced
        .lines()
        .position(|line| line.starts_with("caller_check: "))
        .expect("a caller check");
    let header = traced
        .lines()
        .position(|line| line.starts_with("verify commands, "))
        .expect("verify");
    assert!(
        check < header,
        "after the caller check, which stays whole: {traced}"
    );
    let searched = answer(services, &fs, &asked("tally_invoice", None, None), None);
    assert_eq!(verify_block(&searched), expected, "{searched}");
    assert_eq!(
        fs.count("read /w/junit.xml"),
        1,
        "an unchanged report is parsed once, then taken from the cache"
    );

    let quiet = owned(&files);
    let without = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&borrowed(&quiet)),
        &asked("tally_invoice", None, Some("trace")),
        None,
    );
    assert_eq!(
        verify_block(&without),
        [
            "verify commands, ranked subset (not exhaustive): 3 of 3",
            "1. pytest tests/test_broken.py [unknown]",
            "2. pytest tests/test_fast.py [unknown]",
            "3. pytest tests/test_slow.py [unknown]",
        ],
        "no report cache, no outcomes to rank by: {without}"
    );
}

#[test]
fn a_denied_report_or_manifest_ranks_and_names_nothing_as_if_it_were_absent() {
    let all = billing("");
    let policy = ReadPolicy {
        read_denies: vec!["/w/junit.xml".into()],
        ..Default::default()
    };
    let ask = |files: &[(String, String)], policy: Option<&ReadPolicy>| {
        let files = borrowed(files);
        let search = indexed(&files);
        let cache = CodeSearchCache::default();
        let reports = Mutex::new(TestReportCache::new());
        let services = CodeSearchServices {
            test_reports: Some(&reports),
            ..CodeSearchServices::indexes(&search, &cache)
        };
        let fs = MemFs::new(&files);
        // Warm the report cache as a session that may read the report would.
        let args = asked("tally_invoice", None, Some("trace"));
        answer(services, &fs, &args, None);
        run_code_search_with(services, &args, &fs, "s", policy, Some("/w")).expect("answered")
    };
    let absent: Vec<_> = all
        .iter()
        .filter(|(at, _)| at != "/w/junit.xml")
        .cloned()
        .collect();
    let denied = ask(&all, Some(&policy));
    assert_eq!(denied, ask(&absent, Some(&policy)));
    assert_eq!(verify_block(&denied.text).len(), 4, "{}", denied.text);

    // Read, it orders the commands and is named among what they were made from.
    let read = ask(&all, None);
    assert!(read.text.contains("[failed 500ms]"), "{}", read.text);
    let metadata: Vec<_> = read
        .blocks
        .iter()
        .flat_map(|block| &block.provenance.metadata)
        .collect();
    assert!(
        metadata.iter().any(|path| *path == "junit.xml"),
        "{metadata:?}"
    );
}

#[test]
fn a_walk_that_stopped_at_a_limit_leaves_the_caller_check_partial() {
    let files = [
        ("/w/a.rs", "pub fn capped_target() {}\n"),
        ("/w/z.rs", "pub fn calls() { capped_target() }\n"),
    ];
    let check = |max_files: usize| {
        let search = RwLock::new(
            WorkspaceCodeSearch::new("/w")
                .unwrap()
                .with_index_limits(max_files, 1 << 20),
        );
        search
            .write()
            .unwrap()
            .index_workspace(&MemFs::new(&files), None)
            .unwrap();
        let cache = CodeSearchCache::default();
        let text = answer(
            CodeSearchServices::indexes(&search, &cache),
            &MemFs::new(&files),
            &asked("capped_target", None, Some("trace")),
            None,
        );
        line_of(&text, "caller_check:").to_owned()
    };
    assert!(check(10).starts_with("caller_check: complete"));
    assert!(
        check(1).starts_with("caller_check: partial"),
        "{}",
        check(1)
    );
}
#[test]
fn a_prefix_narrowed_answer_names_its_tests_but_probes_no_report() {
    let files = billing("app/");
    let files = borrowed(&files);
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let reports = Mutex::new(TestReportCache::new());
    let services = CodeSearchServices {
        test_reports: Some(&reports),
        ..CodeSearchServices::indexes(&search, &cache)
    };
    let fs = MemFs::new(&files);
    let text = answer(
        services,
        &fs,
        &asked("tally_invoice", Some("app"), Some("trace")),
        None,
    );
    assert!(line_of(&text, "tests: ").contains("test_fast"), "{text}");
    assert!(verify_block(&text).is_empty(), "{text}");
    assert!(
        !fs.touched("junit.xml") && !fs.touched("target/nextest"),
        "no report is probed: {:?}",
        fs.calls()
    );
}

// --- stack traces and folded bodies ---------------------------------------------------------------------------

const LOADER: &str = "pub fn load(input: &str) -> usize {\n    let n = input.len();\n    n.checked_sub(1).expect(\"empty\")\n}\n";

fn crash_site() -> Vec<(&'static str, &'static str)> {
    vec![
        ("/w/src/loader.rs", LOADER),
        ("/w/src/main.rs", "fn main() {\n    load(\"x\");\n}\n"),
        (
            "/w/tests/loader_tests.rs",
            "#[test]\nfn loads() {\n    assert_eq!(load(\"ab\"), 1);\n}\n",
        ),
        (
            "/w/app/store.py",
            "def load(path):\n    data = path.strip()\n    raise RuntimeError(\"boom\")\n",
        ),
        (
            "/w/app/server.py",
            "def handler():\n    return load(\"x\")\n",
        ),
        (
            "/w/pkg/server.go",
            "package main\n\nfunc handle() {\n\tvar m map[string]int\n\tm[\"a\"] = 1\n}\n\nfunc main() {\n\thandle()\n}\n",
        ),
        (
            "/w/web/user.ts",
            "export function loadUser(id: string) {\n  const user = undefined as any;\n  return user.name;\n}\n",
        ),
        (
            "/w/web/main.ts",
            "function main() {\n  loadUser(\"x\");\n}\n",
        ),
        ("/w/vault/keys.rs", "fn vaulted() {}\n"),
        ("/w/other/far.rs", "fn far() {}\n"),
    ]
}

/// A Rust panic and backtrace through the toolchain, a registry crate, `/etc` and a denied folder.
const RUST_PANIC: &str = "thread 'main' panicked at src/loader.rs:3:22:\nempty input in /etc/passwd.rs\nstack backtrace:\n   0: rust_begin_unwind\n             at /rustc/abc/library/std/src/panicking.rs:665:5\n   1: core::option::expect_failed\n             at /opt/u/.cargo/registry/src/index/x-1.0/src/lib.rs:1:1\n   2: app::loader::load\n             at ./src/loader.rs:3:22\n   3: app::main\n             at /w/src/main.rs:2:5\n   4: secret\n             at /etc/passwd.rs:1:1\n   5: vaulted\n             at /w/vault/keys.rs:1:1\n";

#[test]
fn a_rust_panic_resolves_its_frames_to_symbols_and_drops_the_rest_by_reason_alone() {
    let files = crash_site();
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let fs = MemFs::new(&files);
    let policy = ReadPolicy {
        read_denies: vec!["/w/vault".into()],
        ..Default::default()
    };
    for mode in [None, Some("trace")] {
        let text = answer(
            CodeSearchServices::indexes(&search, &cache),
            &fs,
            &asked(RUST_PANIC, None, mode),
            Some(&policy),
        );
        let header = "stacktrace: 2 resolved frame(s), dropped: 2 vendor/stdlib, 2 outside scope\n";
        assert!(text.starts_with(header), "{text}");
        assert!(text.contains("message: empty input in <path>\n"), "{text}");
        assert!(
            text.contains("\n#1 src/loader.rs:3 [function load]\n"),
            "{text}"
        );
        assert!(
            text.contains("    n.checked_sub(1).expect(\"empty\")\n"),
            "{text}"
        );
        assert!(
            line_of(&text, "callers: ").contains("src/main.rs:2 main"),
            "{text}"
        );
        assert!(
            line_of(&text, "tests: ").contains("tests/loader_tests.rs:3 loads"),
            "{text}"
        );
        assert!(
            text.contains("\n#2 src/main.rs:2 [function main]\n"),
            "{text}"
        );
        for leaked in ["passwd", "/etc", "vault", "rustc", "registry", "panicking"] {
            assert!(!text.contains(leaked), "{leaked}: {text}");
        }
    }
}

#[test]
fn python_go_and_node_traces_resolve_their_in_repo_frames() {
    let files = crash_site();
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let fs = MemFs::new(&files);
    let python = "Traceback (most recent call last):\n  File \"/w/app/server.py\", line 2, in handler\n    return load(\"x\")\n  File \"/usr/lib/python3.12/json/decoder.py\", line 9, in decode\n  File \"app/store.py\", line 3, in load\nRuntimeError: boom\n";
    let go = "panic: assignment to entry in nil map\n\ngoroutine 1 [running]:\nmain.handle()\n\t/build/ci/pkg/server.go:5 +0x1d\nmain.main()\n    /build/ci/pkg/server.go:9 +0x10\nruntime.main()\n\t/opt/go/src/runtime/proc.go:250 +0x1\n";
    let node = "TypeError: Cannot read properties of undefined\n    at loadUser (/w/web/user.ts:3:15)\n    at async main (web/main.ts:2:3)\n    at /w/node_modules/x/index.js:1:1\n    at node:internal/process/task_queues:95:5\n";
    for (query, header, frame, context, caller) in [
        (
            python,
            "stacktrace: 2 resolved frame(s), dropped: 1 vendor/stdlib",
            "#2 app/store.py:3 [function load]",
            "    raise RuntimeError(\"boom\")",
            "app/server.py:2 handler",
        ),
        (
            go,
            "stacktrace: 2 resolved frame(s), dropped: 1 outside scope",
            "#1 pkg/server.go:5 [function handle]",
            "\tm[\"a\"] = 1",
            "pkg/server.go:9 main",
        ),
        (
            node,
            "stacktrace: 2 resolved frame(s), dropped: 2 vendor/stdlib",
            "#1 web/user.ts:3 [function loadUser]",
            "  return user.name;",
            "web/main.ts:2 main",
        ),
    ] {
        let text = answer(
            CodeSearchServices::indexes(&search, &cache),
            &fs,
            &asked(query, None, None),
            None,
        );
        assert!(text.starts_with(&format!("{header}\n")), "{text}");
        assert!(
            text.contains(&format!("\n{frame}\n")) && text.contains(context),
            "{text}"
        );
        assert!(line_of(&text, "callers: ").contains(caller), "{text}");
        for leaked in [
            "/usr/lib",
            "decoder",
            "/build/ci",
            "proc.go",
            "node_modules",
            "node:internal",
        ] {
            assert!(!text.contains(leaked), "{leaked}: {text}");
        }
    }
}

#[test]
fn a_byte_cap_that_drops_frames_is_counted_in_the_header() {
    let files = crash_site();
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let fs = MemFs::new(&files);
    let trace = "RuntimeError: boom\n    at load (src/loader.rs:3:5)\n    at main (src/main.rs:2:5)\n    at loadUser (web/user.ts:3:15)\n    at main (web/main.ts:2:3)\n";
    let ask = |max_bytes| {
        let mut args = asked(trace, None, None);
        args.max_bytes = max_bytes;
        answer(
            CodeSearchServices::indexes(&search, &cache),
            &fs,
            &args,
            None,
        )
    };
    let whole = ask(None);
    assert!(
        whole.starts_with("stacktrace: 4 resolved frame(s)\n"),
        "{whole}"
    );
    let mut counts = std::collections::BTreeSet::new();
    for cap in 200..=whole.len() {
        let text = ask(Some(cap));
        let shown = text
            .lines()
            .filter(|line| line.starts_with('#') && line.contains(':'))
            .count();
        let header = match 4 - shown {
            0 => "stacktrace: 4 resolved frame(s)\n".to_owned(),
            omitted => format!("stacktrace: {shown} resolved frame(s), {omitted} omitted\n"),
        };
        assert!(
            text.starts_with(&header) && text.len() <= cap,
            "{cap}: {text}"
        );
        counts.insert(shown);
    }
    assert!(counts.len() > 2, "{counts:?}");
}

#[test]
fn a_frame_outside_the_prefix_is_dropped_and_a_trace_with_none_in_scope_is_searched() {
    let files = crash_site();
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let fs = MemFs::new(&files);
    let services = CodeSearchServices::indexes(&search, &cache);
    let trace = "TypeError: x\n    at load (src/loader.rs:3:5)\n    at far (other/far.rs:1:1)\n";
    let text = answer(services, &fs, &asked(trace, Some("src"), None), None);
    assert!(
        text.starts_with("stacktrace: 1 resolved frame(s), dropped: 1 outside scope\n"),
        "{text}"
    );
    assert!(!text.contains("far"), "{text}");
    let unresolved = "at x (/elsewhere/a.rs:1:1)\nat y (/elsewhere/b.rs:2:2)\n";
    let text = answer(services, &fs, &asked(unresolved, None, None), None);
    assert!(!text.starts_with("stacktrace:"), "{text}");
    for query in ["load", "src/loader.rs:3", "at src/loader.rs:3"] {
        let text = answer(services, &fs, &asked(query, None, None), None);
        assert!(!text.starts_with("stacktrace:"), "{query}: {text}");
    }
}

#[test]
fn a_wide_short_function_keeps_its_crash_line_under_the_byte_cap_and_a_message_hides_mts_paths() {
    let pad = "x".repeat(150);
    let mut body = String::from("pub fn crashy(input: &str) -> usize {\n");
    for line in 2..=39 {
        let call = if line == 35 {
            "boom(input).unwrap(); // CRASH_LINE"
        } else {
            "step(input);"
        };
        body.push_str(&format!("    {call} // {line} {pad}\n"));
    }
    body.push_str("    0\n}\n");
    let files = [
        ("/w/src/crashy.rs", body.as_str()),
        ("/w/src/other.rs", "fn other() {}\n"),
    ];
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let trace = "TypeError: Cannot load private.mts\n    at crashy (src/crashy.rs:35:5)\n";
    let text = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&files),
        &asked(trace, Some("src"), None),
        None,
    );
    assert!(
        body.len() > super::TOP_HIT_BODY_BYTES && text.contains("CRASH_LINE"),
        "{text}"
    );
    assert!(
        text.len() < super::TOP_HIT_BODY_BYTES + 1024,
        "{} B: {text}",
        text.len()
    );
    assert!(
        text.contains("Cannot load <path>") && !text.contains("private.mts"),
        "{text}"
    );
}

#[test]
fn a_frame_whose_file_does_not_read_back_as_indexed_is_counted_never_shown() {
    let files = crash_site();
    let search = indexed(&files);
    let search = search.read().expect("lock");
    let mut now = files.clone();
    now.retain(|(at, _)| !matches!(*at, "/w/src/main.rs" | "/w/web/user.ts"));
    now.push(("/w/src/main.rs", "fn main() {\n    drifted();\n}\n"));
    let fs = MemFs::new(&now);
    let scope = Scope::new(None, &[], None, &fs);
    let trace = "TypeError: x\n    at load (src/loader.rs:3:5)\n    at main (src/main.rs:2:5)\n    at loadUser (web/user.ts:3:1)\n";
    let text = stacktrace::format_stacktrace(&search, trace, 10, "", &scope)
        .expect("one frame resolves")
        .0
        .text();
    assert!(
        text.starts_with("stacktrace: 1 resolved frame(s), dropped: 2 unreadable\n"),
        "{text}"
    );
    assert!(
        !text.contains("main.rs") && !text.contains("user.ts") && !text.contains("drifted"),
        "{text}"
    );
    let scope = Scope::new(None, &[], None, &fs);
    assert_eq!(
        stacktrace::format_stacktrace(
            &search,
            "at a (src/main.rs:2:1)\nat b (web/user.ts:3:1)",
            10,
            "",
            &scope
        ),
        None
    );
}

#[test]
fn a_long_function_hit_is_folded_around_its_matching_lines_not_cut() {
    let mut body =
        String::from("pub fn long_handler(input: &str) -> usize {\n    let mut total = 0;\n");
    for i in 0..90 {
        body.push_str(&format!("    total += input.len() * {i};\n"));
        if i == 45 {
            body.push_str("    audit(\"long_handler checkpoint\");\n");
        }
    }
    body.push_str("    total\n}\n");
    let files = [
        ("/w/src/long.rs", body.as_str()),
        ("/w/src/other.rs", "fn other() {}\n"),
    ];
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let text = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&files),
        &asked("long_handler", None, None),
        None,
    );
    assert!(
        text.contains("1: pub fn long_handler(input: &str) -> usize {\n"),
        "{text}"
    );
    assert!(
        text.contains("audit(\"long_handler checkpoint\");"),
        "{text}"
    );
    assert!(
        text.contains("// ... ") && text.contains(" lines"),
        "{text}"
    );
    assert!(
        text.contains("94:     total\n95: }"),
        "the closing lines are kept: {text}"
    );
    assert!(
        !text.contains("* 20;"),
        "lines far from any match fold: {text}"
    );
}

// --- depth-2 callers, file blast radius and removed-symbol audit ------------------------------------------------

const LEAF: &str = "pub fn leaf() -> u32 {\n    1\n}\n";
const MIDDLE: &str = "use crate::leaf::leaf;\n\npub fn middle() -> u32 {\n    leaf() + 1\n}\n";
const MAIN: &str = "use crate::middle::middle;\n\nfn main() {\n    let _ = middle();\n}\n";

fn chain() -> Vec<(&'static str, &'static str)> {
    vec![
        ("/w/src/leaf.rs", LEAF),
        ("/w/src/middle.rs", MIDDLE),
        ("/w/src/main.rs", MAIN),
    ]
}

#[test]
fn a_trace_names_depth_two_callers_through_the_immediate_callee_before_the_caller_check() {
    let files = chain();
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let trace = asked("leaf", None, Some("trace"));
    let text = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&files),
        &trace,
        None,
    );
    assert!(
        line_of(&text, "callers: ").contains("src/middle.rs:4 middle"),
        "{text}"
    );
    let deep = line_of(&text, "callers_d2 (static AST depth-2): ");
    assert_eq!(
        deep, "callers_d2 (static AST depth-2): src/main.rs:4 main (via middle)",
        "{text}"
    );
    assert!(deep.len() <= super::LINE_BYTES, "{deep}");
    let order: Vec<&str> = text
        .lines()
        .filter(|l| {
            l.starts_with("callers: ")
                || l.starts_with("callers_d2")
                || l.starts_with("caller_check: ")
        })
        .collect();
    assert_eq!(order.len(), 3, "the caller check is kept whole: {text}");
    assert!(
        order[1].starts_with("callers_d2") && order[2].starts_with("caller_check: "),
        "{text}"
    );

    // A depth-2 file the policy refuses, or that reads back other bytes, is never named.
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/main.rs".into()],
        ..Default::default()
    };
    let denied = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&files),
        &trace,
        Some(&policy),
    );
    assert!(
        !denied.contains("callers_d2") && !denied.contains("main.rs"),
        "{denied}"
    );
    let mut now = chain();
    now.retain(|(at, _)| *at != "/w/src/main.rs");
    now.push(("/w/src/main.rs", "fn main() {\n    other();\n}\n"));
    let drifted = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&now),
        &trace,
        None,
    );
    assert!(
        !drifted.contains("callers_d2") && !drifted.contains("src/main.rs"),
        "{drifted}"
    );
    assert!(
        line_of(&drifted, "caller_check: ").starts_with("caller_check: "),
        "{drifted}"
    );
}

#[test]
fn many_direct_tests_neither_consume_the_depth_two_cap_nor_expand_to_their_own_callers() {
    let mut checks = String::from("use crate::leaf::leaf;\n");
    for i in 0..15 {
        checks.push_str(&format!("#[test]\nfn check_{i}() {{ leaf(); }}\n"));
    }
    checks.push_str("fn nested_check() { check_0(); }\n");
    let mut files = chain();
    files.push(("/w/tests/checks.rs", &checks));
    let search = indexed(&files);
    let search = search.read().expect("lock");
    let leaf = search.find_defs("leaf", |_| true).remove(0);
    let report = search.transitive_callers(&leaf.path, &leaf.def, 2, 12, |_| true);
    assert_eq!(report.truncated, 4, "{report:?}");
    assert_eq!(
        report
            .callers
            .iter()
            .filter(|e| e.depth == 1 && e.is_test)
            .count(),
        11,
        "{report:?}"
    );
    let deep: Vec<_> = report
        .callers
        .iter()
        .filter(|e| e.depth == 2)
        .map(|e| e.path.as_str())
        .collect();
    assert_eq!(deep, ["src/main.rs"], "{report:?}");
}

#[test]
fn only_thin_wrappers_show_compact_production_depth_two_sites() {
    let mut files = chain();
    files.push((
        "/w/tests/wrapper.rs",
        "use crate::middle::middle;\n#[test]\nfn check() { middle(); }\n",
    ));
    let trace = |files: &[(&str, &str)]| {
        let search = indexed(files);
        let cache = CodeSearchCache::default();
        answer(
            CodeSearchServices::indexes(&search, &cache),
            &MemFs::new(files),
            &asked("leaf", None, Some("trace")),
            None,
        )
    };
    let thin = trace(&files);
    let deep = line_of(&thin, "callers_d2 (static AST depth-2): ");
    assert!(
        deep.contains("src/main.rs:4 main (via middle)") && deep.contains("tests/wrapper.rs:3"),
        "{thin}"
    );
    assert!(
        thin.contains("\n  src/main.rs:4 | let _ = middle(); // via middle\n"),
        "{thin}"
    );
    assert_eq!(thin.matches(" // via middle").count(), 1, "{thin}");

    files.push((
        "/w/src/other.rs",
        "use crate::leaf::leaf;\nfn one() { leaf(); }\nfn two() { leaf(); }\n",
    ));
    let wide = trace(&files);
    assert!(
        line_of(&wide, "callers_d2 (static AST depth-2): ")
            .contains("src/main.rs:4 main (via middle)"),
        "{wide}"
    );
    assert!(!wide.contains(" // via middle"), "{wide}");
}

#[test]
fn indexed_impl_files_are_distinct_and_only_admitted_confirmed_blocks_are_shown() {
    let files = [
        ("/w/src/widget.rs", "pub struct Widget;\n"),
        (
            "/w/src/a.rs",
            "impl Widget {\n    fn first() {}\n}\nimpl Widget {\n    fn second() {}\n}\n",
        ),
        ("/w/src/b.rs", "impl Widget {\n    fn hidden() {}\n}\n"),
        ("/w/src/c.rs", "impl Widget {\n    fn stale() {}\n}\n"),
    ];
    let search = indexed(&files);
    assert_eq!(
        search
            .read()
            .expect("lock")
            .impl_files_for("Widget", 2, |rel| rel != "src/b.rs"),
        ["src/a.rs", "src/c.rs"]
    );
    let mut now = files;
    now[3].1 = "impl Widget {}\n";
    let policy = ReadPolicy {
        read_denies: vec!["/w/src/b.rs".into()],
        ..Default::default()
    };
    let cache = CodeSearchCache::default();
    let text = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&now),
        &asked("Widget", None, Some("trace")),
        Some(&policy),
    );
    assert_eq!(
        line_of(&text, "impls: "),
        "impls: src/a.rs:1-3 (first), src/a.rs:4-6 (second)",
        "{text}"
    );
}

#[test]
fn a_file_path_trace_names_its_symbols_dependents_tests_and_verify_commands_within_the_scope() {
    let files = billing("");
    let files = borrowed(&files);
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let reports = Mutex::new(TestReportCache::new());
    let services = CodeSearchServices {
        test_reports: Some(&reports),
        ..CodeSearchServices::indexes(&search, &cache)
    };
    let fs = MemFs::new(&files);
    let text = answer(
        services,
        &fs,
        &asked("billing.py", None, Some("trace")),
        None,
    );
    assert_eq!(
        text.lines().next(),
        Some("billing.py [file blast radius: 1 symbols, 3 dependents]"),
        "{text}"
    );
    assert_eq!(
        line_of(&text, "symbols: "),
        "symbols: tally_invoice",
        "{text}"
    );
    let dependents = line_of(&text, "dependents: ");
    for name in [
        "tests/test_slow.py",
        "tests/test_fast.py",
        "tests/test_broken.py",
    ] {
        assert!(
            dependents.contains(name) && line_of(&text, "tests: ").contains(name),
            "{name}: {text}"
        );
    }
    assert!(dependents.contains("imports: tally_invoice"), "{text}");
    assert_eq!(
        verify_block(&text),
        [
            "verify commands, ranked subset (not exhaustive): 3 of 3",
            "1. pytest tests/test_broken.py [failed 500ms]",
            "2. pytest tests/test_fast.py [passed 100ms]",
            "3. pytest tests/test_slow.py [passed 2s]",
        ],
        "{text}"
    );
    for spelled in ["./billing.py", "/w/billing.py"] {
        let again = answer(services, &fs, &asked(spelled, None, Some("trace")), None);
        assert!(
            again.starts_with("billing.py [file blast radius: "),
            "{spelled}: {again}"
        );
    }

    // A policy-refused dependent is neither named nor counted; a prefix that excludes the file finds nothing.
    let policy = ReadPolicy {
        read_denies: vec!["/w/tests/test_slow.py".into()],
        ..Default::default()
    };
    let refused = answer(
        services,
        &fs,
        &asked("billing.py", None, Some("trace")),
        Some(&policy),
    );
    assert!(
        refused.contains("2 dependents]") && !refused.contains("test_slow"),
        "{refused}"
    );
    let narrowed = answer(
        services,
        &fs,
        &asked("billing.py", Some("tests"), Some("trace")),
        None,
    );
    assert!(
        !narrowed.contains("blast radius") && narrowed.starts_with("No indexed file matches"),
        "{narrowed}"
    );

    // A dependent that reads back other bytes is dropped from the list and the count.
    let mut now = owned(&files);
    for (at, text) in &mut now {
        if at == "/w/tests/test_fast.py" {
            *text = "def test_fast():\n    pass\n".to_owned();
        }
    }
    let drifted = answer(
        services,
        &MemFs::new(&borrowed(&now)),
        &asked("billing.py", None, Some("trace")),
        None,
    );
    assert!(
        drifted.contains("2 dependents]") && !drifted.contains("test_fast"),
        "{drifted}"
    );
    assert!(
        !verify_block(&drifted)
            .iter()
            .any(|line| line.contains("test_fast")),
        "{drifted}"
    );
}

const LEGACY: &str = "def legacy_fn():\n    return 1\n\n\ndef keep():\n    pass\n";
const APP: &str = "from legacy import legacy_fn\n\n\ndef run():\n    return legacy_fn()\n";
const APP_TESTS: &str =
    "from legacy import legacy_fn\n\n\ndef test_run():\n    assert legacy_fn() == 1\n";
const REMOVAL: &str = "--- a/legacy.py\n+++ b/legacy.py\n@@ -1,6 +1,2 @@\n-def legacy_fn():\n-    return 1\n-\n-\n def keep():\n     pass\n";

fn legacy() -> Vec<(&'static str, &'static str)> {
    vec![
        ("/w/legacy.py", LEGACY),
        ("/w/app.py", APP),
        ("/w/tests/test_app.py", APP_TESTS),
    ]
}

#[test]
fn a_unified_diff_trace_audits_the_removed_symbols_surviving_sites_within_the_scope_and_read_back()
{
    let files = legacy();
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let trace = asked(REMOVAL, None, Some("trace"));
    let fs = MemFs::new(&files);
    let text = answer(
        CodeSearchServices::indexes(&search, &cache),
        &fs,
        &trace,
        None,
    );
    assert_eq!(
        text.lines().next(),
        Some("removed_symbols: 1 removed (1 still referenced)"),
        "{text}"
    );
    let broken = line_of(&text, "  legacy.py:1 legacy_fn (4 refs): ");
    assert!(broken.contains("app.py:5 run [call]"), "{text}");
    assert!(
        broken.contains("tests/test_app.py:5 test_run [call test]"),
        "{text}"
    );
    assert!(
        !text.contains("cleanly removed") && !text.contains("keep"),
        "{text}"
    );
    assert!(
        fs.calls().iter().all(|call| !call.contains(".git")),
        "no git: {:?}",
        fs.calls()
    );

    // A surviving site the policy refuses, or that reads back other bytes, is neither named nor counted.
    let policy = ReadPolicy {
        read_denies: vec!["/w/tests".into()],
        ..Default::default()
    };
    let refused = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&files),
        &trace,
        Some(&policy),
    );
    assert!(
        refused.contains("legacy_fn (2 refs)") && !refused.contains("test_app"),
        "{refused}"
    );
    let mut now = legacy();
    now.retain(|(at, _)| *at != "/w/app.py");
    now.push(("/w/app.py", "def run():\n    return 2\n"));
    let drifted = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&now),
        &trace,
        None,
    );
    assert!(
        drifted.contains("legacy_fn (2 refs)")
            && !drifted.contains(" app.py:")
            && drifted.contains("tests/test_app.py:5"),
        "{drifted}"
    );

    // A diff of a file outside the prefix audits nothing.
    let outside = answer(
        CodeSearchServices::indexes(&search, &cache),
        &fs,
        &asked(REMOVAL, Some("tests"), Some("trace")),
        None,
    );
    assert!(outside.starts_with("No indexed file matches"), "{outside}");
}

#[test]
fn a_depth_two_caller_is_dropped_where_the_callee_it_was_reached_through_reads_back_other_bytes() {
    let files = chain();
    let search = indexed(&files);
    let cache = CodeSearchCache::default();
    let trace = asked("leaf", None, Some("trace"));
    let now = [
        ("/w/src/leaf.rs", LEAF),
        ("/w/src/main.rs", MAIN),
        (
            "/w/src/middle.rs",
            "pub fn middle() -> u32 {\n    leaf() + 2\n}\n",
        ),
    ];
    let text = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&now),
        &trace,
        None,
    );
    assert!(
        !text.contains("callers_d2")
            && !text.contains("(via middle)")
            && !text.contains("src/main.rs"),
        "{text}"
    );
}

#[test]
fn a_file_blast_radius_counts_only_the_dependents_that_read_back_even_past_the_listing_cap() {
    let mut files = vec![(
        "/w/lib.py".to_owned(),
        "def util():\n    return 1\n".to_owned(),
    )];
    let user = |k: usize| format!("from lib import util\n\n\ndef f{k}():\n    return util()\n");
    files.extend((0..20).map(|k| (format!("/w/d{k:02}.py"), user(k))));
    let search = indexed(&borrowed(&files));
    let cache = CodeSearchCache::default();
    let trace = asked("lib.py", None, Some("trace"));
    let whole = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&borrowed(&files)),
        &trace,
        None,
    );
    assert!(
        whole.starts_with("lib.py [file blast radius: 1 symbols, 20 dependents]"),
        "{whole}"
    );
    let mut now = files.clone();
    for (_, text) in now
        .iter_mut()
        .filter(|(at, _)| at.starts_with("/w/d") && at.as_str() >= "/w/d05")
    {
        *text = "x = 1\n".to_owned();
    }
    let drifted = answer(
        CodeSearchServices::indexes(&search, &cache),
        &MemFs::new(&borrowed(&now)),
        &trace,
        None,
    );
    assert!(
        drifted.starts_with("lib.py [file blast radius: 1 symbols, 5 dependents]"),
        "{drifted}"
    );
    assert!(
        !line_of(&drifted, "dependents: ").contains("more"),
        "{drifted}"
    );
}

/// `app.py` calls `legacy_fn` at line 5, far above an unrelated `tail` edit: the files before or after the diff.
fn far_workspace(after: bool) -> (Vec<(String, String)>, String) {
    let mut app =
        String::from("from legacy import legacy_fn\n\n\ndef run():\n    return legacy_fn()\n");
    for k in 0..10 {
        app.push_str(&format!("\n\ndef pad{k}():\n    return {k}\n"));
    }
    let tail = app.lines().count() + 3;
    app.push_str(&format!(
        "\n\ndef tail():\n    return {}\n",
        u8::from(after)
    ));
    let legacy = if after {
        "def keep():\n    pass\n"
    } else {
        LEGACY
    };
    let hunk = format!(
        "--- a/app.py\n+++ b/app.py\n@@ -{tail},2 +{tail},2 @@\n def tail():\n-    return 0\n+    return 1\n"
    );
    let files = vec![
        ("/w/legacy.py".to_owned(), legacy.to_owned()),
        ("/w/app.py".to_owned(), app),
    ];
    (files, format!("{REMOVAL}{hunk}"))
}

#[test]
fn an_unrelated_hunk_in_a_caller_keeps_the_whole_file_so_its_surviving_call_is_still_reported() {
    let cache = CodeSearchCache::default();
    for after in [false, true] {
        let (files, diff) = far_workspace(after);
        let search = indexed(&borrowed(&files));
        let fs = MemFs::new(&borrowed(&files));
        let text = answer(
            CodeSearchServices::indexes(&search, &cache),
            &fs,
            &asked(&diff, None, Some("trace")),
            None,
        );
        assert_eq!(
            text.lines().next(),
            Some("removed_symbols: 1 removed (1 still referenced)"),
            "{after}: {text}"
        );
        assert!(
            line_of(&text, "  legacy.py:1 legacy_fn (2 refs): ").contains("app.py:5 run [call]"),
            "{after}: {text}"
        );
    }
}

#[test]
fn a_removal_diff_of_a_file_the_backend_refuses_to_read_back_is_rejected() {
    let files = legacy();
    let (search, cache) = (indexed(&files), CodeSearchCache::default());
    let (trace, services) = (
        asked(REMOVAL, None, Some("trace")),
        CodeSearchServices::indexes(&search, &cache),
    );
    let text = answer(
        services,
        &MemFs::new(&files).refusing("/w/legacy.py"),
        &trace,
        None,
    );
    assert!(
        !text.contains("removed_symbols") && !text.contains("legacy_fn ("),
        "{text}"
    );
    // A `+++ /dev/null` header for a file the backend refuses is rejected; one it reports missing is still audited.
    let ask = asked(
        "--- a/legacy.py\n+++ /dev/null\n@@ -1,6 +0,0 @@\n-def legacy_fn():\n-    return 1\n-\n-\n-def keep():\n-    pass\n",
        None,
        Some("trace"),
    );
    let refused = answer(
        services,
        &MemFs::new(&files).refusing("/w/legacy.py"),
        &ask,
        None,
    );
    assert!(!refused.contains("removed_symbols"), "{refused}");
    let gone = [("/w/app.py", APP), ("/w/tests/test_app.py", APP_TESTS)];
    let missing = answer(
        CodeSearchServices::indexes(&indexed(&gone), &cache),
        &MemFs::new(&gone),
        &ask,
        None,
    );
    assert!(missing.contains("legacy_fn (4 refs)"), "{missing}");
}
