//! The tests an answer finds for a definition through its callers or beside its file, and the commands that run them with
//! no test report to go by.

use std::sync::RwLock;

use super::{CodeSearchArgs, run_code_search, run_code_search_with};
use super::{CodeSearchServices, WorkspaceCodeSearch as Index};
use crate::ReadPolicy;
use crate::code_search::{CodeSearchCache, WorkspaceCodeSearch};
use crate::git_history::InMemoryGitHistory;
use crate::pack::Done;
use crate::pack::fs::test_fs::MemFs;
use std::sync::Arc;

fn files(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(at, text)| (format!("/w/{at}"), (*text).to_owned()))
        .collect()
}

/// `args` answered over `files` walked and read under `policy`, with no test reports kept.
fn ask(files: &[(String, String)], args: &CodeSearchArgs, policy: Option<&ReadPolicy>) -> Done {
    let fs = MemFs::from_owned(files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    run_code_search(
        &search,
        &CodeSearchCache::default(),
        args,
        &fs,
        "s",
        policy,
        Some("/w"),
    )
    .expect("answered")
}

/// `args` answered over `files` with `diff` as the working tree's changes.
fn ask_diff(files: &[(String, String)], diff: &str, max_bytes: Option<usize>) -> Done {
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_working_diff("/w", diff);
    let search = RwLock::new(Index::new("/w").expect("a root").with_git_history(history));
    let args = CodeSearchArgs {
        diff: Some("working".to_owned()),
        max_bytes,
        ..CodeSearchArgs::default()
    };
    run_code_search(
        &search,
        &CodeSearchCache::default(),
        &args,
        &MemFs::from_owned(files),
        "s",
        None,
        Some("/w"),
    )
    .expect("answered")
}

fn line_of<'t>(text: &'t str, label: &str) -> &'t str {
    text.lines()
        .find(|line| line.starts_with(label))
        .unwrap_or_default()
}

fn denying(path: &str) -> ReadPolicy {
    ReadPolicy {
        read_denies: vec![format!("/w/{path}")],
        ..Default::default()
    }
}

/// Every file `done`'s blocks say they name or were made from.
fn named(done: &Done) -> Vec<&str> {
    let mut paths: Vec<&str> = done
        .blocks
        .iter()
        .flat_map(|block| block.provenance.paths())
        .collect();
    paths.sort_unstable();
    paths.dedup();
    paths
}

fn traced(query: &str) -> CodeSearchArgs {
    CodeSearchArgs {
        query: query.to_owned(),
        mode: Some("trace".to_owned()),
        ..CodeSearchArgs::default()
    }
}

/// `leaf_step`, called by `mid_step`, by `top_step`, by a test in a file of its own.
fn chain() -> Vec<(String, String)> {
    files(&[
        ("app/core.py", "def leaf_step():\n    return 1\n"),
        (
            "app/mid.py",
            "from app.core import leaf_step\n\n\ndef mid_step():\n    return leaf_step()\n",
        ),
        (
            "app/top.py",
            "from app.mid import mid_step\n\n\ndef top_step():\n    return mid_step()\n",
        ),
        (
            "tests/test_far.py",
            "from app.top import top_step\n\n\ndef test_far():\n    assert top_step() == 1\n",
        ),
        (
            "tests/test_near.py",
            "from app.mid import mid_step\n\n\ndef test_near():\n    assert mid_step() == 1\n",
        ),
    ])
}

#[test]
fn a_trace_finds_tests_three_calls_away_with_no_report_to_read() {
    let done = ask(&chain(), &traced("leaf_step"), None);
    let text = &done.text;
    assert_eq!(
        line_of(text, "indirect tests: "),
        "indirect tests: tests/test_near.py:5 test_near (2 calls away, via mid_step), \
         tests/test_far.py:5 test_far (3 calls away, via mid_step <- top_step)",
        "{text}"
    );
    // Nothing ranks them but how far they are.
    assert!(
        text.contains("1. pytest tests/test_near.py [unknown]"),
        "{text}"
    );
    assert!(
        text.contains("2. pytest tests/test_far.py [unknown]"),
        "{text}"
    );
    assert!(
        line_of(text, "tests: ").is_empty(),
        "none is direct: {text}"
    );

    // The whole way to each test is in one block's provenance with it.
    let block = done
        .blocks
        .iter()
        .find(|block| block.text.contains("indirect tests: "))
        .expect("the block naming them");
    for path in [
        "app/mid.py",
        "app/top.py",
        "tests/test_near.py",
        "tests/test_far.py",
    ] {
        assert!(
            block.provenance.paths().any(|p| p == path),
            "{path}: {block:?}"
        );
    }

    // The nearest by calls comes first even where another's name sorts before it.
    let one = ask(&chain(), &traced("mid_step"), None).text;
    assert!(line_of(&one, "tests: ").contains("test_near"), "{one}");
    assert!(
        one.contains("1. pytest tests/test_near.py") && one.contains("2. pytest tests/test_far.py"),
        "{one}"
    );
}

#[test]
fn a_denied_way_or_test_takes_the_tests_past_it_along_untold() {
    for hidden in [
        "app/mid.py",
        "app/top.py",
        "tests/test_near.py",
        "tests/test_far.py",
    ] {
        let all = chain();
        let absent: Vec<_> = all
            .iter()
            .filter(|(at, _)| *at != format!("/w/{hidden}"))
            .cloned()
            .collect();
        let policy = denying(hidden);
        let denied = ask(&all, &traced("leaf_step"), Some(&policy));
        assert_eq!(
            denied,
            ask(&absent, &traced("leaf_step"), Some(&policy)),
            "{hidden}"
        );
        assert!(!denied.text.contains(hidden), "{}", denied.text);
    }
}

#[test]
fn a_way_that_no_longer_reads_back_is_not_named() {
    let all = chain();
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    search
        .write()
        .expect("lock")
        .index_workspace(&MemFs::from_owned(&all), None)
        .expect("indexed");
    let fs = MemFs::from_owned(&all).refusing_paths(&["/w/app/top.py"]);
    let cache = CodeSearchCache::default();
    let services = CodeSearchServices::indexes(&search, &cache);
    let text = run_code_search_with(services, &traced("leaf_step"), &fs, "s", None, Some("/w"))
        .expect("answered")
        .text;
    assert!(
        line_of(&text, "indirect tests: ").contains("test_near"),
        "{text}"
    );
    assert!(
        !text.contains("test_far") && !text.contains("top_step"),
        "{text}"
    );
}

#[test]
fn a_hub_on_the_way_is_named_and_not_followed() {
    let mut all = chain();
    all.retain(|(at, _)| at != "/w/tests/test_near.py");
    all.extend((0..21).map(|i| {
        let text =
            format!("from app.mid import mid_step\n\n\ndef user_{i}():\n    return mid_step()\n");
        (format!("/w/app/user_{i:02}.py"), text)
    }));
    let done = ask(&all, &traced("leaf_step"), None);
    assert_eq!(
        line_of(&done.text, "  not followed past widely called: "),
        "  not followed past widely called: mid_step (app/mid.py)",
        "{}",
        done.text
    );
    assert!(!done.text.contains("test_far"), "{}", done.text);
    // Every file that proves it a hub is named with it.
    let callers = named(&done)
        .into_iter()
        .filter(|path| path.starts_with("app/user_") || *path == "app/top.py")
        .count();
    assert!(callers >= 21, "{callers}: {:?}", named(&done));
}

#[test]
fn a_hub_further_off_names_the_way_to_it_and_no_count_of_others() {
    let mut all = chain();
    all.truncate(2);
    for hub in ["hub_a", "hub_b"] {
        all.push((
            format!("/w/app/{hub}.py"),
            format!("from app.mid import mid_step\n\n\ndef {hub}():\n    return mid_step()\n"),
        ));
        all.extend((0..21).map(|i| {
            let text = format!(
                "from app.{hub} import {hub}\n\n\ndef {hub}_user_{i}():\n    return {hub}()\n"
            );
            (format!("/w/app/{hub}_user_{i:02}.py"), text)
        }));
    }
    let diff = "--- a/app/core.py\n+++ b/app/core.py\n@@ -1,2 +1,2 @@\n def leaf_step():\n-    return 0\n+    return 1\n";
    let done = ask_diff(&all, diff, None);
    assert_eq!(
        line_of(&done.text, "  not followed past widely called: "),
        "  not followed past widely called: hub_a (app/hub_a.py)",
        "{}",
        done.text
    );
    assert!(named(&done).contains(&"app/mid.py"));
    assert!(!named(&done).contains(&"app/hub_b.py"));

    // The line itself names all of them, whatever the lines beside it do.
    let fs = MemFs::from_owned(&all);
    let mut search = WorkspaceCodeSearch::new("/w").expect("a root");
    search.index_workspace(&fs, None).expect("indexed");
    let scope = super::trace::Scope::new(None, &[], None, &fs);
    let [_, _, (line, provenance)] =
        super::trace::impact::verify_file(&search, "app/core.py", &[], None, "", &scope);
    assert!(line.contains("hub_a (app/hub_a.py)"), "{line}");
    for path in ["app/mid.py", "app/hub_a.py", "app/hub_a_user_00.py"] {
        assert!(provenance.via.contains(path), "{path}: {provenance:?}");
    }
    assert_eq!(provenance.via.len(), 23, "with every caller that proves it");
}

#[test]
fn a_caller_that_no_longer_reads_back_makes_no_hub() {
    let mut all = chain();
    all.retain(|(at, _)| at != "/w/tests/test_near.py");
    let user =
        |i| format!("from app.mid import mid_step\n\n\ndef user_{i}():\n    return mid_step()\n");
    // With `top_step`, twenty callers that read back.
    all.extend((0..19).map(|i| (format!("/w/app/user_{i:02}.py"), user(i))));
    let absent = ask(&all, &traced("leaf_step"), None);
    let refused = "/w/app/another_user.py";
    all.push((refused.to_owned(), user(99)));
    let mut index = WorkspaceCodeSearch::new("/w").expect("a root");
    index
        .index_workspace(&MemFs::from_owned(&all), None)
        .expect("indexed");
    let fs = MemFs::from_owned(&all).refusing_paths(&[refused]);
    let (search, cache) = (RwLock::new(index), CodeSearchCache::default());
    let services = CodeSearchServices::indexes(&search, &cache);
    let done = run_code_search_with(services, &traced("leaf_step"), &fs, "s", None, Some("/w"))
        .expect("answered");
    assert!(!done.text.contains("not followed past"), "{}", done.text);
    let line = line_of(&done.text, "indirect tests: ");
    assert!(line.contains("test_far"), "{}", done.text);
    assert_eq!(line, line_of(&absent.text, "indirect tests: "));
    assert!(!named(&done).contains(&"app/another_user.py"));
}

#[test]
fn a_verify_command_names_the_callers_that_led_to_its_test_even_shown_alone() {
    let diff = "--- a/app/core.py\n+++ b/app/core.py\n@@ -1,2 +1,2 @@\n def leaf_step():\n-    return 0\n+    return 1\n";
    let whole = ask_diff(&chain(), diff, None).text.len();
    let mut alone = 0;
    for cap in 256..whole {
        let done = ask_diff(&chain(), diff, Some(cap));
        if done.text.contains("pytest tests/test_far.py") && !done.text.contains("indirect tests: ")
        {
            alone += 1;
            assert!(
                named(&done).contains(&"app/top.py"),
                "{cap}: {:?}",
                named(&done)
            );
        }
    }
    assert!(
        alone > 0,
        "some cap has room for the commands and not for the way there"
    );
}

#[test]
fn what_verifies_one_changed_file_never_costs_another_its_place_under_the_callers_cap() {
    let mut all = Vec::new();
    let mut diff = String::new();
    for f in 0..2 {
        all.push((
            format!("/w/app/part{f}.py"),
            format!("def part_{f}():\n    return 1\n"),
        ));
        diff.push_str(&format!(
            "--- a/app/part{f}.py\n+++ b/app/part{f}.py\n@@ -1,2 +1,2 @@\n def part_{f}():\n-    return 0\n+    return 1\n"
        ));
        for u in 0..4 {
            all.push((
                format!("/w/app/user{f}_{u}.py"),
                format!("from app.part{f} import part_{f}\n\n\ndef user_{f}_{u}():\n    return part_{f}()\n"),
            ));
        }
    }
    let bare = ask_diff(&all, &diff, None).text;
    for f in 0..2 {
        all.push((
            format!("/w/tests/test_far{f}.py"),
            format!("from app.user{f}_0 import user_{f}_0\n\n\ndef test_far_{f}():\n    assert user_{f}_0()\n"),
        ));
    }
    let whole = ask_diff(&all, &diff, None).text;
    assert!(
        whole.contains("test_far0.py") && whole.len() > bare.len() + 100,
        "{whole}"
    );
    let both =
        |text: &str| (0..2).all(|f| text.contains(&format!("app/part{f}.py [file blast radius")));
    assert!(both(&bare) && !bare.contains("pytest"), "{bare}");
    // Just room for both files is room for nothing else.
    assert_eq!(ask_diff(&all, &diff, Some(bare.len())).text, bare);
    for cap in bare.len()..=whole.len() {
        let text = ask_diff(&all, &diff, Some(cap)).text;
        assert!(both(&text) && text.len() <= cap, "{cap}: {text}");
    }
    for cap in 256..bare.len() {
        let text = ask_diff(&all, &diff, Some(cap)).text;
        assert!(
            text.len() <= cap && text.contains("app/part0.py"),
            "{cap}: {text}"
        );
        assert!(
            text.ends_with(&format!("\n... (capped at {cap} bytes)")),
            "{cap}: {text}"
        );
        assert!(!text.contains("truncated at"), "told of once: {text}");
    }
}

#[test]
fn a_test_named_for_the_file_is_offered_only_where_calls_find_few() {
    let unit = "def test_unrelated():\n    assert True\n";
    let mut all = chain();
    all.push(("/w/tests/test_core.py".to_owned(), unit.to_owned()));
    let text = ask(&all, &traced("leaf_step"), None).text;
    assert_eq!(
        line_of(&text, "nearby tests "),
        "nearby tests (by file name alone): tests/test_core.py",
        "{text}"
    );
    assert!(
        text.contains("3. pytest tests/test_core.py [unknown]"),
        "the least sure is last: {text}"
    );
    all.push((
        "/w/tests/test_direct.py".to_owned(),
        "from app.core import leaf_step\n\n\ndef test_direct():\n    assert leaf_step()\n"
            .to_owned(),
    ));
    let text = ask(&all, &traced("leaf_step"), None).text;
    assert!(
        !text.contains("nearby tests"),
        "three are reached by calls: {text}"
    );
}

#[test]
fn a_narrowed_scope_names_the_tests_in_it_and_reads_no_manifest_outside() {
    let mut all: Vec<_> = chain()
        .into_iter()
        .map(|(at, text)| (at.replacen("/w/", "/w/py/", 1), text))
        .collect();
    all.push(("/w/package.json".to_owned(), "{}".to_owned()));
    let args = CodeSearchArgs {
        path_prefix: Some("py".to_owned()),
        ..traced("leaf_step")
    };
    let text = ask(&all, &args, None).text;
    assert!(
        line_of(&text, "indirect tests: ").contains("test_near"),
        "{text}"
    );
    assert!(!text.contains("verify commands"), "{text}");
}

#[test]
fn what_verifies_a_changed_file_never_costs_another_its_place() {
    // Each file's own dependents and tests leave the answer little room to name more files.
    let mut all = Vec::new();
    let mut diff = String::new();
    for f in 0..4 {
        all.push((
            format!("/w/app/part{f}.py"),
            format!("def part_{f}():\n    return 1\n"),
        ));
        diff.push_str(&format!(
            "--- a/app/part{f}.py\n+++ b/app/part{f}.py\n@@ -1,2 +1,2 @@\n def part_{f}():\n-    return 0\n+    return 1\n"
        ));
        for u in 0..14 {
            let call = |name: &str| {
                format!(
                    "from app.part{f} import part_{f}\n\n\ndef {name}():\n    return part_{f}()\n"
                )
            };
            all.push((
                format!("/w/app/user{f}_{u:02}.py"),
                call(&format!("user_{f}_{u}")),
            ));
        }
        let far = format!(
            "from app.user{f}_00 import user_{f}_0\n\n\ndef test_far_{f}():\n    assert user_{f}_0()\n"
        );
        all.push((format!("/w/tests/test_far{f}.py"), far));
    }
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_working_diff("/w", diff);
    let search = RwLock::new(Index::new("/w").expect("a root").with_git_history(history));
    let args = CodeSearchArgs {
        diff: Some("working".to_owned()),
        ..CodeSearchArgs::default()
    };
    let fs = MemFs::from_owned(&all);
    let done = run_code_search(
        &search,
        &CodeSearchCache::default(),
        &args,
        &fs,
        "s",
        None,
        Some("/w"),
    )
    .expect("answered");
    assert!(!done.text.contains("omitted"), "{}", done.text);
    for f in 0..4 {
        assert!(
            done.text
                .contains(&format!("app/part{f}.py [file blast radius")),
            "{}",
            done.text
        );
    }
    assert!(
        done.text.contains("test_far_0"),
        "and what room is left is used: {}",
        done.text
    );
    assert!(named(&done).len() <= 64);
}

#[test]
fn a_diff_follows_the_callers_of_what_it_changes_alone() {
    let core = "def leaf_step():\n    return 1\n\n\ndef idle_step():\n    return 2\n";
    let mut all = chain();
    all[0].1 = core.to_owned();
    all.push((
        "/w/app/idle.py".to_owned(),
        "from app.core import idle_step\n\n\ndef idle_user():\n    return idle_step()\n".to_owned(),
    ));
    all.push((
        "/w/tests/test_idle.py".to_owned(),
        "from app.idle import idle_user\n\n\ndef test_idle():\n    assert idle_user()\n".to_owned(),
    ));
    let answer = |diff: &str| {
        let history = Arc::new(InMemoryGitHistory::new());
        history.set_working_diff("/w", diff);
        let fs = MemFs::from_owned(&all);
        let search = RwLock::new(Index::new("/w").expect("a root").with_git_history(history));
        let args = CodeSearchArgs {
            diff: Some("working".to_owned()),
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
    };
    let header = "--- a/app/core.py\n+++ b/app/core.py\n";
    let done = answer(&format!(
        "{header}@@ -1,2 +1,2 @@\n def leaf_step():\n-    return 0\n+    return 1\n"
    ));
    let line = line_of(&done.text, "indirect tests: ");
    assert!(
        line.contains("test_near") && line.contains("test_far"),
        "{}",
        done.text
    );
    assert!(
        !line.contains("test_idle"),
        "what it leaves alone is not verified: {}",
        done.text
    );
    assert!(
        done.text.contains("pytest tests/test_near.py [unknown]"),
        "{}",
        done.text
    );
    assert!(named(&done).contains(&"app/top.py"), "{:?}", named(&done));

    // The other function alone, by its own lines.
    let done = answer(&format!(
        "{header}@@ -5,2 +5,2 @@\n def idle_step():\n-    return 0\n+    return 2\n"
    ));
    let line = line_of(&done.text, "indirect tests: ");
    assert!(
        line.contains("test_idle") && !line.contains("test_near"),
        "{}",
        done.text
    );
}

#[test]
fn verified_clean_generation_skips_verify_digests_only_at_matching_generation() {
    use crate::FsError;
    use crate::pack::code_search::Scope;
    use crate::pack::fs::{Contents, DigestStatus, Fs, Stat};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DigestSpyFs {
        inner: MemFs,
        calls: AtomicUsize,
    }
    impl Fs for DigestSpyFs {
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            self.inner.stat(path)
        }
        fn read(&self, path: &str) -> Result<Contents, FsError> {
            self.inner.read(path)
        }
        fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
            self.inner.read_batch(paths)
        }
        fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
            self.inner.list(path)
        }
        fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
            self.calls.fetch_add(checks.len(), Ordering::Relaxed);
            self.inner.verify_digests(checks)
        }
        fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(path, bytes, if_digest)
        }
        fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(path, if_digest)
        }
    }

    let files = [
        ("/w/app/core.py", "def target():\n    return 1\n"),
        (
            "/w/app/caller.py",
            "from app.core import target\n\ndef run():\n    return target()\n",
        ),
    ];
    let mut index = WorkspaceCodeSearch::new("/w").unwrap();
    index.index_workspace(&MemFs::new(&files), None).unwrap();
    let verified_gen = index.generation();

    // Matching generation skips verify_digests while still marking indexed files verified.
    let spy_clean = DigestSpyFs {
        inner: MemFs::new(&files),
        calls: AtomicUsize::new(0),
    };
    let clean_scope = Scope::new(None, &[], None, &spy_clean)
        .with_verified_clean_generation(Some(verified_gen));
    clean_scope.confirm(&index, ["app/core.py", "app/caller.py", "app/missing.py"]);
    assert_eq!(spy_clean.calls.load(Ordering::Relaxed), 0);
    assert!(clean_scope.read_back_ok("app/core.py"));
    assert!(clean_scope.read_back_ok("app/caller.py"));
    assert!(!clean_scope.read_back_ok("app/missing.py"));

    // Mismatched generation falls back to verify_digests.
    let spy_stale = DigestSpyFs {
        inner: MemFs::new(&files),
        calls: AtomicUsize::new(0),
    };
    let stale_scope = Scope::new(None, &[], None, &spy_stale)
        .with_verified_clean_generation(Some(verified_gen.wrapping_add(1)));
    stale_scope.confirm(&index, ["app/core.py", "app/caller.py"]);
    assert_eq!(spy_stale.calls.load(Ordering::Relaxed), 2);
}

#[test]
fn verify_manifest_cache_reuses_same_generation_and_invalidates_on_change() {
    use crate::test_reports::{
        Ecosystem, TestReportIndex, VerifyTarget, build_verify_commands_cached,
        clear_verify_manifest_cache,
    };

    clear_verify_manifest_cache();
    let files = [
        ("/w/Cargo.toml", "[package]\nname = \"demo-pkg\"\n"),
        ("/w/src/lib.rs", "pub fn alpha() {}\n"),
    ];
    let target = [VerifyTarget {
        ecosystem: Ecosystem::Rust,
        rel_path: "src/lib.rs".into(),
        test_name: Some("alpha".into()),
    }];
    let index = TestReportIndex::default();

    // First call reads Cargo.toml once and returns it for provenance.
    let fs1 = MemFs::new(&files);
    let (cmds1, reads1) = build_verify_commands_cached(&fs1, None, "/w", 7, &index, &target);
    assert_eq!(cmds1.len(), 1);
    assert!(cmds1[0].command.contains("demo-pkg"));
    assert_eq!(reads1, vec!["Cargo.toml"]);
    assert!(
        fs1.reads().iter().any(|p| p.ends_with("Cargo.toml")),
        "first call must read Cargo.toml: {:?}",
        fs1.reads()
    );

    // Repeat call at the same generation performs zero manifest reads while preserving provenance.
    let fs2 = MemFs::new(&files);
    let (cmds2, reads2) = build_verify_commands_cached(&fs2, None, "/w", 7, &index, &target);
    assert_eq!(cmds2, cmds1);
    assert_eq!(reads2, vec!["Cargo.toml"]);
    assert!(
        fs2.reads().is_empty() && !fs2.touched("Cargo.toml"),
        "cached generation must avoid all manifest reads/stats: reads={:?}",
        fs2.reads(),
    );

    // Bumping generation invalidates immediately and re-reads Cargo.toml.
    let updated = [
        ("/w/Cargo.toml", "[package]\nname = \"demo-pkg-v2\"\n"),
        ("/w/src/lib.rs", "pub fn alpha() {}\n"),
    ];
    let fs3 = MemFs::new(&updated);
    let (cmds3, reads3) = build_verify_commands_cached(&fs3, None, "/w", 8, &index, &target);
    assert!(cmds3[0].command.contains("demo-pkg-v2"));
    assert_eq!(reads3, vec!["Cargo.toml"]);
    assert!(fs3.reads().iter().any(|p| p.ends_with("Cargo.toml")));

    // Idle clear drops all cached entries.
    clear_verify_manifest_cache();
    let fs4 = MemFs::new(&updated);
    let (_, _) = build_verify_commands_cached(&fs4, None, "/w", 8, &index, &target);
    assert!(fs4.reads().iter().any(|p| p.ends_with("Cargo.toml")));
}
