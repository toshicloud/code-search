//! `Tools/ScopeOf` for `code_search` resolves `path_prefix` against the session's `cwd`, so a wave planner
//! sees the folder the search reads instead of an unscoped call; the call itself reads only below that folder.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, RwLock};

use crate::FsError;
use crate::{FsErrorKind, ReadPolicy, ToolCall, ToolCallRequest};
use serde_json::{Value, json};

use super::super::fs::{Contents, Fs, Stat};
use super::lock::EditBatch;
use super::{CODE_SEARCH, CodeSearchArgs, code_search_scope, run_code_search, tool};
use crate::code_search::{CodeSearchCache, WorkspaceCodeSearch};

fn request(arguments: Value, cwd: &str) -> ToolCallRequest {
    let call = ToolCall {
        name: CODE_SEARCH.to_owned(),
        arguments: arguments.to_string(),
    };
    ToolCallRequest {
        call: Some(call),
        cwd: cwd.to_owned(),
    }
}

fn read_paths(arguments: Value, cwd: &str) -> Vec<String> {
    let scope = code_search_scope(request(arguments, cwd)).expect("scoped");
    assert!(scope.write_paths.is_empty());
    scope.read_paths
}

fn refused(arguments: Value, cwd: &str) -> FsError {
    code_search_scope(request(arguments, cwd)).expect_err("refused")
}

#[test]
fn an_omitted_prefix_reads_the_cwd() {
    assert_eq!(read_paths(json!({"query": "foo"}), "/w"), ["/w"]);
    assert_eq!(
        read_paths(json!({"query": "foo", "path_prefix": ""}), "/w"),
        ["/w"]
    );
}

#[test]
fn a_relative_prefix_resolves_against_the_cwd() {
    // A folder below the cwd is leased with the workspace's root `.gitignore`, whose rules its walk keeps.
    assert_eq!(
        read_paths(json!({"query": "foo", "path_prefix": "src"}), "/w"),
        ["/w/src", "/w/.gitignore"]
    );
    assert_eq!(
        read_paths(
            json!({"query": "foo", "path_prefix": "./src/../src/lib"}),
            "/w/"
        ),
        ["/w/src/lib", "/w/.gitignore"]
    );
    assert_eq!(
        read_paths(json!({"query": "foo", "path_prefix": "/w/src"}), "/w"),
        ["/w/src", "/w/.gitignore"]
    );
}

#[test]
fn an_absolute_prefix_is_the_folder_read() {
    assert_eq!(
        read_paths(json!({"query": "foo", "path_prefix": "/other/dir"}), "/w"),
        ["/other/dir"]
    );
    assert_eq!(
        read_paths(json!({"query": "foo", "path_prefix": "/other/dir"}), ""),
        ["/other/dir"]
    );
}

#[test]
fn a_prefix_leaving_the_cwd_or_malformed_is_an_invalid_argument() {
    for raw in ["../escape", "src/../../escape", "~", "~/src", "src\u{0}x"] {
        let error = refused(json!({"query": "foo", "path_prefix": raw}), "/w");
        assert_eq!(
            error,
            FsError::invalid_argument("path_prefix", error.message.clone()),
            "{raw:?}"
        );
    }
}

#[test]
fn without_a_cwd_an_omitted_or_relative_prefix_is_unscoped() {
    let (bare, src) = (
        json!({"query": "foo"}),
        json!({"query": "foo", "path_prefix": "src"}),
    );
    for (arguments, cwd) in [
        (bare.clone(), ""),
        (src.clone(), ""),
        (bare, "relative/cwd"),
        (src, "relative/cwd"),
    ] {
        let error = refused(arguments, cwd);
        assert_eq!(
            error,
            tool::unscoped("path_prefix", error.message.clone()),
            "{cwd:?}"
        );
    }
}

/// A workspace in memory that records every `stat`, `list` and `read` it answers, as `<op> <path>`, each shown to
/// its `hook` first where it has one.
#[derive(Default)]
struct SpyFs {
    files: BTreeMap<String, Vec<u8>>,
    calls: RefCell<Vec<String>>,
    hook: Option<Hook>,
}

type Hook = Box<dyn Fn(&str) + Send>;

impl SpyFs {
    fn new(files: &[(&str, &str)]) -> Self {
        SpyFs {
            files: files
                .iter()
                .map(|(at, text)| ((*at).to_owned(), text.as_bytes().to_vec()))
                .collect(),
            calls: RefCell::default(),
            hook: None,
        }
    }

    fn record(&self, call: String) {
        self.hook.iter().for_each(|hook| hook(&call));
        self.calls.borrow_mut().push(call);
    }

    fn stat_of(&self, at: &str) -> Option<Stat> {
        let (dir, size) = match self.files.get(at) {
            Some(bytes) => (false, bytes.len() as u64),
            None => {
                let below = format!("{at}/");
                self.files.keys().find(|key| key.starts_with(&below))?;
                (true, 0)
            }
        };
        Some(Stat {
            path: at.to_owned(),
            dir,
            size,
            digest: String::new(),
        })
    }

    /// The paths it was asked about, each once, in order.
    fn touched(&self) -> Vec<String> {
        let mut touched: Vec<String> = Vec::new();
        for call in self.calls.borrow().iter() {
            let at = call
                .split_once(' ')
                .map_or(call.as_str(), |(_, at)| at)
                .to_owned();
            if !touched.contains(&at) {
                touched.push(at);
            }
        }
        touched
    }
}

impl Fs for SpyFs {
    fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
        self.record(format!("stat {at}"));
        Ok(self.stat_of(at))
    }

    fn read(&self, at: &str) -> Result<Contents, FsError> {
        self.record(format!("read {at}"));
        let bytes = self
            .files
            .get(at)
            .cloned()
            .ok_or_else(|| FsError::new(FsErrorKind::NotFound, at.to_owned()))?;
        Ok(Contents {
            bytes,
            digest: String::new(),
            media_type: String::new(),
        })
    }

    fn list(&self, folder: &str) -> Result<Vec<Stat>, FsError> {
        self.record(format!("list {folder}"));
        if self.files.contains_key(folder) {
            return Err(FsError::invalid_argument(
                "path",
                format!("{folder}: not a folder"),
            ));
        }
        let below = format!("{folder}/");
        let names: BTreeSet<&str> = self
            .files
            .keys()
            .filter_map(|key| key.strip_prefix(&below)?.split('/').next())
            .collect();
        Ok(names
            .into_iter()
            .filter_map(|name| self.stat_of(&format!("{below}{name}")))
            .collect())
    }

    fn write(&self, at: &str, _bytes: &[u8], _if_digest: &str) -> Result<String, FsError> {
        Err(FsError::internal(format!("code_search never writes {at}")))
    }
    fn delete(&self, at: &str, _if_digest: &str) -> Result<(), FsError> {
        Err(FsError::internal(format!("code_search never deletes {at}")))
    }
}

fn ask(path_prefix: Option<&str>) -> CodeSearchArgs {
    asked("needle", path_prefix, None)
}

/// The paths of the hits `text` shows, in order.
fn shown(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains(" (score "))
        .filter_map(|line| line.split(':').next())
        .collect()
}

#[test]
fn a_cold_search_below_a_prefix_reads_only_the_folder_its_scope_leased() {
    // F1: an index not yet walked is never walked whole for a call whose lease is a folder below its root.
    let fs = SpyFs::new(&[
        ("/w/src/a.rs", "fn needle() {}\n"),
        ("/w/notes/a.rs", "fn needle() {}\n"),
    ]);
    let leased = read_paths(json!({"query": "needle", "path_prefix": "src"}), "/w");
    assert_eq!(leased, ["/w/src", "/w/.gitignore"]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let cache = CodeSearchCache::default();
    for cwd in ["/w", "/w/"] {
        fs.calls.borrow_mut().clear();
        let text = run_code_search(
            &search,
            &cache,
            &ask(Some("src")),
            &fs,
            "s",
            None,
            Some(cwd),
        )
        .expect("answered")
        .text;
        assert_eq!(shown(&text), ["src/a.rs"], "{text}");
        let touched = fs.touched();
        assert!(touched.contains(&"/w/src/a.rs".to_owned()), "{touched:?}");
        let leased =
            |at: &String| at == "/w/src" || at.starts_with("/w/src/") || at == "/w/.gitignore";
        assert!(
            touched.iter().all(leased),
            "a cold search reads only its lease /w/src and /w/.gitignore: {touched:?}"
        );
        assert!(
            !search.read().expect("lock").is_workspace_indexed(),
            "the shared index of /w is left unwalked"
        );
    }
}

#[test]
fn a_warm_search_resolves_its_prefix_against_the_cwd_not_the_index_root() {
    // F2: a relative prefix is folded against the session's cwd, as its lease is, never against the index root.
    let fs = SpyFs::new(&[
        ("/w/src/a.rs", "fn needle() {}\n"),
        ("/w/sub/src/b.rs", "fn needle() {}\n"),
        ("/w/notes/c.rs", "fn needle() {}\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    search
        .write()
        .expect("lock")
        .index_workspace(&fs, None)
        .expect("indexed");
    let cache = CodeSearchCache::default();
    let run = |prefix: &str, cwd: &str| {
        run_code_search(
            &search,
            &cache,
            &ask(Some(prefix)),
            &fs,
            "s",
            None,
            Some(cwd),
        )
    };
    fs.calls.borrow_mut().clear();
    let below = run("src", "/w/sub").expect("answered").text;
    assert_eq!(shown(&below), ["sub/src/b.rs"], "{below}");
    assert_eq!(
        fs.touched(),
        ["/w/sub/src/b.rs"],
        "a warm hit is read back below the lease alone"
    );
    let folded = run("./src/../notes", "/w").expect("answered").text;
    assert_eq!(shown(&folded), ["notes/c.rs"], "{folded}");
    assert_eq!(
        read_paths(
            json!({"query": "needle", "path_prefix": "./src/../notes"}),
            "/w"
        ),
        ["/w/notes", "/w/.gitignore"]
    );
    for escaping in ["../escape", "src/../../escape"] {
        assert!(
            run(escaping, "/w/sub").is_err(),
            "{escaping:?} leaves the cwd, as ScopeOf refuses it"
        );
    }
}

#[test]
fn an_absolute_prefix_outside_the_workspace_reads_nothing_and_finds_nothing() {
    // F8: a folder outside the session's workspace is never walked for the call, so nothing there is read.
    let fs = SpyFs::new(&[
        ("/w/src/a.rs", "fn needle() {}\n"),
        ("/other/hit.rs", "fn needle() {}\n"),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let cache = CodeSearchCache::default();
    let text = run_code_search(
        &search,
        &cache,
        &ask(Some("/other")),
        &fs,
        "s",
        None,
        Some("/w"),
    )
    .expect("answered")
    .text;
    assert!(text.starts_with("No indexed file matches"), "{text}");
    let touched = fs.touched();
    assert!(
        !touched.contains(&"/other/hit.rs".to_owned()),
        "{touched:?}"
    );
    assert!(
        touched.iter().all(|at| !at.starts_with("/other")),
        "nothing outside /w is reached: {touched:?}"
    );
}

#[test]
fn a_cold_or_warm_search_below_a_prefix_keeps_the_workspace_gitignore() {
    // F7: a folder walked alone still holds to the workspace root `.gitignore`, which its lease names.
    let fs = SpyFs::new(&[
        ("/w/.gitignore", "src/generated.rs\n"),
        ("/w/src/a.rs", "fn needle() {}\n"),
        ("/w/src/generated.rs", "fn needle() {}\n"),
        ("/w/notes/b.rs", "fn needle() {}\n"),
    ]);
    let leased = read_paths(json!({"query": "needle", "path_prefix": "src"}), "/w");
    assert_eq!(leased, ["/w/src", "/w/.gitignore"]);
    let cache = CodeSearchCache::default();
    let cold = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let text = run_code_search(&cold, &cache, &ask(Some("src")), &fs, "s", None, Some("/w"))
        .expect("answered")
        .text;
    assert_eq!(shown(&text), ["src/a.rs"], "{text}");
    let touched = fs.touched();
    assert!(touched.contains(&"/w/.gitignore".to_owned()), "{touched:?}");
    let leased = |at: &String| at == "/w/src" || at.starts_with("/w/src/") || at == "/w/.gitignore";
    assert!(
        touched.iter().all(leased),
        "a cold search reads only its lease: {touched:?}"
    );
    assert!(
        !touched.contains(&"/w/src/generated.rs".to_owned()),
        "an ignored file is never read: {touched:?}"
    );
    let warm = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    warm.write()
        .expect("lock")
        .index_workspace(&fs, None)
        .expect("indexed");
    let text = run_code_search(&warm, &cache, &ask(Some("src")), &fs, "s", None, Some("/w"))
        .expect("answered")
        .text;
    assert_eq!(shown(&text), ["src/a.rs"], "{text}");
}

#[test]
fn a_prefix_naming_one_file_answers_from_it_cold_or_warm() {
    // F9: a prefix naming a file is indexed alone cold, through a backend that refuses to list a file.
    let fs = SpyFs::new(&[
        ("/w/src/a.rs", "fn needle() {}\n"),
        ("/w/src/b.rs", "fn needle() {}\n"),
    ]);
    assert!(fs.list("/w/src/a.rs").is_err(), "the backend lists no file");
    let cache = CodeSearchCache::default();
    let cold = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    let text = run_code_search(
        &cold,
        &cache,
        &ask(Some("src/a.rs")),
        &fs,
        "s",
        None,
        Some("/w"),
    )
    .expect("answered")
    .text;
    assert_eq!(shown(&text), ["src/a.rs"], "{text}");
    let warm = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    warm.write()
        .expect("lock")
        .index_workspace(&fs, None)
        .expect("indexed");
    let text = run_code_search(
        &warm,
        &cache,
        &ask(Some("src/a.rs")),
        &fs,
        "s",
        None,
        Some("/w"),
    )
    .expect("answered")
    .text;
    assert_eq!(shown(&text), ["src/a.rs"], "{text}");
}

/// Each hit header's `(start, end)`, in order.
fn ranges(text: &str) -> Vec<(usize, usize)> {
    text.lines()
        .filter(|line| line.contains(" (score "))
        .filter_map(|line| line.split(':').nth(1)?.split(' ').next()?.split_once('-'))
        .map(|(start, end)| (start.parse().expect("start"), end.parse().expect("end")))
        .collect()
}

/// The graph footer lines of `text`: `callers:`, `tests:` and `callees:`.
fn footers(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| {
            ["callers: ", "tests: ", "callees: "]
                .iter()
                .any(|label| line.starts_with(label))
        })
        .collect()
}

fn asked(query: &str, path_prefix: Option<&str>, mode: Option<&str>) -> CodeSearchArgs {
    CodeSearchArgs {
        query: query.to_owned(),
        path_prefix: path_prefix.map(str::to_owned),
        mode: mode.map(str::to_owned),
        ..CodeSearchArgs::default()
    }
}

/// A shared index of all of `files` below `/w`, walked with no policy, as another session's walk may make it.
fn warm(files: &[(String, String)]) -> (SpyFs, RwLock<WorkspaceCodeSearch>) {
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(at, text)| (at.as_str(), text.as_str()))
        .collect();
    let fs = SpyFs::new(&files);
    let search = RwLock::new(WorkspaceCodeSearch::new("/w").expect("a root"));
    search
        .write()
        .expect("lock")
        .index_workspace(&fs, None)
        .expect("indexed");
    (fs, search)
}

fn answer(
    search: &RwLock<WorkspaceCodeSearch>,
    fs: &SpyFs,
    args: &CodeSearchArgs,
    policy: Option<&ReadPolicy>,
) -> String {
    run_code_search(
        search,
        &CodeSearchCache::default(),
        args,
        fs,
        "s",
        policy,
        Some("/w"),
    )
    .expect("answered")
    .text
}

#[test]
fn the_best_hit_shows_its_matched_symbol_whole_and_the_next_a_window() {
    // Stage 2B: hit #1's 45-line symbol is shown whole; hit #2's, as long, keeps the 25-line window.
    let mut body = "pub fn long_needle() {\n".to_owned();
    for line in 1..=43 {
        body.push_str(&format!("    let v{line} = {line};\n"));
    }
    body.push_str("}\n");
    let files = [
        ("/w/a.rs".to_owned(), body.clone()),
        ("/w/b.rs".to_owned(), body),
    ];
    let (fs, search) = warm(&files);
    let text = answer(&search, &fs, &asked("long_needle", None, None), None);
    let ranges = ranges(&text);
    assert_eq!(ranges.len(), 2, "{text}");
    assert_eq!(ranges[0], (1, 45), "{text}");
    assert!(text.contains("44:     let v43 = 43;\n45: }\n"), "{text}");
    assert!(ranges[1].1 - ranges[1].0 < 25, "{text}");
    assert!(
        footers(&text).is_empty(),
        "a symbol with no edges has no footer: {text}"
    );
}

/// A workspace whose `Foo::parse` in `src/pkg_a/parser.rs` is called, tested and calls a function from `other`,
/// a folder named `crate::{module}`, which holds a caller and a test of it too.
fn graph_files(other: &str, module: &str) -> Vec<(String, String)> {
    let parser = format!(
        "use crate::{module}::util::leak_util;\n\npub struct Foo;\n\nimpl Foo {{\n    pub fn parse(&self) -> usize {{\n        \
         self.prepare();\n        helper() + leak_util()\n    }}\n    fn prepare(&self) {{}}\n}}\n\npub fn helper() -> usize {{ 1 }}\n"
    );
    let caller = |name: &str| {
        format!(
            "use crate::pkg_a::parser::Foo;\n\nfn {name}(foo: Foo) {{\n    Foo::parse(&foo);\n}}\n"
        )
    };
    let test = |name: &str| {
        format!(
            "use crate::pkg_a::parser::Foo;\n\n#[test]\nfn {name}() {{\n    Foo::parse(&Foo);\n}}\n"
        )
    };
    vec![
        ("/w/src/pkg_a/parser.rs".to_owned(), parser),
        ("/w/src/pkg_a/main.rs".to_owned(), caller("run")),
        ("/w/src/pkg_a/checks.rs".to_owned(), test("parses")),
        (format!("/w/{other}/caller.rs"), caller("steal")),
        (format!("/w/{other}/leak_test.rs"), test("leaks")),
        (
            format!("/w/{other}/util.rs"),
            "pub fn leak_util() -> usize { 2 }\n".to_owned(),
        ),
    ]
}

/// The footer lines `run` gives for `parse` in search mode and in trace mode, plainly and qualified.
fn parse_footers(run: impl Fn(&CodeSearchArgs) -> String) -> Vec<String> {
    let mut all = Vec::new();
    for (query, mode) in [
        ("parse", None),
        ("parse", Some("trace")),
        ("Foo::parse", Some("trace")),
    ] {
        let text = run(&asked(query, None, mode));
        let header = if mode.is_some() {
            "src/pkg_a/parser.rs:6-9 [function parse]"
        } else {
            "src/pkg_a/parser.rs:1-13 (score "
        };
        let search_ok = text.starts_with("Hits:\n  1. src/pkg_a/parser.rs:4-9 [parse]\n")
            && text.contains(&format!("\n{header}"));
        assert!(
            if mode.is_some() {
                text.starts_with(header)
            } else {
                search_ok
            },
            "{mode:?} {query}: {text}"
        );
        all.push(footers(&text).join("\n"));
    }
    all
}

#[test]
fn the_best_hits_and_a_trace_name_callers_tests_and_callees() {
    let (fs, search) = warm(&graph_files("src/pkg_b", "pkg_b"));
    let text = answer(&search, &fs, &asked("parse", None, None), None);
    // A window already holding the whole matched symbol is kept; multi-hit answers list the compact index first.
    assert!(
        text.starts_with("Hits:\n  1. src/pkg_a/parser.rs:4-9 [parse]\n"),
        "{text}"
    );
    assert!(
        text.contains("\nsrc/pkg_a/parser.rs:1-13 (score "),
        "{text}"
    );
    let footer = footers(&text);
    assert_eq!(footer.len(), 3, "{text}");
    assert!(
        footer[0].starts_with("callers: ") && footer[0].contains("src/pkg_a/main.rs:4 run"),
        "{text}"
    );
    assert!(
        footer[1].starts_with("tests: ") && footer[1].contains("src/pkg_a/checks.rs:5 parses"),
        "{text}"
    );
    assert!(
        footer[2].starts_with("callees: ")
            && footer[2].contains("prepare (src/pkg_a/parser.rs:10)"),
        "{text}"
    );
    assert!(
        footer[2].contains("helper (src/pkg_a/parser.rs:13)"),
        "{text}"
    );

    for query in ["parse", "Foo::parse", "Foo.parse"] {
        let text = answer(&search, &fs, &asked(query, None, Some("trace")), None);
        assert!(
            text.starts_with("src/pkg_a/parser.rs:6-9 [function parse]\ncallers: "),
            "{query}: {text}"
        );
        assert!(text.contains("6:     pub fn parse(&self) -> usize {\n7:         self.prepare();\n8:         helper() + leak_util()\n9:     }\n"), "the body is whole and numbered: {query}: {text}");
        let body_at = text.find("6:     pub fn parse(&self)").expect("body");
        assert!(
            text.find("callers: ").expect("callers") < body_at
                && text.find("tests: ").expect("tests") < body_at,
            "graph before body: {query}: {text}"
        );
        let footer = footers(&text);
        assert_eq!(footer.len(), 3, "{query}: {text}");
        assert!(
            footer[0].contains("src/pkg_a/main.rs:4 run")
                && footer[0].contains("src/pkg_b/caller.rs:4 steal"),
            "{text}"
        );
        assert!(footer[1].contains("src/pkg_a/checks.rs:5 parses"), "{text}");
        assert!(
            footer[2].contains("prepare (src/pkg_a/parser.rs:10)"),
            "{text}"
        );
    }
    // No definition is named `Bar::parse`: the best ranked hit matching a symbol is traced instead.
    let fallback = answer(
        &search,
        &fs,
        &asked("Bar::parse", None, Some("trace")),
        None,
    );
    assert!(
        fallback.starts_with("src/pkg_a/parser.rs:6-9 [function parse]\n"),
        "{fallback}"
    );
    let none = answer(
        &search,
        &fs,
        &asked("absent_symbol", None, Some("trace")),
        None,
    );
    assert!(none.starts_with("No indexed file matches"), "{none}");
}

#[test]
fn an_unknown_mode_is_an_invalid_argument() {
    let error = refused(json!({"query": "parse", "mode": "bogus"}), "/w");
    assert_eq!(
        error,
        FsError::invalid_argument("mode", error.message.clone())
    );
    assert_eq!(
        read_paths(json!({"query": "parse", "mode": "trace"}), "/w"),
        ["/w"]
    );
    let (fs, search) = warm(&graph_files("src/pkg_b", "pkg_b"));
    let run = run_code_search(
        &search,
        &CodeSearchCache::default(),
        &asked("parse", None, Some("bogus")),
        &fs,
        "s",
        None,
        Some("/w"),
    );
    assert!(run.is_err(), "the call refuses it too");
}

#[test]
fn no_caller_test_or_callee_the_policy_denies_is_named_in_search_or_trace() {
    // The shared index was walked with no policy; the asking session may not read `secret/`.
    let (fs, search) = warm(&graph_files("secret", "secret"));
    let open = parse_footers(|args| answer(&search, &fs, args, None));
    for footer in &open {
        assert!(
            footer.contains("secret/caller.rs:4 steal")
                && footer.contains("secret/leak_test.rs:5 leaks"),
            "{footer}"
        );
    }
    let policy = ReadPolicy {
        read_denies: vec!["/w/secret".into()],
        ..Default::default()
    };
    for (query, mode) in [
        ("parse", None),
        ("parse", Some("trace")),
        ("Foo::parse", Some("trace")),
        ("leak_util", None),
    ] {
        let text = answer(&search, &fs, &asked(query, None, mode), Some(&policy));
        assert!(!text.contains("secret/"), "{mode:?} {query}: {text}");
    }
    let denied = parse_footers(|args| answer(&search, &fs, args, Some(&policy)));
    assert!(
        denied
            .iter()
            .all(|footer| footer.contains("src/pkg_a/main.rs:4 run")),
        "{denied:?}"
    );
}

#[test]
fn no_caller_another_backend_indexed_is_named_unless_this_backend_reads_it() {
    // The shared index was walked through backend A; backend B refuses `src/caller.rs`, so it is never named,
    // in search or trace.
    struct Refusing(SpyFs);
    impl Fs for Refusing {
        fn stat(&self, at: &str) -> Result<Option<Stat>, FsError> {
            self.0.stat(at)
        }
        fn read(&self, at: &str) -> Result<Contents, FsError> {
            if at.ends_with("/caller.rs") {
                return Err(FsError::new(FsErrorKind::PolicyDenied, at.to_owned()));
            }
            self.0.read(at)
        }
        fn list(&self, folder: &str) -> Result<Vec<Stat>, FsError> {
            self.0.list(folder)
        }
        fn write(&self, at: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.0.write(at, bytes, if_digest)
        }
        fn delete(&self, at: &str, if_digest: &str) -> Result<(), FsError> {
            self.0.delete(at, if_digest)
        }
    }
    let lib = "pub fn target_fn() -> usize {\n    1\n}\n";
    let caller = "use crate::target_fn;\n\nfn calls_it() -> usize {\n    target_fn()\n}\n";
    let (fs_a, search) = warm(&[
        ("/w/src/lib.rs".to_owned(), lib.to_owned()),
        ("/w/src/caller.rs".to_owned(), caller.to_owned()),
    ]);
    let on_a = answer(
        &search,
        &fs_a,
        &asked("target_fn", None, Some("trace")),
        None,
    );
    assert!(
        on_a.contains("src/caller.rs:4 calls_it"),
        "backend A names its caller: {on_a}"
    );
    let fs_b = Refusing(SpyFs::new(&[
        ("/w/src/lib.rs", lib),
        ("/w/src/caller.rs", caller),
    ]));
    for mode in [None, Some("trace")] {
        let text = run_code_search(
            &search,
            &CodeSearchCache::default(),
            &asked("target_fn", None, mode),
            &fs_b,
            "s",
            None,
            Some("/w"),
        )
        .expect("answered")
        .text;
        assert!(text.starts_with("src/lib.rs:"), "{mode:?}: {text}");
        assert!(!text.contains("src/caller.rs"), "{mode:?}: {text}");
    }
}

#[test]
fn no_caller_test_or_callee_outside_the_prefix_is_named_in_search_or_trace() {
    let (fs, search) = warm(&graph_files("src/pkg_b", "pkg_b"));
    for (query, mode) in [
        ("parse", None),
        ("parse", Some("trace")),
        ("Foo::parse", Some("trace")),
        ("leak_util", None),
    ] {
        let text = answer(&search, &fs, &asked(query, Some("src/pkg_a"), mode), None);
        assert!(!text.contains("pkg_b/"), "{mode:?} {query}: {text}");
        if query != "leak_util" {
            assert!(
                text.contains("src/pkg_a/main.rs:4 run"),
                "{mode:?} {query}: {text}"
            );
        }
    }
}

/// A workspace whose free `parse` in `src/text.rs` is called directly in `src/main.rs`, past a comment and a string
/// naming it, and through an import alias in `src/alias.rs`; each of `extra` is added below `/w`.
fn census_files(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut files = vec![
        (
            "/w/src/text.rs",
            "pub fn parse(input: &str) -> usize {\n    input.len()\n}\n",
        ),
        (
            "/w/src/main.rs",
            "use crate::text::parse;\n\nfn run() -> usize {\n    // parse(\"comment\")\n    let _s = \"parse(x)\";\n    parse(\"x\")\n}\n",
        ),
        (
            "/w/src/alias.rs",
            "use crate::text::parse as p;\n\nfn aliased() -> usize {\n    p(\"y\")\n}\n",
        ),
    ];
    files.extend_from_slice(extra);
    files
        .into_iter()
        .map(|(at, text)| (at.to_owned(), text.to_owned()))
        .collect()
}

/// The one `caller_check:` line of `text`.
fn caller_check(text: &str) -> &str {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("caller_check: "))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    lines[0]
}

#[test]
fn a_trace_proves_its_callers_complete_and_shows_each_call_site() {
    let (fs, search) = warm(&census_files(&[]));
    let text = answer(&search, &fs, &asked("parse", None, Some("trace")), None);
    assert!(
        text.starts_with("src/text.rs:1-3 [function parse]\n"),
        "{text}"
    );
    let footer = footers(&text);
    assert!(
        footer[0].contains("src/main.rs:6 run") && footer[0].contains("src/alias.rs:4 aliased"),
        "{text}"
    );
    // Each reported caller's call line, trimmed, after the footer and before the caller check, which ends it.
    let lines: Vec<&str> = text.lines().collect();
    let at = |needle: &str| {
        lines
            .iter()
            .position(|line| *line == needle)
            .unwrap_or_else(|| panic!("{needle:?}: {text}"))
    };
    let (direct, aliased) = (
        at("  src/main.rs:6 | parse(\"x\")"),
        at("  src/alias.rs:4 | p(\"y\")"),
    );
    let check =
        at("caller_check: complete (d1, lexical proof: 0 unaccounted mentions across 3 files)");
    let callers = lines
        .iter()
        .position(|line| line.starts_with("callers: "))
        .expect("callers");
    let (body, context) = (
        at("1: pub fn parse(input: &str) -> usize {"),
        at("caller_context:"),
    );
    assert!(
        callers < check
            && check < body
            && body < direct.min(aliased)
            && direct.max(aliased) < context,
        "{text}"
    );
    assert!(
        !text.contains("changed since indexed"),
        "no valid call site reads as stale: {text}"
    );
}

#[test]
fn a_macro_an_unparsed_file_or_a_callback_leaves_the_trace_partial() {
    let files = census_files(&[
        ("/w/src/m.rs", "fn wrapped() {\n    invoke!(parse);\n}\n"),
        ("/w/notes/manual.txt", "see parse here\n"),
        (
            "/w/src/values.rs",
            "use crate::text::parse;\n\nfn all(items: Vec<&str>) -> Vec<usize> {\n    items.into_iter().map(parse).collect()\n}\n",
        ),
    ]);
    let (fs, search) = warm(&files);
    let text = answer(&search, &fs, &asked("parse", None, Some("trace")), None);
    let check = caller_check(&text);
    assert!(
        check.starts_with("caller_check: partial (d1; open frontier: "),
        "{text}"
    );
    for open in [
        "macro_or_unparsed",
        "function_value",
        "notes/manual.txt:1",
        "src/m.rs:2",
        "src/values.rs:4",
    ] {
        assert!(check.contains(open), "{open}: {text}");
    }
    assert!(
        text.contains("  src/main.rs:6 | parse(\"x\")"),
        "the reported call sites still show: {text}"
    );
}

#[test]
fn call_sites_never_crowd_out_the_caller_check() {
    let padding = "x".repeat(200);
    let mut files = vec![(
        "/w/src/text.rs".to_owned(),
        "pub fn parse(input: &str) -> usize {\n    input.len()\n}\n".to_owned(),
    )];
    for i in 0..12 {
        let caller = format!(
            "use crate::text::parse;\n\nfn run{i}() -> usize {{\n    parse(\"{padding}\")\n}}\n"
        );
        files.push((format!("/w/src/c{i:02}.rs"), caller));
    }
    let (fs, search) = warm(&files);
    let text = answer(&search, &fs, &asked("parse", None, Some("trace")), None);
    let sites: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("  src/c"))
        .collect();
    let check = caller_check(&text);
    assert!(!sites.is_empty() && sites.len() < 12, "{text}");
    let held: usize = sites.iter().map(|line| line.len() + 1).sum::<usize>() + check.len() + 1;
    assert!(
        held <= super::trace::CALLER_CHECK_RESERVE_BYTES,
        "{held}: {text}"
    );
    assert_eq!(
        check, "caller_check: complete (d1, lexical proof: 0 unaccounted mentions across 13 files)",
        "{text}"
    );
    let check_at = text.find(&format!("{check}\n")).expect("caller check line");
    let body_at = text
        .find("1: pub fn parse(input: &str) -> usize {\n")
        .expect("body");
    assert!(check_at < body_at, "{text}");
}

#[test]
fn a_unique_search_hit_shows_its_body_graph_and_caller_check() {
    let files = [
        (
            "/w/src/unique.rs".to_owned(),
            "pub fn zebra_unique() -> usize {\n    7\n}\n".to_owned(),
        ),
        (
            "/w/src/user.rs".to_owned(),
            "use crate::unique::zebra_unique;\n\nfn run() -> usize {\n    zebra_unique()\n}\n"
                .to_owned(),
        ),
    ];
    let (fs, search) = warm(&files);
    let text = answer(
        &search,
        &fs,
        &asked("zebra_unique", None, Some("search")),
        None,
    );
    assert!(text.starts_with("Hits:\n  1. src/unique.rs:1-3 [zebra_unique]\n  2. src/user.rs:2-5\n\n\nsrc/unique.rs:1-3 (score "), "{text}");
    assert!(
        text.contains("1: pub fn zebra_unique() -> usize {\n2:     7\n3: }\n"),
        "{text}"
    );
    assert!(
        footers(&text)
            .iter()
            .any(|line| line.contains("src/user.rs:4 run")),
        "{text}"
    );
    assert_eq!(
        caller_check(&text),
        "caller_check: complete (d1, lexical proof: 0 unaccounted mentions across 2 files)"
    );
    assert!(!text.contains("narrow with path_prefix"), "{text}");
}

#[test]
fn a_file_edited_since_indexing_to_call_the_symbol_leaves_the_caller_check_partial() {
    // `src/other.rs` never named `parse` when indexed, but now calls it through this backend.
    let indexed = [
        ("/w/src/lib.rs".to_owned(), "pub fn parse() {}\n".to_owned()),
        ("/w/src/other.rs".to_owned(), "fn run() {}\n".to_owned()),
    ];
    let (_, search) = warm(&indexed);
    let now = SpyFs::new(&[
        ("/w/src/lib.rs", "pub fn parse() {}\n"),
        ("/w/src/other.rs", "fn run() {\n    parse();\n}\n"),
    ]);
    let text = answer(&search, &now, &asked("parse", None, Some("trace")), None);
    assert!(
        text.starts_with("src/lib.rs:1-1 [function parse]\n"),
        "{text}"
    );
    assert!(
        caller_check(&text).starts_with("caller_check: partial ("),
        "{text}"
    );
}

#[test]
fn a_tier_one_hit_shows_the_symbol_the_query_names_exactly() {
    // `parse_config` precedes `parse` in the one file, yet the answer is about `parse`.
    let files = [(
        "/w/src/lib.rs".to_owned(),
        "pub fn parse_config() {}\n\npub fn parse() {}\n\nfn run() {\n    let cb: fn() = parse;\n    cb();\n}\n".to_owned(),
    )];
    let (fs, search) = warm(&files);
    let text = answer(&search, &fs, &asked("parse", None, None), None);
    assert!(
        text.starts_with("src/lib.rs:") && text.contains("\n3: pub fn parse() {}\n"),
        "{text}"
    );
    // `parse_config`'s check would be complete: only `parse`'s meets the callback.
    let check = caller_check(&text);
    assert!(
        check.starts_with("caller_check: partial (d1; open frontier: ")
            && check.contains("function_value"),
        "{text}"
    );
    assert!(check.contains("src/lib.rs:6"), "{text}");
}

/// Twelve files in each of `a/` and `b/`, every one calling the undefined `needle_call` alike.
fn fanout_files() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for i in 0..12 {
        for dir in ["a", "b"] {
            files.push((
                format!("/w/{dir}/f{i:02}.rs"),
                "fn helper() {\n    needle_call();\n}\n".to_owned(),
            ));
        }
    }
    files
}

fn limited(query: &str, path_prefix: Option<&str>, limit: u64) -> CodeSearchArgs {
    CodeSearchArgs {
        limit: Some(limit),
        ..asked(query, path_prefix, None)
    }
}

#[test]
fn a_broad_search_shows_compact_hits_and_rolls_the_rest_up_by_folder() {
    let (fs, search) = warm(&fanout_files());
    let text = answer(&search, &fs, &limited("needle_call", None, 3), None);
    assert_eq!(shown(&text), ["a/f00.rs", "a/f01.rs", "a/f02.rs"], "{text}");
    assert!(
        text.ends_with("\n... +21 more matches across b/ (12), a/ (9); narrow with path_prefix\n"),
        "{text}"
    );
    assert!(
        footers(&text).is_empty() && !text.contains("caller_check:"),
        "{text}"
    );
    // With every hit shown, nothing is rolled up.
    let all = answer(&search, &fs, &limited("needle_call", None, 25), None);
    assert_eq!(shown(&all).len(), 24, "{all}");
    assert!(!all.contains("more matches"), "{all}");
}

#[test]
fn no_rollup_census_or_frontier_counts_or_names_a_denied_or_out_of_prefix_file() {
    let policy = ReadPolicy {
        read_denies: vec!["/w/b".into(), "/w/secret".into()],
        ..Default::default()
    };
    let (fs, search) = warm(&fanout_files());
    for (prefix, policy) in [(None, Some(&policy)), (Some("a"), None)] {
        let text = answer(&search, &fs, &limited("needle_call", prefix, 3), policy);
        assert!(
            text.ends_with("\n... +9 more matches across a/ (9); narrow with path_prefix\n"),
            "{prefix:?}: {text}"
        );
        assert!(!text.contains("b/"), "{prefix:?}: {text}");
    }

    let leak = "use crate::text::parse;\n\nfn leak(v: Vec<&str>) -> Vec<usize> {\n    v.into_iter().map(parse).collect()\n}\n";
    let (fs, search) = warm(&census_files(&[("/w/secret/leak.rs", leak)]));
    let open = answer(&search, &fs, &asked("parse", None, Some("trace")), None);
    assert!(
        caller_check(&open).contains("function_value; sites: secret/leak.rs:4"),
        "admitted, it is open: {open}"
    );
    for (prefix, policy) in [(None, Some(&policy)), (Some("src"), None)] {
        for mode in [Some("trace"), None] {
            let text = answer(&search, &fs, &asked("parse", prefix, mode), policy);
            if mode.is_some() {
                let check = caller_check(&text);
                // A prefix the caller chose bounds the claim; a policy that may hide a caller voids it.
                assert_eq!(
                    check.starts_with("caller_check: complete (d1, lexical proof: 0 unaccounted mentions across 3 files)"),
                    policy.is_none(),
                    "{check}"
                );
                assert_eq!(check.contains("scope_capped"), policy.is_some(), "{check}");
            }
            assert!(!text.contains("secret"), "{prefix:?} {mode:?}: {text}");
        }
    }
}

#[test]
fn a_file_that_drifted_or_is_refused_on_this_backend_leaves_the_caller_check_partial() {
    let (_, search) = warm(&census_files(&[]));
    let drifted: Vec<(String, String)> = census_files(&[])
        .into_iter()
        .map(|(at, text)| {
            if at.ends_with("/alias.rs") {
                (at, "fn aliased() -> usize {\n    0\n}\n".to_owned())
            } else {
                (at, text)
            }
        })
        .collect();
    let refused: Vec<(String, String)> = census_files(&[])
        .into_iter()
        .filter(|(at, _)| !at.ends_with("/main.rs"))
        .collect();
    for files in [drifted, refused] {
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(at, text)| (at.as_str(), text.as_str()))
            .collect();
        let fs = SpyFs::new(&files);
        let text = answer(&search, &fs, &asked("parse", None, Some("trace")), None);
        assert!(
            text.starts_with("src/text.rs:1-3 [function parse]\n"),
            "{text}"
        );
        assert_eq!(
            caller_check(&text),
            "caller_check: partial (d1; open frontier: unreadable_or_drifted)",
            "{text}"
        );
    }
}

/// A warm search reads its hits back through the session's backend with the shared index unlocked, so another
/// session's search or edit never waits on that round trip.
#[test]
fn a_warm_search_reads_its_hits_back_with_the_index_unlocked() {
    let (mut fs, search) = warm(&[("/w/src/a.rs".to_owned(), "pub fn needle() {}\n".to_owned())]);
    let (search, gate) = (Arc::new(search), Arc::new(Barrier::new(2)));
    let (held, waited) = (Arc::clone(&gate), AtomicBool::new(false));
    // The first read back waits twice: while this thread takes the index to write, then to go on.
    fs.hook = Some(Box::new(move |call| {
        if call.starts_with("read ") && !waited.swap(true, Ordering::SeqCst) {
            held.wait();
            held.wait();
        }
    }));
    let asking = {
        let search = Arc::clone(&search);
        std::thread::spawn(move || {
            run_code_search(
                &search,
                &CodeSearchCache::default(),
                &ask(None),
                &fs,
                "s",
                None,
                Some("/w"),
            )
        })
    };
    gate.wait();
    let free = search.try_write().is_ok();
    gate.wait();
    let text = asking.join().expect("the search").expect("answered").text;
    assert!(free, "the index was locked while its hits were read back");
    assert_eq!(shown(&text), ["src/a.rs"], "{text}");
}

/// A cold walk is never installed over a change taken in during it, such as a `.gitignore`, which it may have missed.
#[test]
fn a_cold_walk_is_never_installed_over_a_change_made_during_it() {
    let fs = SpyFs::new(&[("/w/a.rs", "fn needle() {}\n")]);
    let mut index = WorkspaceCodeSearch::new("/w").expect("a root");
    let (mut built, start) = (index.fresh_for_cold_walk(), index.generation());
    built.index_workspace(&fs, None).expect("walked");
    index.mark_gitignore_unreadable();
    let changed = index.generation();
    assert!(
        !index.install_cold_workspace_at(built, start),
        "installed over a change made during the walk"
    );
    assert!(!index.is_workspace_indexed() && index.generation() == changed);
    let mut built = index.fresh_for_cold_walk();
    built.index_workspace(&fs, None).expect("walked");
    assert!(index.install_cold_workspace_at(built, changed) && index.is_workspace_indexed());
}

/// An edit batch the index changed under since it was made takes in what its file holds now, never older text.
#[test]
fn an_edit_batch_racing_another_change_takes_in_what_its_file_holds_now() {
    let files = [
        ("/w/a.rs", "pub fn giraffe() {}\n"),
        ("/w/b.rs", "pub fn walrus() {}\n"),
    ];
    let (_, search) = warm(&files.map(|(at, text)| (at.to_owned(), text.to_owned())));
    let fs = SpyFs::new(&[("/w/a.rs", "pub fn pelican() {}\n")]);
    let mut batch = EditBatch::new(&search, ["/w/a.rs"], None);
    batch.upsert("/w/a.rs", "pub fn heron() {}\n");
    assert!(
        search.write().expect("lock").remove_path("/w/b.rs"),
        "another call's change"
    );
    batch.commit(&fs, None);
    assert_eq!(
        *fs.calls.borrow(),
        ["stat /w/a.rs", "read /w/a.rs"],
        "made again from the backend"
    );
    let index = search.read().expect("lock");
    let hits = |query: &str| {
        index
            .search(query, 10)
            .into_iter()
            .map(|hit| hit.path)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (hits("pelican"), hits("heron"), hits("giraffe")),
        (vec!["a.rs".to_owned()], vec![], vec![])
    );
}
