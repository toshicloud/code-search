//! Unit tests for code search skeletons.

use std::sync::Arc;

use crate::ReadPolicy;
use serde_json::{Value, json};

use super::glob::CompiledGlobFilter;
use super::skeleton::SKELETON_MAX_BYTES;
use super::{CodeSearchArgs, DiffSource, LINE_BYTES, Scope, WorkspaceCodeSearch, format_hits};
use crate::git_history::InMemoryGitHistory;
use crate::pack::fs::test_fs::MemFs;

fn workspace(files: &[(&str, &str)]) -> (MemFs, WorkspaceCodeSearch) {
    let files: Vec<_> = files
        .iter()
        .map(|(path, text)| (format!("/ws/{path}"), text.to_string()))
        .collect();
    let fs = MemFs::from_owned(&files);
    let mut search = WorkspaceCodeSearch::new("/ws").unwrap();
    search.index_workspace(&fs, None).unwrap();
    (fs, search)
}

fn sources() -> (MemFs, WorkspaceCodeSearch) {
    workspace(&[
        ("src/alpha.rs", "pub fn alpha() {}\n"),
        ("src/deep/beta.rs", "fn beta() {}\n"),
        ("src2/gamma.rs", "fn gamma() {}\n"),
        ("notes.md", "# Notes\n\nText"),
    ])
}

fn outline(fs: &MemFs, search: &WorkspaceCodeSearch, mut options: Value) -> String {
    options["mode"] = json!("skeleton");
    let args: CodeSearchArgs = serde_json::from_value(options).unwrap();
    let glob = args
        .glob
        .as_ref()
        .map(CompiledGlobFilter::compile)
        .transpose()
        .unwrap();
    let scope = Scope::new(args.path_prefix.as_deref(), &[], None, fs).with_glob(glob.as_ref());
    format_hits(search, &args, &[], "", &scope)
}

#[test]
fn skeleton_misses_suggest_nearby_files_but_not_unrelated_siblings() {
    let (fs, search) = sources();
    for options in [
        json!({"query":"src/deep/bta.rs"}),
        json!({"glob":["**/bta.rs", "!**/gamma.rs"]}),
    ] {
        assert_eq!(
            outline(&fs, &search, options),
            "No matching readable files found for skeleton.\nnearest indexed paths: src/deep/beta.rs"
        );
    }
    assert_eq!(
        outline(&fs, &search, json!({"query":"zzzz_no_match_999.rs"})),
        "No matching readable files found for skeleton."
    );
}

#[test]
fn skeleton_missing_prefix_never_probes_outside_the_lease() {
    let (fs, search) = workspace(&[("src/lib.rs", "fn public() {}")]);
    let before = fs.calls();
    assert_eq!(
        outline(&fs, &search, json!({"query":"", "path_prefix":"srcc"})),
        "No matching readable files found for skeleton."
    );
    // MemFs verifies digests through logged reads. Only indexing may touch src/lib.rs.
    assert_eq!(fs.calls(), before);
}

#[test]
fn skeleton_glob_recovery_preserves_prefix_and_denies() {
    let files = [
        ("other/code_search.rs", "fn outside() {}"),
        ("src/secrets/code_search.rs", "fn hidden() {}"),
        ("src/code_search.rs", "fn public() {}"),
    ];
    let (_, search) = workspace(&files);
    let fs = MemFs::at_root("/ws", &files);
    let policy = ReadPolicy {
        read_denies: vec!["/ws/src/secrets".into()],
        ..Default::default()
    };
    let args: CodeSearchArgs = serde_json::from_value(json!({
        "mode":"skeleton", "path_prefix":"src", "glob":"**/code_seach.rs"
    }))
    .unwrap();
    let glob = CompiledGlobFilter::compile(args.glob.as_ref().unwrap()).unwrap();
    let scope =
        Scope::new(args.path_prefix.as_deref(), &[], Some(&policy), &fs).with_glob(Some(&glob));
    assert_eq!(
        format_hits(&search, &args, &[], "", &scope),
        "No matching readable files found for skeleton.\nnearest indexed paths: src/code_search.rs"
    );
    assert_eq!(fs.reads(), ["/ws/src/code_search.rs"]);
    assert!(scope.read_back.borrow().is_empty());
}

#[test]
fn symbols_are_in_source_order_with_ranges_and_trimmed_first_lines() {
    let (fs, search) = workspace(&[(
        "lib.rs",
        "pub struct Zebra;\n\n  pub fn middle(  \n    n: usize,\n) -> usize {\n    n + 1\n}\nconst A: usize = 1;\n",
    )]);
    assert_eq!(
        outline(&fs, &search, json!({"query":"lib.rs"})),
        "lib.rs (8 lines)\n  L1 struct Zebra: pub struct Zebra;\n  L3-7 fn middle: pub fn middle(\n  L8 const A: const A: usize = 1;\n"
    );
}

#[test]
fn query_order_normalization_deduplication_and_directory_boundaries() {
    let (fs, search) = sources();
    let out = outline(
        &fs,
        &search,
        json!({"query": " ./src\\deep\\beta.rs,src2/gamma.rs \t src/ , src/alpha.rs "}),
    );
    assert_eq!(
        out,
        concat!(
            "src/deep/beta.rs (1 lines)\n  L1 fn beta: fn beta() {}\n",
            "src2/gamma.rs (1 lines)\n  L1 fn gamma: fn gamma() {}\n",
            "src/alpha.rs (1 lines)\n  L1 fn alpha: pub fn alpha() {}\n",
        )
    );
    let dir = outline(&fs, &search, json!({"query":"src/"}));
    assert!(
        dir.starts_with("src/alpha.rs") && dir.contains("fn beta") && !dir.contains("gamma"),
        "{dir}"
    );

    let args: CodeSearchArgs =
        serde_json::from_value(json!({"mode":"skeleton","query":"deep alpha.rs"})).unwrap();
    let scope = Scope::new(None, &[], None, &fs);
    let under = format_hits(&search, &args, &[], "src", &scope);
    assert!(under.find("fn beta").unwrap() < under.find("fn alpha").unwrap());
}

#[test]
fn glob_and_path_prefix_select_without_query() {
    let (fs, search) = sources();
    let expected = "src/alpha.rs (1 lines)\n  L1 fn alpha: pub fn alpha() {}\n";
    assert_eq!(
        outline(&fs, &search, json!({"glob":["src/**/*.rs", "!**/beta.rs"]})),
        expected
    );
    assert_eq!(
        outline(&fs, &search, json!({"glob":"src/*.rs","query":""})),
        expected
    );
    assert_eq!(
        outline(&fs, &search, json!({"path_prefix":"src"})),
        format!("{expected}src/deep/beta.rs (1 lines)\n  L1 fn beta: fn beta() {{}}\n")
    );
}

#[test]
fn non_code_files_have_only_line_count_stubs() {
    let (fs, search) = workspace(&[
        ("notes.md", "# Notes\n\nText"),
        ("Cargo.toml", "[package]\nname = 'app'\n"),
    ]);
    assert_eq!(
        outline(&fs, &search, json!({"query":"notes.md Cargo.toml"})),
        "notes.md (3 lines, no indexed symbols)\nCargo.toml (2 lines, no indexed symbols)\n"
    );
}

#[test]
fn denied_missing_changed_and_outside_files_never_leak() {
    let (_, search) = workspace(&[
        ("ok.rs", "fn visible() {}\n"),
        ("private/key.rs", "fn private_key() {}\n"),
        ("missing.rs", "fn vanished() {}\n"),
        ("stale.rs", "fn outdated() {}\n"),
    ]);
    let fs = MemFs::from_owned(&[
        ("/ws/ok.rs".into(), "fn visible() {}\n".into()),
        ("/ws/private/key.rs".into(), "fn private_key() {}\n".into()),
        ("/ws/stale.rs".into(), "fn changed() {}\n".into()),
        ("/outside.rs".into(), "fn outside() {}\n".into()),
    ]);
    let policy = ReadPolicy {
        read_denies: vec!["/ws/private".into()],
        ..Default::default()
    };
    let scope = Scope::new(None, &[], Some(&policy), &fs);
    let mut args = CodeSearchArgs {
        mode: Some("skeleton".into()),
        query: "private/key.rs missing.rs stale.rs ../outside.rs /outside.rs".into(),
        ..Default::default()
    };
    assert_eq!(
        format_hits(&search, &args, &[], "", &scope),
        "No matching readable files found for skeleton."
    );
    args.query.push_str(" ok.rs");
    assert_eq!(
        format_hits(&search, &args, &[], "", &scope),
        "ok.rs (1 lines)\n  L1 fn visible: fn visible() {}\n"
    );
    assert!(!scope.read_back.borrow().contains_key("private/key.rs"));
    assert!(!scope.read_back.borrow().contains_key("../outside.rs"));
}

#[test]
fn skeleton_limit_counts_only_files_the_backend_confirms() {
    let (fs, search) = workspace(&[
        ("hidden.rs", "fn secret() {}\n"),
        ("visible.rs", "fn visible() {}\n"),
    ]);
    let fs = fs.refusing("/ws/hidden.rs");
    assert_eq!(
        outline(&fs, &search, json!({"glob":"*.rs", "limit":1})),
        "visible.rs (1 lines)\n  L1 fn visible: fn visible() {}\n"
    );
}

#[test]
fn display_limit_caps_confirmation_and_counts_omitted_candidates() {
    let paths: Vec<_> = (0..27).map(|i| format!("src/file{i:02}.rs")).collect();
    let files: Vec<_> = paths.iter().map(|p| (p.as_str(), "fn f() {}")).collect();
    let (fs, search) = workspace(&files);
    for (limit, expected) in [(None, 10), (Some(2), 2), (Some(99), 25)] {
        let scope = Scope::new(Some("src"), &[], None, &fs);
        let args = CodeSearchArgs {
            mode: Some("skeleton".into()),
            path_prefix: Some("src".into()),
            limit,
            ..Default::default()
        };
        let out = format_hits(&search, &args, &[], "", &scope);
        assert_eq!(out.matches(" (1 lines)").count(), expected);
        assert_eq!(scope.read_back.borrow().len(), expected);
        assert!(!out.contains(&paths[expected]));
        assert!(
            out.ends_with(&format!(
                "... ({} more files omitted by limit)\n",
                27 - expected
            )),
            "{out}"
        );
    }
}

#[test]
fn long_unicode_signatures_clip_and_truncate_only_at_whole_lines() {
    let source: String = (0..70)
        .map(|i| format!("fn f{i}() {{ /*\u{202e}{}*/ }}\n", "界".repeat(90)))
        .collect();
    let (fs, search) = workspace(&[("big.rs", &source), ("other.rs", "fn other() {}")]);
    let out = outline(&fs, &search, json!({"query":"big.rs other.rs", "limit":1}));
    assert!(out.len() <= SKELETON_MAX_BYTES);
    assert!(out.starts_with("big.rs (70 lines)\n  L1 fn f0: fn f0() { /*界"));
    assert!(!out.contains('\u{202e}'));
    assert!(out.ends_with("... (truncated at 10000 bytes)\n... (1 more files omitted by limit)\n"));
    for line in out.lines().filter(|l| l.starts_with("  L")) {
        assert!(line.len() <= LINE_BYTES && line.ends_with('…'), "{line}");
    }
}

fn change(path: &str) -> String {
    format!("diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-old\n+new\n")
}

#[test]
fn working_and_staged_outline_only_changes_in_diff_order_with_glob_and_query() {
    let (fs, mut search) = sources();
    let history = Arc::new(InMemoryGitHistory::new());
    history.set_working_diff("/ws", change("src/deep/beta.rs") + &change("src/alpha.rs"));
    history.set_staged_diff("/ws", change("src2/gamma.rs") + &change("notes.md"));
    search.git_history = Some(history);

    let working = outline(&fs, &search, json!({"diff":"working"}));
    assert_eq!(
        working,
        outline(
            &fs,
            &search,
            json!({"query":"src/deep/beta.rs src/alpha.rs"})
        )
    );
    assert_eq!(
        outline(
            &fs,
            &search,
            json!({"diff":"working","query":"src/alpha.rs,src/deep"})
        ),
        working
    );
    assert_eq!(
        outline(
            &fs,
            &search,
            json!({"diff":"working","query":"src/deep/ src2"})
        ),
        outline(&fs, &search, json!({"query":"src/deep/beta.rs"}))
    );
    assert_eq!(
        outline(&fs, &search, json!({"diff":"staged","glob":"**/*.rs"})),
        "src2/gamma.rs (1 lines)\n  L1 fn gamma: fn gamma() {}\n"
    );
    assert_eq!(
        outline(&fs, &search, json!({"diff":"staged","glob":"src/**/*.rs"})),
        "No in-scope staged changed files found."
    );
}

#[test]
fn unavailable_and_empty_diff_do_not_fall_back_to_other_files() {
    let (fs, search) = sources();
    let args = CodeSearchArgs {
        mode: Some("skeleton".into()),
        diff: Some("working".into()),
        query: "src".into(),
        ..Default::default()
    };
    let scope = Scope::new(None, &[], None, &fs);
    assert!(format_hits(&search, &args, &[], "", &scope).starts_with("git diff is unavailable"));
    let empty = scope.with_diff_source(DiffSource::Fetched(Some(" \n".into())));
    assert_eq!(
        format_hits(&search, &args, &[], "", &empty),
        "No working changes found."
    );
}

fn proto_wgsl_answer(mode: &str, query: &str) -> String {
    use crate::code_search::CodeSearchCache;
    use crate::pack::code_search::run_code_search;
    use std::sync::RwLock;

    let fs = MemFs::new(&[
        (
            "/ws/api/types.proto",
            "package chat.v1;\nmessage SendRequest {\n  enum Mode { FAST = 0; }\n  oneof payload { string text = 1; }\n}\nmessage SendResponse {}\n",
        ),
        (
            "/ws/api/service.proto",
            "import \"api/types.proto\";\nservice ChatService {\n  rpc Send(SendRequest)\n    returns (SendResponse);\n}\n",
        ),
        (
            "/ws/shaders/sim.wgsl",
            "struct Particle { pos: vec3f, }\nalias Buffer = array<Particle>;\nconst COUNT = 64;\n@group(0) @binding(0) var<storage, read_write> particles: Buffer;\nfn integrate_velocity() {}\n@compute\n@workgroup_size(64)\nfn step_particles() {\n  var p: Particle;\n  integrate_velocity();\n}\n",
        ),
    ]);
    let search = RwLock::new(WorkspaceCodeSearch::new("/ws").unwrap());
    let args = CodeSearchArgs {
        mode: Some(mode.to_owned()),
        query: query.to_owned(),
        ..Default::default()
    };
    run_code_search(
        &search,
        &CodeSearchCache::default(),
        &args,
        &fs,
        "s",
        None,
        Some("/ws"),
    )
    .unwrap()
    .text
}

#[test]
fn proto_wgsl_skeleton_shows_complete_rpc_and_stacked_entry_point_signatures() {
    let out = proto_wgsl_answer("skeleton", "api shaders");
    for expected in [
        "L1 mod chat.v1",
        "L2-5 message SendRequest",
        "L3 enum Mode",
        "L4 variant payload",
        "L2-5 service ChatService",
        "L3-4 rpc Send: rpc Send(SendRequest) returns (SendResponse);",
        "L1 struct Particle",
        "L2 type Buffer",
        "L3 const COUNT",
        "L4 const particles",
        "L6-11 fn step_particles: @compute @workgroup_size(64) fn step_particles() {",
    ] {
        assert!(out.contains(expected), "missing {expected}: {out}");
    }
    assert!(!out.contains("no indexed symbols"), "{out}");
}

#[test]
fn proto_rpc_signature_includes_response_split_after_returns() {
    let (fs, search) = workspace(&[(
        "chat.proto",
        "service Chat {\n  rpc Send(SendRequest) returns (\n    SendResponse\n  );\n}\n",
    )]);
    let out = outline(&fs, &search, json!({"query":"chat.proto"}));
    assert!(
        out.contains("L2-4 rpc Send: rpc Send(SendRequest) returns ( SendResponse );"),
        "{out}"
    );
}

#[test]
fn proto_wgsl_search_finds_definitions_by_name() {
    for (name, path) in [
        ("ChatService", "api/service.proto"),
        ("step_particles", "shaders/sim.wgsl"),
    ] {
        let out = proto_wgsl_answer("search", name);
        assert!(out.contains(path) && out.contains(name), "{out}");
    }
}

#[test]
fn proto_wgsl_trace_resolves_imported_messages_and_shader_call_and_type_edges() {
    for (name, path, caller) in [
        ("SendRequest", "api/service.proto", "Send"),
        ("integrate_velocity", "shaders/sim.wgsl", "step_particles"),
        ("Particle", "shaders/sim.wgsl", "step_particles"),
    ] {
        let out = proto_wgsl_answer("trace", name);
        let callers = out
            .lines()
            .find(|line| line.starts_with("callers: "))
            .unwrap_or_default();
        assert!(
            callers.contains(path) && callers.contains(caller),
            "{name}: {out}"
        );
    }
}

mod indexless_fast_path_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, RwLock};

    use crate::code_search::{CodeSearchCache, PrewarmCoordinator, WorkspaceCodeSearch};
    use crate::pack::code_search::{
        CodeSearchArgs, CodeSearchServices, run_code_search, run_code_search_with_cancel,
    };
    use crate::pack::fs::test_fs::MemFs;
    use crate::pack::fs::{Contents, DigestStatus, Fs, Stat};
    use crate::{FsError, ReadPolicy};

    /// `Fs` wrapper counting `list` / `list_batch`, `stat`, and `read` calls independently.
    struct CountingFs {
        inner: MemFs,
        lists: AtomicUsize,
        stats: AtomicUsize,
        reads: AtomicUsize,
    }

    impl CountingFs {
        fn new(inner: MemFs) -> Self {
            Self {
                inner,
                lists: AtomicUsize::new(0),
                stats: AtomicUsize::new(0),
                reads: AtomicUsize::new(0),
            }
        }

        fn list_count(&self) -> usize {
            self.lists.load(Ordering::Relaxed)
        }

        fn read_count(&self) -> usize {
            self.reads.load(Ordering::Relaxed)
        }
    }

    impl Fs for CountingFs {
        fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
            self.stats.fetch_add(1, Ordering::Relaxed);
            self.inner.stat(path)
        }

        fn read(&self, path: &str) -> Result<Contents, FsError> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read(path)
        }

        fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
            self.lists.fetch_add(1, Ordering::Relaxed);
            self.inner.list(path)
        }

        fn list_batch(&self, paths: &[&str]) -> Vec<Result<Vec<Stat>, FsError>> {
            self.lists.fetch_add(paths.len(), Ordering::Relaxed);
            self.inner.list_batch(paths)
        }

        fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
            self.inner.verify_digests(checks)
        }

        fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
            self.inner.write(path, bytes, if_digest)
        }

        fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
            self.inner.delete(path, if_digest)
        }
    }

    struct PanicOnWaitCoord;

    impl PrewarmCoordinator for PanicOnWaitCoord {
        fn lookup_ready(
            &self,
            _: &str,
            _: Option<&ReadPolicy>,
        ) -> Option<Arc<RwLock<WorkspaceCodeSearch>>> {
            None
        }

        fn wait_or_cancel_in_flight(
            &self,
            _: &str,
            _: Option<&ReadPolicy>,
            _: &dyn Fn() -> bool,
        ) -> Option<Arc<RwLock<WorkspaceCodeSearch>>> {
            panic!("indexless skeleton fast path must not wait on in-flight prewarm")
        }
    }

    fn fixture_files() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "/ws/src/alpha.rs",
                "pub struct Alpha;\npub fn alpha(x: usize) -> usize {\n    x + 1\n}\n",
            ),
            (
                "/ws/src/deep/beta.rs",
                "pub fn beta() -> bool {\n    true\n}\n",
            ),
            ("/ws/src/other.rs", "pub fn untouched_sibling() {}\n"),
            ("/ws/notes.md", "# Title\n\nBody\n"),
            ("/ws/.env", "API_KEY=super_secret_env\n"),
            ("/ws/private/key.rs", "pub fn private_secret() {}\n"),
        ]
    }

    #[test]
    fn cold_skeleton_on_explicit_query_and_path_prefix_does_zero_lists_and_matches_warm() {
        let files = fixture_files();
        let warm_fs = MemFs::new(&files);
        let warm = RwLock::new(WorkspaceCodeSearch::new("/ws").unwrap());
        warm.write()
            .unwrap()
            .index_workspace(&warm_fs, None)
            .unwrap();

        let cases = [
            CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/alpha.rs".into(),
                ..Default::default()
            },
            CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "./src/alpha.rs src/deep/beta.rs notes.md".into(),
                ..Default::default()
            },
            CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/alpha.rs,src/deep/beta.rs".into(),
                limit: Some(1),
                ..Default::default()
            },
            CodeSearchArgs {
                mode: Some("skeleton".into()),
                path_prefix: Some("src/alpha.rs".into()),
                ..Default::default()
            },
            CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/alpha.rs".into(),
                max_bytes: Some(256),
                ..Default::default()
            },
        ];

        for args in cases {
            let cold_fs = CountingFs::new(MemFs::new(&files));
            let cold = RwLock::new(WorkspaceCodeSearch::new("/ws").unwrap());
            let cache =
                CodeSearchCache::default().with_prewarm_coordinator(Arc::new(PanicOnWaitCoord));

            let cold_done = run_code_search_with_cancel(
                CodeSearchServices::indexes(&cold, &cache),
                &args,
                &cold_fs,
                "s1",
                None,
                Some("/ws"),
                &|| false,
            )
            .expect("cold indexless skeleton succeeds");

            let warm_done = run_code_search(
                &warm,
                &CodeSearchCache::default(),
                &args,
                &warm_fs,
                "s1",
                None,
                Some("/ws"),
            )
            .expect("warm skeleton succeeds");

            assert_eq!(
                cold_fs.list_count(),
                0,
                "indexless skeleton must perform ZERO list() calls for {args:?}"
            );
            assert!(
                !cold_fs.inner.touched("/ws/src/other.rs"),
                "must not touch sibling files for {args:?}: {:?}",
                cold_fs.inner.calls()
            );
            assert_eq!(
                cold_done.text, warm_done.text,
                "outline mismatch for {args:?}"
            );
            assert_eq!(
                cold_done.blocks, warm_done.blocks,
                "provenance mismatch for {args:?}"
            );
            assert_eq!(
                cold_done.truncated, warm_done.truncated,
                "truncated mismatch for {args:?}"
            );
            assert!(
                !cold.read().unwrap().is_workspace_indexed(),
                "indexless skeleton must not walk or mark workspace indexed"
            );
        }
    }

    #[test]
    fn cold_skeleton_enforces_policy_env_gitignore_and_symlink_escape_denials() {
        let mut files = fixture_files();
        files.push(("/ws/.gitignore", "ignored.rs\n"));
        files.push(("/ws/ignored.rs", "pub fn gitignored_fn() {}\n"));
        files.push(("/ws/escape.rs", "pub fn linked_outside() {}\n"));

        let policy = ReadPolicy {
            read_denies: vec!["/ws/private/**".into()],
            ..Default::default()
        };

        // 1. Denied policy path, `.env`, gitignored file, and symlink escape never leak.
        for target in [".env", "private/key.rs", "ignored.rs", "escape.rs"] {
            let mem = MemFs::new(&files).with_links(&[("/ws/escape.rs", "/outside/escape.rs")]);
            let fs = CountingFs::new(mem);
            let cold = RwLock::new(WorkspaceCodeSearch::new("/ws").unwrap());
            let args = CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: target.into(),
                ..Default::default()
            };
            let out = run_code_search(
                &cold,
                &CodeSearchCache::default(),
                &args,
                &fs,
                "s1",
                Some(&policy),
                Some("/ws"),
            )
            .expect("returns no-match cleanly");
            assert!(
                out.text
                    .starts_with("No matching readable files found for skeleton."),
                "{target}: {}",
                out.text
            );
            for forbidden in [
                "super_secret_env",
                "private_secret",
                "gitignored_fn",
                "linked_outside",
            ] {
                assert!(
                    !out.text.contains(forbidden),
                    "{target} unexpectedly included denied marker"
                );
            }
            assert!(
                !fs.inner.touched("/ws/.env") && !fs.inner.touched("/ws/private/key.rs"),
                "{target} touched denied path: {:?}",
                fs.inner.calls()
            );
        }

        // 2. Allowed file with active deny policy still uses zero-list fast path.
        let fs = CountingFs::new(MemFs::new(&files));
        let cold = RwLock::new(WorkspaceCodeSearch::new("/ws").unwrap());
        let args = CodeSearchArgs {
            mode: Some("skeleton".into()),
            query: "src/alpha.rs".into(),
            ..Default::default()
        };
        let out = run_code_search(
            &cold,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s1",
            Some(&policy),
            Some("/ws"),
        )
        .unwrap();
        assert_eq!(fs.list_count(), 0);
        assert!(out.text.contains("fn alpha"), "{}", out.text);
        assert!(fs.read_count() <= 2); // .gitignore + src/alpha.rs
    }

    #[test]
    fn cold_skeleton_falls_through_cleanly_for_directories_and_missing_files() {
        let files = fixture_files();
        let fs = CountingFs::new(MemFs::new(&files));
        let cold = RwLock::new(WorkspaceCodeSearch::new("/ws").unwrap());

        // Missing file falls through and emits nearest-path suggestion.
        let missing = run_code_search(
            &cold,
            &CodeSearchCache::default(),
            &CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/alpa.rs".into(),
                ..Default::default()
            },
            &fs,
            "s1",
            None,
            Some("/ws"),
        )
        .unwrap();
        assert!(
            missing.text.contains("nearest indexed paths: src/alpha.rs"),
            "{}",
            missing.text
        );
        assert!(
            fs.list_count() > 0,
            "missing file fell through to indexed walk"
        );

        // Directory query falls through and outlines every file in `src/`.
        let dir_fs = CountingFs::new(MemFs::new(&files));
        let dir_cold = RwLock::new(WorkspaceCodeSearch::new("/ws").unwrap());
        let dir = run_code_search(
            &dir_cold,
            &CodeSearchCache::default(),
            &CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src".into(),
                ..Default::default()
            },
            &dir_fs,
            "s1",
            None,
            Some("/ws"),
        )
        .unwrap();
        assert!(
            dir.text.contains("src/alpha.rs") && dir.text.contains("src/deep/beta.rs"),
            "{}",
            dir.text
        );
        assert!(dir_fs.list_count() > 0);
    }

    #[test]
    fn cold_skeleton_with_directory_path_prefix_respects_nested_gitignore_without_probing_outside_lease()
    {
        let files = [
            ("/ws/.ignore", "visible.rs\n"),
            ("/ws/src/.gitignore", "generated.rs\n"),
            ("/ws/src/generated.rs", "pub fn generated_hidden() {}\n"),
            ("/ws/src/visible.rs", "pub fn visible_in_src() {}\n"),
        ];

        // Ignored by nested `src/.gitignore` under `path_prefix = "src"` -> never leaked.
        let fs_ignored = CountingFs::new(MemFs::new(&files));
        let cold_ignored = RwLock::new(WorkspaceCodeSearch::new("/ws").unwrap());
        let ignored_out = run_code_search(
            &cold_ignored,
            &CodeSearchCache::default(),
            &CodeSearchArgs {
                mode: Some("skeleton".into()),
                path_prefix: Some("src".into()),
                query: "src/generated.rs".into(),
                ..Default::default()
            },
            &fs_ignored,
            "s1",
            None,
            Some("/ws"),
        )
        .unwrap();
        assert!(
            ignored_out
                .text
                .starts_with("No matching readable files found for skeleton."),
            "{}",
            ignored_out.text
        );
        assert!(!ignored_out.text.contains("generated_hidden"));
        assert!(
            !fs_ignored.inner.touched("/ws/.ignore"),
            "directory-prefixed skeleton must not probe root .ignore outside lease: {:?}",
            fs_ignored.inner.calls()
        );

        // Allowed file under `path_prefix = "src"` still uses zero-list fast path and stays inside lease.
        let fs_ok = CountingFs::new(MemFs::new(&files));
        let cold_ok = RwLock::new(WorkspaceCodeSearch::new("/ws").unwrap());
        let ok_out = run_code_search(
            &cold_ok,
            &CodeSearchCache::default(),
            &CodeSearchArgs {
                mode: Some("skeleton".into()),
                path_prefix: Some("src".into()),
                query: "src/visible.rs".into(),
                ..Default::default()
            },
            &fs_ok,
            "s1",
            None,
            Some("/ws"),
        )
        .unwrap();
        assert_eq!(fs_ok.list_count(), 0);
        assert!(ok_out.text.contains("fn visible_in_src"), "{}", ok_out.text);
        assert!(
            !fs_ok.inner.touched("/ws/.ignore"),
            "must not probe root .ignore outside src lease: {:?}",
            fs_ok.inner.calls()
        );
    }

    #[test]
    fn cold_skeleton_honors_active_index_max_file_bytes() {
        let small = "pub fn small_symbol() {}\n";
        let big = format!("pub fn oversized_symbol() {{ /* {} */ }}\n", "x".repeat(200));
        let files = [
            ("/ws/src/small.rs".to_owned(), small.to_owned()),
            ("/ws/src/big.rs".to_owned(), big),
        ];

        // Small file <= 128 bytes uses the zero-list fast path.
        let fs_small = CountingFs::new(MemFs::from_owned(&files));
        let cold_small = RwLock::new(WorkspaceCodeSearch::with_max_file_bytes("/ws", 128).unwrap());
        let out_small = run_code_search(
            &cold_small,
            &CodeSearchCache::default(),
            &CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/small.rs".into(),
                ..Default::default()
            },
            &fs_small,
            "s1",
            None,
            Some("/ws"),
        )
        .unwrap();
        assert_eq!(fs_small.list_count(), 0);
        assert!(
            out_small.text.contains("fn small_symbol"),
            "{}",
            out_small.text
        );

        // Oversized file > 128 bytes is excluded just like the active index cap requires.
        let fs_big = CountingFs::new(MemFs::from_owned(&files));
        let cold_big = RwLock::new(WorkspaceCodeSearch::with_max_file_bytes("/ws", 128).unwrap());
        let out_big = run_code_search(
            &cold_big,
            &CodeSearchCache::default(),
            &CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/big.rs".into(),
                ..Default::default()
            },
            &fs_big,
            "s1",
            None,
            Some("/ws"),
        )
        .unwrap();
        assert!(
            out_big
                .text
                .starts_with("No matching readable files found for skeleton."),
            "{}",
            out_big.text
        );
        assert!(!out_big.text.contains("oversized_symbol"));
    }

    #[test]
    fn indexless_skeleton_cache_hits_via_verify_digests_and_invalidates_on_edit() {
        use std::sync::atomic::AtomicBool;

        use crate::pack::code_search::skeleton::skeleton_cache_counters;

        /// `Fs` that supports zero-read `verify_digests` (and optional `stat.digest`) while
        /// counting `read` / `read_batch` and `verify_digests` calls.
        struct DigestVerifyingFs {
            inner: MemFs,
            emit_stat_digest: AtomicBool,
            reads: AtomicUsize,
            verifies: AtomicUsize,
        }

        impl DigestVerifyingFs {
            fn new(inner: MemFs, emit_stat_digest: bool) -> Self {
                Self {
                    inner,
                    emit_stat_digest: AtomicBool::new(emit_stat_digest),
                    reads: AtomicUsize::new(0),
                    verifies: AtomicUsize::new(0),
                }
            }
        }

        impl Fs for DigestVerifyingFs {
            fn stat(&self, path: &str) -> Result<Option<Stat>, FsError> {
                let mut stat = self.inner.stat(path)?;
                if self.emit_stat_digest.load(Ordering::Relaxed)
                    && let Some(entry) = &mut stat
                    && !entry.dir
                    && entry.path == path
                    && let Some(text) = self.inner.text(path)
                {
                    entry.digest = toshi_code_search::sha256::sha256_prefixed(text.as_bytes());
                }
                Ok(stat)
            }
            fn read(&self, path: &str) -> Result<Contents, FsError> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                let mut contents = self.inner.read(path)?;
                contents.digest = toshi_code_search::sha256::sha256_prefixed(&contents.bytes);
                Ok(contents)
            }
            fn read_batch(&self, paths: &[&str]) -> Vec<Result<Contents, FsError>> {
                paths.iter().map(|p| self.read(p)).collect()
            }
            fn verify_digests(&self, checks: &[(&str, &str)]) -> Vec<DigestStatus> {
                self.verifies.fetch_add(1, Ordering::Relaxed);
                checks
                    .iter()
                    .map(|&(path, expected)| match self.inner.text(path) {
                        Some(text) => {
                            let actual =
                                toshi_code_search::sha256::sha256_prefixed(text.as_bytes());
                            if actual == expected {
                                DigestStatus::Same
                            } else {
                                DigestStatus::Drifted
                            }
                        }
                        None => DigestStatus::Missing,
                    })
                    .collect()
            }
            fn list(&self, path: &str) -> Result<Vec<Stat>, FsError> {
                self.inner.list(path)
            }
            fn write(&self, path: &str, bytes: &[u8], if_digest: &str) -> Result<String, FsError> {
                self.inner.write(path, bytes, if_digest)
            }
            fn delete(&self, path: &str, if_digest: &str) -> Result<(), FsError> {
                self.inner.delete(path, if_digest)
            }
        }

        let ws_root = "/ws_skel_cache_verify";
        let v1 = "pub struct Engine;\npub fn boot_v1(port: u16) -> u16 {\n    port\n}\n";
        let v2_same_len = "pub struct Engine;\npub fn boot_v2(port: u16) -> u16 {\n    port\n}\n";
        assert_eq!(v1.len(), v2_same_len.len());

        let fs = DigestVerifyingFs::new(
            MemFs::new(&[("/ws_skel_cache_verify/src/engine.rs", v1)]),
            false,
        );
        let warm = RwLock::new(WorkspaceCodeSearch::new(ws_root).unwrap());
        warm.write()
            .unwrap()
            .index_workspace(&fs.inner, None)
            .unwrap();

        let args = CodeSearchArgs {
            mode: Some("skeleton".into()),
            query: "src/engine.rs".into(),
            ..Default::default()
        };

        // Call 1 (cold): reads and parses once.
        let (hits0, parses0) = skeleton_cache_counters();
        let cold = RwLock::new(WorkspaceCodeSearch::new(ws_root).unwrap());
        let first = run_code_search(
            &cold,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s1",
            None,
            Some(ws_root),
        )
        .expect("cold call succeeds");
        let warm_done = run_code_search(
            &warm,
            &CodeSearchCache::default(),
            &args,
            &fs.inner,
            "s1",
            None,
            Some(ws_root),
        )
        .expect("warm call succeeds");
        assert_eq!(first.text, warm_done.text);
        assert_eq!(first.blocks, warm_done.blocks);
        assert_eq!(first.truncated, warm_done.truncated);
        let (hits1, parses1) = skeleton_cache_counters();
        assert_eq!(hits1, hits0, "cold call should miss skeleton cache");
        assert_eq!(parses1, parses0 + 1, "cold call should parse once");
        let reads_after_first = fs.reads.load(Ordering::Relaxed);
        assert_eq!(reads_after_first, 1);

        // Call 2 (repeat, empty stat.digest): verify_digests confirms Same with ZERO reads and ZERO parses.
        let second = run_code_search(
            &cold,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s1",
            None,
            Some(ws_root),
        )
        .expect("cached verify_digests call succeeds");
        assert_eq!(second.text, first.text);
        assert_eq!(second.blocks, first.blocks);
        assert_eq!(second.truncated, first.truncated);
        let (hits2, parses2) = skeleton_cache_counters();
        assert_eq!(hits2, hits1 + 1, "repeat call must hit skeleton cache");
        assert_eq!(
            parses2, parses1,
            "repeat call must skip tree-sitter parsing"
        );
        assert_eq!(
            fs.reads.load(Ordering::Relaxed),
            reads_after_first,
            "verify_digests hit must perform zero file reads"
        );
        assert_eq!(fs.verifies.load(Ordering::Relaxed), 1);

        // Call 3 (repeat with stat.digest populated): hits cache directly from stat_batch with ZERO verify_digests and ZERO reads.
        fs.emit_stat_digest.store(true, Ordering::Relaxed);
        let third = run_code_search(
            &cold,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s1",
            None,
            Some(ws_root),
        )
        .expect("stat-digest cache hit succeeds");
        assert_eq!(third.text, first.text);
        assert_eq!(third.blocks, first.blocks);
        let (hits3, parses3) = skeleton_cache_counters();
        assert_eq!(hits3, hits2 + 1);
        assert_eq!(parses3, parses2);
        assert_eq!(fs.reads.load(Ordering::Relaxed), reads_after_first);
        assert_eq!(fs.verifies.load(Ordering::Relaxed), 1);

        // Edit file with identical byte length: immediately invalidates cache and renders boot_v2.
        fs.emit_stat_digest.store(false, Ordering::Relaxed);
        fs.inner
            .put("/ws_skel_cache_verify/src/engine.rs", v2_same_len);
        let edited = run_code_search(
            &cold,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s1",
            None,
            Some(ws_root),
        )
        .expect("post-edit skeleton succeeds");
        assert!(edited.text.contains("boot_v2"), "{}", edited.text);
        assert!(!edited.text.contains("boot_v1"), "{}", edited.text);
        let (_, parses4) = skeleton_cache_counters();
        assert_eq!(parses4, parses3 + 1, "edited file must re-parse");

        // Policy deny, .gitignore addition, and lowered max_file_bytes still reject the cached file.
        let deny_policy = ReadPolicy {
            read_denies: vec![format!("{ws_root}/src/**")],
            ..Default::default()
        };
        let denied_out = run_code_search(
            &cold,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s1",
            Some(&deny_policy),
            Some(ws_root),
        )
        .expect("policy-denied call returns no-match");
        assert!(
            denied_out
                .text
                .starts_with("No matching readable files found for skeleton."),
            "{}",
            denied_out.text
        );
        assert!(!denied_out.text.contains("boot_v2"));

        fs.inner
            .put("/ws_skel_cache_verify/.gitignore", "src/engine.rs\n");
        let ignored_out = run_code_search(
            &cold,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s1",
            None,
            Some(ws_root),
        )
        .expect("gitignored call returns no-match");
        assert!(
            ignored_out
                .text
                .starts_with("No matching readable files found for skeleton."),
            "{}",
            ignored_out.text
        );
        assert!(!ignored_out.text.contains("boot_v2"));

        // Lower max_file_bytes rejects the cached file even when not ignored.
        fs.inner.put("/ws_skel_cache_verify/.gitignore", "");
        let tiny_cold = RwLock::new(WorkspaceCodeSearch::with_max_file_bytes(ws_root, 16).unwrap());
        let tiny_out = run_code_search(
            &tiny_cold,
            &CodeSearchCache::default(),
            &args,
            &fs,
            "s1",
            None,
            Some(ws_root),
        )
        .expect("oversized cap call returns no-match");
        assert!(
            tiny_out
                .text
                .starts_with("No matching readable files found for skeleton."),
            "{}",
            tiny_out.text
        );
        assert!(!tiny_out.text.contains("boot_v2"));
    }

    #[test]
    fn cached_indexless_skeleton_respects_varying_budgets_and_symlink_swap() {
        let ws_root = "/ws_skel_cache_budget";
        let alpha_body = "pub struct Alpha;\npub fn alpha_one() {}\npub fn alpha_two() {}\n";
        let beta_body = "pub fn beta_one() {}\npub fn beta_two() {}\n";
        let files = [
            ("/ws_skel_cache_budget/src/alpha.rs", alpha_body),
            ("/ws_skel_cache_budget/src/beta.rs", beta_body),
        ];
        let mem = MemFs::new(&files);
        let warm = RwLock::new(WorkspaceCodeSearch::new(ws_root).unwrap());
        warm.write().unwrap().index_workspace(&mem, None).unwrap();

        let cold = RwLock::new(WorkspaceCodeSearch::new(ws_root).unwrap());
        // Populate cache with full outline, then query with tight limit and max_bytes budgets.
        for args in [
            CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/alpha.rs src/beta.rs".into(),
                ..Default::default()
            },
            CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/alpha.rs src/beta.rs".into(),
                limit: Some(1),
                ..Default::default()
            },
            CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/alpha.rs src/beta.rs".into(),
                max_bytes: Some(120),
                ..Default::default()
            },
        ] {
            let cold_done = run_code_search(
                &cold,
                &CodeSearchCache::default(),
                &args,
                &mem,
                "s1",
                None,
                Some(ws_root),
            )
            .unwrap();
            let warm_done = run_code_search(
                &warm,
                &CodeSearchCache::default(),
                &args,
                &mem,
                "s1",
                None,
                Some(ws_root),
            )
            .unwrap();
            assert_eq!(cold_done.text, warm_done.text, "text mismatch for {args:?}");
            assert_eq!(
                cold_done.blocks, warm_done.blocks,
                "blocks mismatch for {args:?}"
            );
            assert_eq!(
                cold_done.truncated, warm_done.truncated,
                "truncated mismatch for {args:?}"
            );
        }

        // Swapping the previously cached path for a symlink escape must still reject it.
        let escaped_fs = MemFs::new(&files)
            .with_links(&[("/ws_skel_cache_budget/src/alpha.rs", "/outside/escaped.rs")]);
        let escaped_out = run_code_search(
            &cold,
            &CodeSearchCache::default(),
            &CodeSearchArgs {
                mode: Some("skeleton".into()),
                query: "src/alpha.rs".into(),
                ..Default::default()
            },
            &escaped_fs,
            "s1",
            None,
            Some(ws_root),
        )
        .unwrap();
        assert!(
            escaped_out
                .text
                .starts_with("No matching readable files found for skeleton."),
            "{}",
            escaped_out.text
        );
        assert!(!escaped_out.text.contains("alpha_one"));
    }

    #[test]
    fn skeleton_file_cache_enforces_entry_and_byte_lru_bounds() {
        use super::super::skeleton::{CachedFileOutline, SkeletonFileCache};

        let make = |lines: usize, approx_bytes: usize| {
            Arc::new(CachedFileOutline {
                raw_len: approx_bytes,
                text_len: approx_bytes,
                total_lines: lines,
                symbol_lines: vec![format!("  L1 fn f{lines}: fn f{lines}() {{}}")],
                approx_bytes,
            })
        };

        // Entry cap evicts least-recently-used key.
        let mut cache = SkeletonFileCache::new(2, 1024, 2);
        cache.insert_outline("a.rs".into(), [1u8; 32], make(1, 100));
        cache.insert_outline("b.rs".into(), [2u8; 32], make(2, 100));
        assert!(cache.get_outline("a.rs", &[1u8; 32]).is_some());
        cache.insert_outline("c.rs".into(), [3u8; 32], make(3, 100));
        assert!(cache.get_outline("a.rs", &[1u8; 32]).is_some());
        assert!(cache.get_outline("b.rs", &[2u8; 32]).is_none());
        assert!(cache.get_outline("c.rs", &[3u8; 32]).is_some());

        // Byte cap evicts older entries until new entry fits, and skips oversized single entries.
        let mut byte_cache = SkeletonFileCache::new(16, 250, 16);
        byte_cache.insert_outline("x.rs".into(), [10u8; 32], make(1, 100));
        byte_cache.insert_outline("y.rs".into(), [11u8; 32], make(2, 100));
        byte_cache.insert_outline("z.rs".into(), [12u8; 32], make(3, 120));
        assert!(byte_cache.get_outline("x.rs", &[10u8; 32]).is_none());
        assert!(byte_cache.get_outline("y.rs", &[11u8; 32]).is_some());
        assert!(byte_cache.get_outline("z.rs", &[12u8; 32]).is_some());
        byte_cache.insert_outline("huge.rs".into(), [13u8; 32], make(4, 300));
        assert!(byte_cache.get_outline("huge.rs", &[13u8; 32]).is_none());
        assert!(byte_cache.get_outline("y.rs", &[11u8; 32]).is_some());
    }
}
