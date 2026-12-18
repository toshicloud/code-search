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
