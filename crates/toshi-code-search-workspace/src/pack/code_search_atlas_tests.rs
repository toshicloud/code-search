use super::super::{format_code_search, trace};
use super::*;
use crate::ReadPolicy;
use crate::pack::fs::test_fs::MemFs;

fn workspace(files: &[(String, String)]) -> (MemFs, WorkspaceCodeSearch) {
    let fs = MemFs::from_owned(files);
    let mut search = WorkspaceCodeSearch::new("/ws").unwrap();
    search.index_workspace(&fs, None).unwrap();
    (fs, search)
}

fn files() -> Vec<(String, String)> {
    [
        ("/ws/Cargo.toml", "[package]\nname = 'service'\n"),
        (
            "/ws/src/main.rs",
            "fn main() { boot_server(); }\nfn boot_server() { router.route(\"/ping\", ping); }\n",
        ),
        ("/ws/src/lib.rs", "pub fn ping() {}\n"),
        (
            "/ws/web/index.ts",
            "export function client() { return fetch('/ping'); }\n",
        ),
        ("/ws/web/package.json", "{\"name\":\"client\"}"),
    ]
    .into_iter()
    .map(|(p, s)| (p.into(), s.into()))
    .collect()
}

fn atlas(
    query: &str,
    prefix: Option<&str>,
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
) -> String {
    let args = CodeSearchArgs {
        mode: Some("atlas".into()),
        query: query.into(),
        path_prefix: prefix.map(str::to_owned),
        ..Default::default()
    };
    format_code_search(search, &args, &[], scope)
}

#[test]
fn empty_query_maps_languages_manifests_buckets_entrypoints_and_contracts() {
    let (fs, search) = workspace(&files());
    let scope = Scope::new(None, &[], None, &fs);
    let out = atlas("", None, &search, &scope);
    for expected in [
        "5 admitted files",
        "rs: 2",
        "ts: 1",
        "Rust/Cargo: Cargo.toml",
        "JS/Node: web/package.json",
        "Directory Map:",
        "src/: 2",
        "web/: 2",
        "Entrypoints & Key Hubs:",
        "src/main.rs",
        "boot_server",
        "Key Cross-Boundary Contracts:",
        "Route /ping defines: src/main.rs:2 reads: web/index.ts:1",
    ] {
        assert!(out.contains(expected), "missing {expected} in {out}");
    }
    assert!(out.find("src/: 2") < out.find("web/: 2"));
    assert_eq!(out, atlas("", None, &search, &scope));
}

#[test]
fn query_filters_paths_case_insensitively_or_explains_fallback() {
    let (fs, search) = workspace(&files());
    let scope = Scope::new(None, &[], None, &fs);
    let focused = atlas("WeB", None, &search, &scope);
    assert!(
        focused.contains("web/index.ts") && !focused.contains("main.rs"),
        "{focused}"
    );
    let fallback = atlas("unknown_folder", None, &search, &scope);
    assert!(
        fallback.contains("No matching paths") && fallback.contains("main.rs"),
        "{fallback}"
    );
}

#[test]
fn prefix_policy_and_gone_constrain_all_counts_not_just_detail_lines() {
    let mut inputs = files();
    let policy = ReadPolicy {
        read_denies: vec!["/ws/src/private".into()],
        ..Default::default()
    };
    inputs.push((
        "/ws/src/private/app.py".into(),
        "os.getenv('PRIVATE_KEY')".into(),
    ));
    inputs.push(("/ws/src/gone.ts".into(), "fetch('/missing')".into()));
    let (fs, search) = workspace(&inputs);
    let gone = ["src/gone.ts".into()];
    let scope = Scope::new(Some("src"), &gone, Some(&policy), &fs);
    let out = atlas("", Some("src"), &search, &scope);
    assert!(
        out.contains("for src — 2 admitted files") && out.contains("Languages: rs: 2\n"),
        "{out}"
    );
    assert!(out.contains("src/main.rs"), "{out}");
    for forbidden in [
        "private",
        "PRIVATE_KEY",
        "py:",
        "gone",
        "missing",
        "web",
        "Cargo.toml",
        "ts: 1",
    ] {
        assert!(!out.contains(forbidden), "{forbidden} in {out}");
    }
    let (clean_fs, clean) = workspace(&inputs[1..3]);
    let clean_scope = Scope::new(Some("src"), &[], None, &clean_fs);
    assert_eq!(out, atlas("", Some("src"), &clean, &clean_scope));
}

#[test]
fn broad_unicode_workspace_is_bounded_and_sanitized() {
    let mut inputs = Vec::new();
    for i in 0..80 {
        let path = format!("/ws/服务{i}{}/main.rs", "模".repeat(34));
        let body = format!(
            "fn main() {{ router.route(\"/接口{i}{}\", get); }}\nfn handler_{i}() {{}}\n",
            "路".repeat(35)
        );
        inputs.push((path, body));
    }
    let (fs, search) = workspace(&inputs);
    let scope = Scope::new(None, &[], None, &fs);
    let out = format_atlas(
        &search,
        &CodeSearchArgs::default(),
        "子\u{202e}目录",
        &scope,
    );
    assert!(
        out.contains("80 admitted files") && out.contains("服务"),
        "{out}"
    );
    assert!(out.contains("子目录") && !out.contains('\u{202e}'));
    assert!(out.len() <= ATLAS_MAX_BYTES && out.ends_with('\n'));
    let mut long = "行文\n".repeat(700);
    super::super::cut_to_lines(&mut long, ATLAS_MAX_BYTES);
    assert!(long.len() <= ATLAS_MAX_BYTES && long.ends_with('\n'));
}

#[test]
fn a_destination_without_mode_selects_trace() {
    let (fs, search) = workspace(&files());
    let scope = Scope::new(None, &[], None, &fs);
    let args = CodeSearchArgs {
        query: "boot_server".into(),
        to: Some("ping".into()),
        ..Default::default()
    };
    let hits = search.search(&args.query, 5);
    scope.read_back_as_indexed(&hits);
    let out = format_code_search(&search, &args, &hits, &scope);
    assert!(out.contains("boot_server"), "{out}");
    assert_eq!(
        out,
        trace::format_trace(&search, &hits, &args.query, "", &scope)
    );
}
