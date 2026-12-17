//! Unit and integration tests for TypeScript `tsconfig`/`jsconfig`/`package.json` resolution,
//! barrel re-export chains, namespace calls, and base-shard parity.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use super::GraphCaps;
use super::ts_paths::{MAX_CONFIG_BYTES, TsPathIndex, is_ts_config_path, strip_jsonc};
use crate::engine::ast::{ImportEntry, analyze_file};
use crate::engine::{CodeSearchIndex, SymbolDef};
use crate::shard_store::{IndexShardStore, ShardBytes};

const ALL: fn(&str) -> bool = |_| true;

#[derive(Default)]
struct MemShardStore(Mutex<HashMap<String, Vec<u8>>>);

impl IndexShardStore for MemShardStore {
    fn load_shard(&self, key: &str) -> Option<ShardBytes> {
        self.0.lock().ok()?.get(key).map(|v| Arc::new(v.clone()) as ShardBytes)
    }
    fn store_shard(&self, key: &str, bytes: &[u8]) -> Option<ShardBytes> {
        self.0.lock().ok()?.insert(key.to_owned(), bytes.to_vec());
        Some(Arc::new(bytes.to_vec()) as ShardBytes)
    }
}

fn resolve_with(configs: &[(&str, &str)], files: &[&str], importer: &str, spec: &str) -> Option<String> {
    let mut index = TsPathIndex::default();
    for (path, content) in configs {
        index.upsert(path, Some(content));
    }
    let set: HashSet<&str> = files.iter().copied().collect();
    index.resolve(importer, spec, |p| set.contains(p))
}

fn index_files(files: &[(&str, &str)]) -> CodeSearchIndex {
    let mut idx = CodeSearchIndex::new();
    for (path, content) in files {
        assert!(idx.upsert_file(*path, content), "failed to index {path}");
    }
    idx
}

fn def_in(idx: &CodeSearchIndex, path: &str, name: &str) -> SymbolDef {
    idx.symbols_in(path).iter().find(|s| s.name == name).cloned().unwrap_or_else(|| panic!("no {name} in {path}"))
}

#[test]
fn recognizes_ts_config_paths_and_strips_jsonc() {
    assert!(is_ts_config_path("tsconfig.json"));
    assert!(is_ts_config_path("apps/web/tsconfig.base.json"));
    assert!(is_ts_config_path("apps/web/tsconfig.app.jsonc"));
    assert!(is_ts_config_path("jsconfig.json"));
    assert!(is_ts_config_path("packages/ui/package.json"));
    assert!(!is_ts_config_path("src/config.json"));
    assert!(!is_ts_config_path("src/tsconfig.ts"));

    let raw = "\u{FEFF}{\n  // leading\n  \"compilerOptions\": {\n    /* block */\n    \"paths\": {\n      \"@/*\": [\"./src/*\",],\n      \"@url\": [\"http://example.com /* keep */ // keep\",],\n      \"@esc\": [\"a \\\" // keep \\\\\",], // eol\n    },\n  },\n}\n";
    let val: serde_json::Value = serde_json::from_str(&strip_jsonc(raw)).expect("valid stripped JSON");
    assert_eq!(val["compilerOptions"]["paths"]["@/*"][0], "./src/*");
    assert_eq!(val["compilerOptions"]["paths"]["@url"][0], "http://example.com /* keep */ // keep");
    assert_eq!(val["compilerOptions"]["paths"]["@esc"][0], "a \" // keep \\");
}

#[test]
fn tsconfig_paths_wildcards_fallbacks_base_url_and_exact_precedence() {
    let tsconfig = r#"{
        // JSONC comments + trailing commas
        "compilerOptions": {
            "baseUrl": ".",
            "paths": {
                "@/*": ["./override/*", "./src/*",],
                "@/special": ["./src/custom/exact.ts",],
                "@/utils/*": ["./src/deep-utils/*",],
            },
        },
    }"#;
    let files = [
        "src/app.ts",
        "src/foo.ts",
        "override/bar.ts",
        "src/bar.ts",
        "src/custom/exact.ts",
        "src/special.ts",
        "src/deep-utils/fmt.ts",
        "src/utils/fmt.ts",
        "src/shared/index.ts",
    ];
    assert_eq!(resolve_with(&[("tsconfig.json", tsconfig)], &files, "src/app.ts", "@/foo").as_deref(), Some("src/foo.ts"));
    assert_eq!(resolve_with(&[("tsconfig.json", tsconfig)], &files, "src/app.ts", "@/bar").as_deref(), Some("override/bar.ts"));
    assert_eq!(resolve_with(&[("tsconfig.json", tsconfig)], &files, "src/app.ts", "@/special").as_deref(), Some("src/custom/exact.ts"));
    assert_eq!(resolve_with(&[("tsconfig.json", tsconfig)], &files, "src/app.ts", "@/utils/fmt").as_deref(), Some("src/deep-utils/fmt.ts"));
    assert_eq!(resolve_with(&[("tsconfig.json", tsconfig)], &files, "src/app.ts", "src/shared").as_deref(), Some("src/shared/index.ts"));
}

#[test]
fn tsconfig_extends_array_declaring_dir_and_empty_paths_override() {
    let base = r#"{ "compilerOptions": { "paths": { "@root/*": ["packages/core/src/*"] } } }"#;
    let child = r#"{ "extends": "../../tsconfig.base", "compilerOptions": {} }"#;
    let files = ["apps/web/src/page.ts", "packages/core/src/auth.ts", "src/utils.ts", "packages/child/app.ts"];
    assert_eq!(
        resolve_with(&[("tsconfig.base.json", base), ("apps/web/tsconfig.json", child)], &files, "apps/web/src/page.ts", "@root/auth").as_deref(),
        Some("packages/core/src/auth.ts")
    );
    let root_alias = r#"{ "compilerOptions": { "paths": { "@/*": ["src/*"] } } }"#;
    let child_empty = r#"{ "extends": "../../tsconfig.json", "compilerOptions": { "paths": {} } }"#;
    assert_eq!(
        resolve_with(&[("tsconfig.json", root_alias), ("packages/child/tsconfig.json", child_empty)], &files, "packages/child/app.ts", "@/utils"),
        None
    );
    let clear = r#"{ "compilerOptions": { "paths": {} } }"#;
    let merged = r#"{ "extends": ["./tsconfig.a.json", "./tsconfig.clear.json"] }"#;
    assert_eq!(
        resolve_with(&[("tsconfig.a.json", root_alias), ("tsconfig.clear.json", clear), ("tsconfig.json", merged)], &files, "src/utils.ts", "@/utils"),
        None
    );
}

#[test]
fn tsconfig_cycle_depth_cap_and_invalid_child_blocks_parent() {
    let files = ["src/a.ts", "packages/bad/app.ts"];
    let cyc_a = r#"{ "extends": "./tsconfig.b.json", "compilerOptions": { "paths": { "@/*": ["src/*"] } } }"#;
    let cyc_b = r#"{ "extends": "./tsconfig.json" }"#;
    assert_eq!(resolve_with(&[("tsconfig.json", cyc_a), ("tsconfig.b.json", cyc_b)], &files, "src/a.ts", "@/a"), None);

    let chain_cfgs: Vec<(String, String)> = (0..10)
        .map(|i| {
            let path = if i == 0 { "tsconfig.json".to_owned() } else { format!("tsconfig.p{i}.json") };
            let body = if i == 9 {
                r#"{ "compilerOptions": { "paths": { "@/*": ["src/*"] } } }"#.to_owned()
            } else {
                format!(r#"{{ "extends": "./tsconfig.p{}.json" }}"#, i + 1)
            };
            (path, body)
        })
        .collect();
    let refs: Vec<(&str, &str)> = chain_cfgs.iter().map(|(p, b)| (p.as_str(), b.as_str())).collect();
    assert_eq!(resolve_with(&refs, &files, "src/a.ts", "@/a"), None);

    let good_root = r#"{ "compilerOptions": { "paths": { "@/*": ["src/*"] } } }"#;
    assert_eq!(resolve_with(&[("tsconfig.json", good_root), ("packages/bad/tsconfig.json", "{ broken")], &files, "packages/bad/app.ts", "@/a"), None);

    let mut index = TsPathIndex::default();
    index.upsert("tsconfig.json", Some(good_root));
    let oversized = format!(r#"{{"compilerOptions":{{"paths":{{"@/*":["src/*"]}}}},"pad":"{}"}}"#, "x".repeat(MAX_CONFIG_BYTES));
    assert!(oversized.len() > MAX_CONFIG_BYTES);
    index.upsert("packages/bad/tsconfig.json", Some(&oversized));
    assert_eq!(index.resolve("packages/bad/app.ts", "@/a", |p| files.contains(&p)), None);
    index.remove("packages/bad/tsconfig.json");
    assert_eq!(index.resolve("packages/bad/app.ts", "@/a", |p| files.contains(&p)).as_deref(), Some("src/a.ts"));
}

#[test]
fn workspace_package_exports_conditionals_null_block_and_hash_imports() {
    let pkg_ui = r#"{
        "name": "@acme/ui",
        "exports": {
            ".": { "types": "./src/index.ts", "import": "./dist/index.js", "default": "./dist/index.cjs" },
            "./button": { "import": "./src/button.ts", "types": "./src/button.d.ts" },
            "./private": { "import": null, "default": "./src/private.ts" },
            "./*": "./src/sub/*.ts",
            "./internal/*": null
        }
    }"#;
    let pkg_short = r#"{ "name": "short-pkg", "exports": "./src/entry.ts" }"#;
    let pkg_root = r##"{
        "name": "@acme/root",
        "imports": {
            "#internal/*": "./src/internal/*.ts",
            "#env": { "import": "./src/env.ts", "default": "./dist/env.js" },
            "#blocked/*": null
        }
    }"##;
    let pkg_nested_no_imports = r#"{ "name": "@acme/sub" }"#;
    let files = [
        "src/app.ts",
        "src/internal/crypto.ts",
        "src/env.ts",
        "src/blocked/x.ts",
        "packages/sub/src/child.ts",
        "packages/ui/src/index.ts",
        "packages/ui/src/button.ts",
        "packages/ui/src/button.d.ts",
        "packages/ui/src/private.ts",
        "packages/ui/src/sub/modal.ts",
        "packages/ui/src/internal/secret.ts",
        "packages/short/src/entry.ts",
    ];
    let configs = [
        ("package.json", pkg_root),
        ("packages/sub/package.json", pkg_nested_no_imports),
        ("packages/ui/package.json", pkg_ui),
        ("packages/short/package.json", pkg_short),
    ];
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "@acme/ui").as_deref(), Some("packages/ui/src/index.ts"));
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "@acme/ui/button").as_deref(), Some("packages/ui/src/button.ts"));
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "@acme/ui/modal").as_deref(), Some("packages/ui/src/sub/modal.ts"));
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "short-pkg").as_deref(), Some("packages/short/src/entry.ts"));
    // Conditional `"import": null` blocks `"default"` fallthrough; `null` wildcard and traversal also block.
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "@acme/ui/private"), None);
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "@acme/ui/internal/secret"), None);
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "@acme/ui/../../short/src/entry"), None);
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "short-pkg/src/entry"), None);
    // `#imports` resolves from nearest `package.json`, and stops at a nearer `package.json` without `imports`.
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "#internal/crypto").as_deref(), Some("src/internal/crypto.ts"));
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "#env").as_deref(), Some("src/env.ts"));
    assert_eq!(resolve_with(&configs, &files, "src/app.ts", "#blocked/x"), None);
    assert_eq!(resolve_with(&configs, &files, "packages/sub/src/child.ts", "#internal/crypto"), None);
}

#[test]
fn js_emit_extension_maps_to_ts_source_and_index_files() {
    let files = ["src/app.ts", "src/utils.ts", "src/widget.tsx", "src/esm.mts", "src/cjs.cts", "src/dir/index.ts"];
    assert_eq!(resolve_with(&[], &files, "src/app.ts", "./utils.js").as_deref(), Some("src/utils.ts"));
    assert_eq!(resolve_with(&[], &files, "src/app.ts", "./widget.jsx").as_deref(), Some("src/widget.tsx"));
    assert_eq!(resolve_with(&[], &files, "src/app.ts", "./esm.mjs").as_deref(), Some("src/esm.mts"));
    assert_eq!(resolve_with(&[], &files, "src/app.ts", "./cjs.cjs").as_deref(), Some("src/cjs.cts"));
    assert_eq!(resolve_with(&[], &files, "src/app.ts", "./dir").as_deref(), Some("src/dir/index.ts"));
    assert_eq!(resolve_with(&[], &files, "src/app.ts", "./dir.js"), None);
}

#[test]
fn ast_extracts_js_ts_reexport_forms_and_keeps_regular_exports() {
    let src = "export { foo, bar as baz } from \"./mod\";\nexport * from \"./star\";\nexport * as ns from \"./ns\";\nexport function localFn() { return 1; }\n";
    let analysis = analyze_file("src/index.ts", src);
    assert_eq!(analysis.symbols.len(), 1);
    assert_eq!(analysis.symbols[0].def.name, "localFn");
    assert_eq!(
        analysis.imports,
        vec![
            ImportEntry { local_name: "foo".into(), imported_name: "foo".into(), module_path: "./mod".into(), is_reexport: true, line: 1 },
            ImportEntry { local_name: "baz".into(), imported_name: "bar".into(), module_path: "./mod".into(), is_reexport: true, line: 1 },
            ImportEntry { local_name: "*".into(), imported_name: "*".into(), module_path: "./star".into(), is_reexport: true, line: 2 },
            ImportEntry { local_name: "ns".into(), imported_name: "*".into(), module_path: "./ns".into(), is_reexport: true, line: 3 },
        ]
    );
}

#[test]
fn tsconfig_paths_and_barrel_chain_resolve_callers_and_callees() {
    let tsconfig = r#"{ "compilerOptions": { "paths": { "@/*": ["src/*"], }, }, }"#;
    let idx = index_files(&[
        ("tsconfig.json", tsconfig),
        ("src/utils/helper.ts", "export function helper() { return 1; }\n"),
        ("src/other/helper.ts", "export function helper() { return 2; }\n"),
        ("src/utils/index.ts", "export * from \"./helper\";\n"),
        ("src/app.ts", "import { helper } from \"@/utils\";\nexport function run() { return helper(); }\n"),
    ]);
    let g = idx.symbol_graph("src/utils/helper.ts", &def_in(&idx, "src/utils/helper.ts", "helper"), GraphCaps::TRACE, ALL);
    assert_eq!(g.callers.len(), 1, "{g:?}");
    assert_eq!(g.callers[0].path, "src/app.ts");
    assert!(g.callers[0].confidence >= 75, "{:?}", g.callers[0]);

    let other = idx.symbol_graph("src/other/helper.ts", &def_in(&idx, "src/other/helper.ts", "helper"), GraphCaps::TRACE, ALL);
    assert!(other.callers.is_empty(), "must not mis-attribute barrel import: {other:?}");

    let run = idx.symbol_graph("src/app.ts", &def_in(&idx, "src/app.ts", "run"), GraphCaps::TRACE, ALL);
    assert_eq!(run.callees.len(), 1, "{run:?}");
    assert_eq!(run.callees[0].path, "src/utils/helper.ts");
}

#[test]
fn multi_hop_aliased_barrel_explicit_shadowing_and_circular_barrel_terminate() {
    let idx = index_files(&[
        ("src/impl.ts", "export function coreParse(x: string) { return x.length; }\n"),
        ("src/star_dup.ts", "export function parse(x: string) { return 0; }\n"),
        ("src/mid.ts", "export { coreParse as parse } from \"./impl\";\nexport * from \"./star_dup\";\nexport * from \"./cycle_b\";\n"),
        ("src/cycle_b.ts", "export * from \"./mid\";\n"),
        ("src/public.ts", "export * from \"./mid\";\n"),
        ("src/app.ts", "import { parse } from \"./public\";\nexport function main() { return parse(\"hi\"); }\n"),
        ("src/unrelated.ts", "export function other() { return parse(\"no-import\"); }\n"),
    ]);
    let g = idx.symbol_graph("src/impl.ts", &def_in(&idx, "src/impl.ts", "coreParse"), GraphCaps::TRACE, ALL);
    let paths: Vec<&str> = g.callers.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"src/app.ts"), "expected caller through multi-hop aliased barrel: {g:?}");
    assert!(paths.contains(&"src/mid.ts"), "expected re-export site: {g:?}");
    assert!(!paths.contains(&"src/unrelated.ts"), "unimported alias call must not match: {g:?}");

    // Explicit `export { coreParse as parse }` shadows `export * from "./star_dup"`.
    let dup = idx.symbol_graph("src/star_dup.ts", &def_in(&idx, "src/star_dup.ts", "parse"), GraphCaps::TRACE, ALL);
    assert!(dup.callers.iter().all(|e| e.path != "src/app.ts"), "explicit export should shadow star export: {dup:?}");

    let main_g = idx.symbol_graph("src/app.ts", &def_in(&idx, "src/app.ts", "main"), GraphCaps::TRACE, ALL);
    assert!(
        main_g.callees.iter().any(|e| e.path == "src/impl.ts" && e.symbol.as_deref() == Some("coreParse")),
        "expected aliased barrel callee: {main_g:?}"
    );
}

#[test]
fn namespace_calls_receiver_precedence_aliased_sub_namespace_and_rejection() {
    let tsconfig = r#"{ "compilerOptions": { "paths": { "@/*": ["src/*"] } } }"#;
    let idx = index_files(&[
        ("tsconfig.json", tsconfig),
        ("src/utils/parse.ts", "export function parse(s: string) { return s.length; }\n"),
        ("src/utils/index.ts", "export * from \"./parse\";\nexport * as sub from \"./sub\";\n"),
        ("src/utils/sub.ts", "export function parse(s: string) { return 0; }\n"),
        ("src/other/index.ts", "export function parse(s: string) { return 99; }\n"),
        ("src/types.ts", "export class Utils { run() {} }\n"),
        (
            "src/app.ts",
            r#"import { parse } from "@/other";
import * as Utils from "@/utils";
import * as other from "@/other";
import * as ext from "external-pkg";
import { sub as api } from "@/utils";

export function useMatch() { return Utils.parse("a"); }
export function useOther() { return other.parse("b"); }
export function useExt() { return ext.parse("c"); }
export function useAliasedSub() { return api.parse("d"); }
export function useBare() { return parse("e"); }
"#,
        ),
    ]);
    // `Utils.parse("a")` must resolve via `Utils` (`@/utils`), NOT be hijacked by bare `import { parse } from "@/other"`.
    let g = idx.symbol_graph("src/utils/parse.ts", &def_in(&idx, "src/utils/parse.ts", "parse"), GraphCaps::TRACE, ALL);
    assert_eq!(g.callers.len(), 1, "only matching namespace should link: {g:?}");
    assert_eq!(g.callers[0].symbol.as_deref(), Some("useMatch"));
    assert!(g.callers[0].confidence >= 75, "{:?}", g.callers[0]);

    // `import { sub as api } from "@/utils"; api.parse("d")` resolves through `export * as sub from "./sub"`.
    let sub_g = idx.symbol_graph("src/utils/sub.ts", &def_in(&idx, "src/utils/sub.ts", "parse"), GraphCaps::TRACE, ALL);
    assert_eq!(sub_g.callers.len(), 1, "aliased export * as sub should link: {sub_g:?}");
    assert_eq!(sub_g.callers[0].symbol.as_deref(), Some("useAliasedSub"));

    // `src/other/index.ts::parse` gets `useOther` and `useBare`, NOT `useMatch` or `useExt`.
    let other_g = idx.symbol_graph("src/other/index.ts", &def_in(&idx, "src/other/index.ts", "parse"), GraphCaps::TRACE, ALL);
    let syms: Vec<Option<&str>> = other_g.callers.iter().map(|e| e.symbol.as_deref()).collect();
    assert!(syms.contains(&Some("useOther")) && syms.contains(&Some("useBare")), "{other_g:?}");
    assert!(!syms.contains(&Some("useMatch")) && !syms.contains(&Some("useExt")), "{other_g:?}");
}

#[test]
fn non_tsconfig_extends_exports_hash_imports_and_js_ext_match_before_and_after_sealing() {
    let pkg_ui = r#"{
        "name": "@acme/ui",
        "exports": { ".": { "types": "./src/index.ts", "import": "./dist/index.js" } }
    }"#;
    let pkg_app = r##"{
        "name": "@acme/app",
        "imports": { "#internal/*": "./src/internal/*.ts" }
    }"##;
    let mut idx = index_files(&[
        ("configs/base.json", r#"{ "compilerOptions": { "paths": { "@core/*": ["../packages/core/src/*"] } } }"#),
        ("tsconfig.json", r#"{ "extends": "./configs/base.json" }"#),
        ("packages/core/src/id.ts", "export function makeId() { return 1; }\n"),
        ("packages/ui/package.json", pkg_ui),
        ("packages/ui/src/index.ts", "export * from \"./button.js\";\n"),
        ("packages/ui/src/button.ts", "export function renderButton() { return \"ok\"; }\n"),
        ("apps/web/package.json", pkg_app),
        ("apps/web/src/internal/fmt.ts", "export function fmtLabel(s: string) { return s; }\n"),
        (
            "apps/web/src/page.ts",
            r##"import { makeId } from "@core/id";
import { renderButton } from "@acme/ui";
import { fmtLabel } from "#internal/fmt";
export function page() { makeId(); return fmtLabel(renderButton()); }
"##,
        ),
    ]);
    let check_edges = |index: &CodeSearchIndex| {
        for (path, sym) in [
            ("packages/core/src/id.ts", "makeId"),
            ("packages/ui/src/button.ts", "renderButton"),
            ("apps/web/src/internal/fmt.ts", "fmtLabel"),
        ] {
            let g = index.symbol_graph(path, &def_in(index, path, sym), GraphCaps::TRACE, ALL);
            assert!(
                g.callers.iter().any(|e| e.path == "apps/web/src/page.ts" && e.confidence >= 75),
                "expected caller for {path}::{sym}: {g:?}"
            );
        }
    };
    check_edges(&idx);
    let store = MemShardStore::default();
    assert!(idx.seal_to_shard(&store, "ts-w1d-parity"));
    assert!(idx.is_sealed());
    check_edges(&idx);
}

#[test]
fn child_empty_paths_override_prevents_false_tsconfig_match() {
    let idx = index_files(&[
        ("tsconfig.json", r#"{ "compilerOptions": { "paths": { "@/*": ["src/*"] } } }"#),
        ("packages/child/tsconfig.json", r#"{ "extends": "../../tsconfig.json", "compilerOptions": { "paths": {} } }"#),
        ("src/utils.ts", "export function helper() { return 1; }\n"),
        ("packages/child/app.ts", "import { helper } from \"@/utils\";\nexport function run() { return helper(); }\n"),
    ]);
    let g = idx.symbol_graph("src/utils.ts", &def_in(&idx, "src/utils.ts", "helper"), GraphCaps::TRACE, ALL);
    assert!(g.callers.is_empty(), "empty child paths: {{}} must shadow parent alias: {g:?}");
}
