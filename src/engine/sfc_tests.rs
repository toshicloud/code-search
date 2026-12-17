//! Unit tests for zero-grammar source-mapped SFC extraction (`.astro`, `.vue`, `.svelte`)
//! and `ast::analyze_file` / `ast::is_parseable_path` integration.

use super::*;
use crate::engine::ast::{AstLang, analyze_file, is_parseable_path};

#[test]
fn sfc_path_detection_does_not_alter_ast_lang_from_path() {
    for path in ["src/Page.astro", "src/App.vue", "src/Widget.svelte", "DIR/COMP.ASTRO"] {
        assert!(is_sfc_path(path), "{path}");
        assert!(is_parseable_path(path), "{path}");
        assert_eq!(AstLang::from_path(path), None, "{path}");
    }
    assert!(!is_sfc_path("src/app.tsx"));
    assert!(is_parseable_path("src/app.tsx"));
    assert!(!is_parseable_path("Cargo.toml"));
}

#[test]
fn astro_frontmatter_script_template_expr_bom_crlf_and_multibyte_map_exact_lines() {
    let src = concat!(
        "\u{FEFF}---\r\n",
        "import { formatDate, helper } from './utils';\r\n",
        "import Badge from './Badge.tsx';\r\n",
        "const emoji = '🐶界';\r\n",
        "const re = /'/;\r\n",
        "export function pageTitle() { return emoji; }\r\n",
        "---\r\n",
        "<!-- ignoredComment() -->\r\n",
        "<style>.a { content: \"{fake()}\"; }</style>\r\n",
        "<main>\r\n",
        "  <Badge prop={helper()} />\r\n",
        "  <p>{formatDate(item)}</p>\r\n",
        "  <script is:raw>rawIgnored();</script>\r\n",
        "  <script type=\"application/ld+json\">{\"fn\": \"jsonIgnored()\"}</script>\r\n",
        "  <script>\r\n",
        "    function bootClient() {\r\n",
        "      helper();\r\n",
        "    }\r\n",
        "  </script>\r\n",
        "</main>\r\n",
    );

    let doc = extract_sfc("src/pages/index.astro", src).expect("astro doc");
    assert_eq!(doc.dialect, SfcDialect::Astro);
    assert!(doc.fail_open.is_empty(), "{:?}", doc.fail_open);
    assert_eq!(doc.scripts.len(), 2);
    assert!(doc.scripts[0].is_frontmatter);
    assert_eq!(doc.scripts[0].start_line, 2);
    assert_eq!(doc.scripts[1].start_line, 15);

    let analysis = analyze_file("src/pages/index.astro", src);
    let sym_lines: Vec<(&str, usize, usize)> = analysis
        .symbols
        .iter()
        .map(|s| (s.def.name.as_str(), s.def.start_line, s.def.end_line))
        .collect();
    assert_eq!(sym_lines, [("pageTitle", 6, 6), ("bootClient", 16, 18)]);

    let import_names: Vec<(&str, usize)> = analysis
        .imports
        .iter()
        .map(|i| (i.local_name.as_str(), i.line))
        .collect();
    assert!(import_names.contains(&("formatDate", 2)), "{import_names:?}");
    assert!(import_names.contains(&("helper", 2)), "{import_names:?}");
    assert!(import_names.contains(&("Badge", 3)), "{import_names:?}");

    let call_lines: Vec<(&str, usize)> = analysis
        .refs
        .iter()
        .filter(|r| r.is_call)
        .map(|r| (r.target_name.as_str(), r.line))
        .collect();
    assert!(call_lines.contains(&("Badge", 11)), "{call_lines:?}");
    assert!(call_lines.contains(&("helper", 11)), "{call_lines:?}");
    assert!(call_lines.contains(&("formatDate", 12)), "{call_lines:?}");
    assert!(call_lines.contains(&("helper", 17)), "{call_lines:?}");
    assert!(!call_lines.iter().any(|(n, _)| *n == "ignoredComment" || *n == "rawIgnored" || *n == "fake"));

    // Confirm `enclosing_symbol` inside the second `<script>` points to `bootClient` (index 1, not 0).
    let client_call = analysis
        .refs
        .iter()
        .find(|r| r.target_name == "helper" && r.line == 17)
        .expect("client script call");
    assert_eq!(client_call.enclosing_symbol, Some(1));
}

#[test]
fn vue_multi_script_same_line_mustache_and_directives_preserve_exact_lines() {
    let src = concat!(
        "<script lang=\"ts\">import { saveItem } from './api';</script>\r\n",
        "<script setup lang=\"ts\">\r\n",
        "import { formatLabel, getItems } from './api';\r\n",
        "const label = formatLabel('hi');\r\n",
        "</script>\r\n",
        "<template>\r\n",
        "  <my-card :title=\"formatLabel(item)\" v-if=\"isReady()\">\r\n",
        "    <button @click=\"count++; saveItem()\" v-for=\"row in getItems()\">{{ renderRow(row) }}</button>\r\n",
        "  </my-card>\r\n",
        "</template>\r\n",
    );

    let doc = extract_sfc("src/App.vue", src).expect("vue doc");
    assert_eq!(doc.dialect, SfcDialect::Vue);
    assert!(doc.fail_open.is_empty(), "{:?}", doc.fail_open);
    assert_eq!(doc.scripts.len(), 2);
    assert_eq!(doc.scripts[0].start_line, 1);
    assert_eq!(doc.scripts[1].start_line, 2);

    let analysis = analyze_file("src/App.vue", src);
    let calls: Vec<(&str, usize)> = analysis
        .refs
        .iter()
        .filter(|r| r.is_call)
        .map(|r| (r.target_name.as_str(), r.line))
        .collect();
    assert!(calls.contains(&("formatLabel", 4)), "{calls:?}");
    assert!(calls.contains(&("MyCard", 7)), "{calls:?}");
    assert!(calls.contains(&("formatLabel", 7)), "{calls:?}");
    assert!(calls.contains(&("isReady", 7)), "{calls:?}");
    assert!(calls.contains(&("saveItem", 8)), "{calls:?}");
    assert!(calls.contains(&("getItems", 8)), "{calls:?}");
    assert!(calls.contains(&("renderRow", 8)), "{calls:?}");
}

#[test]
fn svelte_module_script_blocks_directives_and_regex_braces_map_exact_lines() {
    let src = concat!(
        "<script module lang=\"ts\">\n",
        "export function sharedHelper() { return 1; }\n",
        "</script>\n",
        "<script lang=\"ts\">\n",
        "import { computeTotal, tooltip, loadItems } from './actions';\n",
        "let count = 3;\n",
        "</script>\n",
        "<div use:tooltip>\n",
        "  {#if checkReady()}\n",
        "    {#each loadItems() as item (itemKey(item))}\n",
        "      {@const doubled = computeTotal(count)}\n",
        "      <span>{str.replace(/\\{|\\}/g, '')} {doubled}</span>\n",
        "    {/each}\n",
        "  {:else if fallbackCheck()}\n",
        "    <button on:click={handleClick}>Go</button>\n",
        "  {/if}\n",
        "</div>\n",
    );

    let doc = extract_sfc("src/Widget.svelte", src).expect("svelte doc");
    assert_eq!(doc.dialect, SfcDialect::Svelte);
    assert!(doc.fail_open.is_empty(), "{:?}", doc.fail_open);

    let analysis = analyze_file("src/Widget.svelte", src);
    assert_eq!(analysis.symbols.len(), 1);
    assert_eq!((analysis.symbols[0].def.name.as_str(), analysis.symbols[0].def.start_line), ("sharedHelper", 2));

    let calls: Vec<(&str, usize)> = analysis
        .refs
        .iter()
        .filter(|r| r.is_call)
        .map(|r| (r.target_name.as_str(), r.line))
        .collect();
    assert!(calls.contains(&("tooltip", 8)), "{calls:?}");
    assert!(calls.contains(&("checkReady", 9)), "{calls:?}");
    assert!(calls.contains(&("loadItems", 10)), "{calls:?}");
    assert!(calls.contains(&("itemKey", 10)), "{calls:?}");
    assert!(calls.contains(&("computeTotal", 11)), "{calls:?}");
    assert!(calls.contains(&("replace", 12)), "{calls:?}");
    assert!(calls.contains(&("fallbackCheck", 14)), "{calls:?}");
}

#[test]
fn fail_open_diagnostics_record_malformed_external_and_dynamic_bindings() {
    // 1. Unclosed Astro frontmatter
    let broken_astro = extract_sfc("src/Broken.astro", "---\nimport { a } from './a';\na();\n").unwrap();
    assert!(broken_astro.malformed);
    assert!(broken_astro.fail_open.iter().any(|f| f.kind == "unclosed_frontmatter" && f.line == 1));

    // 2. Astro set:html & external <script src>
    let astro_hazards = extract_sfc(
        "src/Haz.astro",
        "---\nconst h = '';\n---\n<script src=\"./ext.js\"></script>\n<Fragment set:html={h} />\n",
    )
    .unwrap();
    assert!(astro_hazards.fail_open.iter().any(|f| f.kind == "external_script" && f.line == 4));
    assert!(astro_hazards.fail_open.iter().any(|f| f.kind == "set:html" && f.line == 5));

    // 3. Vue v-html, v-on, v-bind, <component :is>, and unclosed <script>
    let vue_hazards = extract_sfc(
        "src/Haz.vue",
        "<template>\n  <div v-html=\"raw\" v-on=\"handlers\" v-bind=\"attrs\"></div>\n  <component :is=\"curr\" />\n</template>\n",
    )
    .unwrap();
    let kinds: Vec<(&str, usize)> = vue_hazards.fail_open.iter().map(|f| (f.kind, f.line)).collect();
    assert!(kinds.contains(&("v-html", 2)), "{kinds:?}");
    assert!(kinds.contains(&("v-on", 2)), "{kinds:?}");
    assert!(kinds.contains(&("v-bind", 2)), "{kinds:?}");
    assert!(kinds.contains(&("dynamic_component", 3)), "{kinds:?}");

    let unclosed_vue = extract_sfc("src/Unclosed.vue", "<script lang=\"ts\">\nfoo();\n").unwrap();
    assert!(unclosed_vue.malformed);
    assert!(unclosed_vue.fail_open.iter().any(|f| f.kind == "unclosed_script" && f.line == 1));

    // 4. Svelte {@html}, <svelte:component>, <svelte:element>, and unclosed expression
    let svelte_hazards = extract_sfc(
        "src/Haz.svelte",
        "<div>{@html raw}</div>\n<svelte:component this={Comp} />\n<svelte:element this={tag} />\n",
    )
    .unwrap();
    let skinds: Vec<(&str, usize)> = svelte_hazards.fail_open.iter().map(|f| (f.kind, f.line)).collect();
    assert!(skinds.contains(&("@html", 1)), "{skinds:?}");
    assert!(skinds.contains(&("svelte:component", 2)), "{skinds:?}");
    assert!(skinds.contains(&("svelte:element", 3)), "{skinds:?}");

    let unclosed_expr = extract_sfc("src/Bad.svelte", "<div>{foo(</div>\n").unwrap();
    assert!(unclosed_expr.malformed);
    assert!(unclosed_expr.fail_open.iter().any(|f| f.kind == "unclosed_expr" && f.line == 1));
}

#[test]
fn pre_textarea_void_tags_and_astro_jsx_expressions_extract_calls_cleanly() {
    // F1: `<pre>` and `<textarea>` are ordinary template markup (only `<style>` is raw CSS).
    let vue = concat!(
        "<script setup lang=\"ts\">import { target } from './lib';</script>\n",
        "<template>\n",
        "  <pre>{{ target() }}</pre>\n",
        "  <style>.a { content: \"{{ ignored() }}\"; }</style>\n",
        "</template>\n",
    );
    let vue_doc = extract_sfc("src/Pre.vue", vue).expect("vue doc");
    assert!(vue_doc.fail_open.is_empty(), "{:?}", vue_doc.fail_open);
    let vue_calls: Vec<(String, usize)> = analyze_file("src/Pre.vue", vue)
        .refs
        .into_iter()
        .filter(|r| r.is_call)
        .map(|r| (r.target_name, r.line))
        .collect();
    assert!(vue_calls.contains(&("target".into(), 3)), "{vue_calls:?}");
    assert!(!vue_calls.iter().any(|(n, _)| n == "ignored"), "{vue_calls:?}");

    // F3: Paired JSX tags inside Astro `{...}` (`</li>`, fragments, apostrophe in JSX text)
    // followed by another expression must NOT treat `</li>` as a regex start or drop the rest.
    let astro = concat!(
        "---\n",
        "const show = true;\n",
        "---\n",
        "<textarea>{fromTextarea()}</textarea>\n",
        "<pre>{fromPre()}</pre>\n",
        "{show && <link rel=\"stylesheet\" href={getHref()}>}\n",
        "{items.map(item => <li>don't break {format(item)}</li>)}\n",
        "{<p>Don't forget<br>{afterVoid()}</p>}\n",
        "<p>{afterLoop()}</p>\n",
    );
    let doc = extract_sfc("src/Jsx.astro", astro).expect("astro doc");
    assert!(!doc.malformed, "{:?}", doc.fail_open);
    assert!(doc.fail_open.is_empty(), "{:?}", doc.fail_open);
    let analysis = analyze_file("src/Jsx.astro", astro);
    let calls: Vec<(String, usize)> = analysis
        .refs
        .into_iter()
        .filter(|r| r.is_call)
        .map(|r| (r.target_name, r.line))
        .collect();
    assert!(calls.contains(&("fromTextarea".into(), 4)), "{calls:?}");
    assert!(calls.contains(&("fromPre".into(), 5)), "{calls:?}");
    assert!(calls.contains(&("getHref".into(), 6)), "{calls:?}");
    assert!(calls.contains(&("format".into(), 7)), "{calls:?}");
    assert!(calls.contains(&("afterVoid".into(), 8)), "{calls:?}");
    assert!(calls.contains(&("afterLoop".into(), 9)), "{calls:?}");

    // Whitespace-only Vue `v-for` alias while editing must fail open without panicking.
    let incomplete_vfor = "<template><li v-for=\"  in rows\"></li></template>\n";
    let vfor_doc = extract_sfc("src/Edit.vue", incomplete_vfor).expect("vue doc");
    assert!(vfor_doc.malformed);
    assert!(vfor_doc.fail_open.iter().any(|f| f.kind == "malformed_v_for" && f.line == 1));
    let _ = analyze_file("src/Edit.vue", incomplete_vfor);
}

#[test]
fn svelte_and_vue_binding_default_initializers_extract_calls() {
    // F2: Binding defaults in Svelte `#each` and Vue `#default` / `v-for` execute their initializers.
    let svelte = concat!(
        "<script lang=\"ts\">import { target } from './lib';</script>\n",
        "{#each rows as { value = target() }}{value}{/each}\n",
    );
    let svelte_analysis = analyze_file("src/Each.svelte", svelte);
    assert!(
        svelte_analysis.refs.iter().any(|r| r.is_call && r.target_name == "target" && r.line == 2),
        "{:?}",
        svelte_analysis.refs
    );

    let vue = concat!(
        "<script setup lang=\"ts\">import { slotDefault, forDefault } from './lib';</script>\n",
        "<template>\n",
        "  <Card #default=\"{ value = slotDefault() }\">{{ value }}</Card>\n",
        "  <li v-for=\"({ item = forDefault() }, idx) in rows\">{{ item }}</li>\n",
        "</template>\n",
    );
    let vue_analysis = analyze_file("src/Bind.vue", vue);
    assert!(
        vue_analysis.refs.iter().any(|r| r.is_call && r.target_name == "slotDefault" && r.line == 3),
        "{:?}",
        vue_analysis.refs
    );
    assert!(
        vue_analysis.refs.iter().any(|r| r.is_call && r.target_name == "forDefault" && r.line == 4),
        "{:?}",
        vue_analysis.refs
    );
}
