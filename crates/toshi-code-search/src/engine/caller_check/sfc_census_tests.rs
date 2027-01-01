//! Soundness and coordinate-preservation tests for SFC caller-check census
//! (`.astro`, `.vue`, `.svelte`).

use std::collections::HashSet;

use super::*;
use crate::engine::graph::GraphCaps;

fn run_census(files: &[(&str, &str)], target_file: &str, target_sym: &str) -> CallerCheckReport {
    let mut index = CodeSearchIndex::new();
    for &(path, content) in files {
        assert!(index.upsert_file(path, content), "upsert {path}");
    }
    let symbols = index.symbols_in(target_file);
    let symbol = symbols
        .iter()
        .find(|s| s.name == target_sym)
        .unwrap_or_else(|| panic!("symbol {target_sym} in {target_file}: {symbols:?}"));
    let reported = index.symbol_graph(target_file, symbol, GraphCaps::TRACE, |_| true);
    let allowed: HashSet<&str> = files.iter().map(|(p, _)| *p).collect();
    census(index.graph_view(&Default::default()), None, target_file, symbol, &reported, &allowed, files.iter().copied())
}

#[test]
fn astro_frontmatter_expr_component_comments_and_plain_html_certify_complete() {
    let files = [
        (
            "src/footer.ts",
            "export function siteFooter(): string {\r\n  return 'home';\r\n}\r\n",
        ),
        (
            "src/Badge.tsx",
            "export function Badge(): string {\r\n  return 'ok';\r\n}\r\n",
        ),
        (
            "src/pages/index.astro",
            concat!(
                "\u{FEFF}---\r\n",
                "import { siteFooter } from '../footer';\r\n",
                "import { Badge } from '../Badge';\r\n",
                "// siteFooter() mentioned in frontmatter comment\r\n",
                "const prefix = '🐶';\r\n",
                "---\r\n",
                "<!-- siteFooter() mentioned in HTML comment -->\r\n",
                "<main class=\"siteFooter\">\r\n",
                "  <p>Plain text mentioning siteFooter and Badge</p>\r\n",
                "  <Badge />\r\n",
                "  <footer>{prefix + siteFooter()}</footer>\r\n",
                "</main>\r\n",
            ),
        ),
    ];

    let footer_report = run_census(&files, "src/footer.ts", "siteFooter");
    assert!(footer_report.complete, "expected complete Astro caller_check: {footer_report:?}");
    assert_eq!(footer_report.total_open_sites, 0);
    assert_eq!(footer_report.unverified_files, 0);

    let badge_report = run_census(&files, "src/Badge.tsx", "Badge");
    assert!(badge_report.complete, "expected complete Astro <Badge /> check: {badge_report:?}");
    assert_eq!(badge_report.total_open_sites, 0);
}

#[test]
fn vue_script_setup_same_line_and_template_directives_certify_complete() {
    let files = [
        (
            "src/api.ts",
            "export function saveItem(): void {}\r\nexport function formatLabel(s: string): string { return s; }\r\n",
        ),
        (
            "src/App.vue",
            concat!(
                "<script lang=\"ts\">import { saveItem } from './api';</script>\r\n",
                "<script setup lang=\"ts\">\r\n",
                "import { formatLabel } from './api';\r\n",
                "const label = formatLabel('hi');\r\n",
                "</script>\r\n",
                "<template>\r\n",
                "  <!-- saveItem() in comment -->\r\n",
                "  <p>Uses saveItem and formatLabel</p>\r\n",
                "  <button @click=\"saveItem()\">{{ label }}</button>\r\n",
                "</template>\r\n",
            ),
        ),
    ];

    let save_report = run_census(&files, "src/api.ts", "saveItem");
    assert!(save_report.complete, "expected complete Vue @click check: {save_report:?}");
    assert_eq!(save_report.total_open_sites, 0);

    let fmt_report = run_census(&files, "src/api.ts", "formatLabel");
    assert!(fmt_report.complete, "expected complete Vue script setup check: {fmt_report:?}");
    assert_eq!(fmt_report.total_open_sites, 0);
}

#[test]
fn svelte_script_expr_and_use_directive_certify_complete() {
    let files = [
        (
            "src/actions.ts",
            "export function computeTotal(n: number): number { return n; }\nexport function tooltip(node: unknown): void {}\n",
        ),
        (
            "src/Widget.svelte",
            concat!(
                "<script lang=\"ts\">\n",
                "import { computeTotal, tooltip } from './actions';\n",
                "let count = 3;\n",
                "</script>\n",
                "<div use:tooltip>{computeTotal(count)}</div>\n",
            ),
        ),
    ];

    let compute_report = run_census(&files, "src/actions.ts", "computeTotal");
    assert!(compute_report.complete, "expected complete Svelte expr check: {compute_report:?}");

    let tooltip_report = run_census(&files, "src/actions.ts", "tooltip");
    assert!(tooltip_report.complete, "expected complete Svelte use:tooltip check: {tooltip_report:?}");
}

#[test]
fn unlisted_sfc_caller_stays_open_at_exact_crlf_line() {
    let mut index = CodeSearchIndex::new();
    let api = "export function saveItem(): void {}\r\n";
    let vue = "<script setup lang=\"ts\">\r\nimport { saveItem } from './api';\r\n</script>\r\n<template>\r\n  <button @click=\"saveItem()\">go</button>\r\n</template>\r\n";
    assert!(index.upsert_file("src/api.ts", api));
    assert!(index.upsert_file("src/App.vue", vue));
    let symbol = &index.symbols_in("src/api.ts")[0];
    // Simulate a graph that failed to report the caller.
    let empty_reported = SymbolGraph::default();
    let allowed = HashSet::from(["src/api.ts", "src/App.vue"]);
    let report = census(
        index.graph_view(&Default::default()), None,
        "src/api.ts",
        symbol,
        &empty_reported,
        &allowed,
        [("src/api.ts", api), ("src/App.vue", vue)],
    );
    assert!(!report.complete, "unreported Vue @click caller must stay open: {report:?}");
    assert_eq!(report.frontier.len(), 1, "{report:?}");
    assert_eq!(report.frontier[0].path, "src/App.vue");
    assert_eq!(report.frontier[0].line, 5);
    assert_eq!(report.frontier[0].reason, FrontierReason::UnaccountedCall);
}

#[test]
fn malformed_external_and_dynamic_sfc_constructs_fail_open_never_complete() {
    let cases: &[(&str, &str, &str, usize)] = &[
        // 1. Unclosed Astro frontmatter
        (
            "src/Broken.astro",
            "---\nimport { targetFn } from './lib';\ntargetFn();\n",
            "unclosed astro frontmatter",
            1,
        ),
        // 2. Astro set:html
        (
            "src/SetHtml.astro",
            "---\nimport { targetFn } from './lib';\nconst raw = `<button>${targetFn()}</button>`;\n---\n<Fragment set:html={raw} />\n",
            "astro set:html",
            5,
        ),
        // 3. Vue external <script src>
        (
            "src/Ext.vue",
            "<script src=\"./ext.ts\"></script>\n<template><button @click=\"targetFn()\">go</button></template>\n",
            "vue external script",
            1,
        ),
        // 4. Vue v-html
        (
            "src/VHtml.vue",
            "<script setup lang=\"ts\">\nimport { targetFn } from './lib';\nconst html = targetFn();\n</script>\n<template><div v-html=\"html\"></div></template>\n",
            "vue v-html",
            5,
        ),
        // 5. Vue <component :is>
        (
            "src/DynComp.vue",
            "<script setup lang=\"ts\">\nimport { targetFn } from './lib';\nconst c = targetFn();\n</script>\n<template><component :is=\"c\" /></template>\n",
            "vue dynamic component",
            5,
        ),
        // 6. Svelte {@html}
        (
            "src/Raw.svelte",
            "<script lang=\"ts\">\nimport { targetFn } from './lib';\n</script>\n<div>{@html targetFn()}</div>\n",
            "svelte @html",
            4,
        ),
        // 7. Svelte <svelte:component>
        (
            "src/Dyn.svelte",
            "<script lang=\"ts\">\nimport { targetFn } from './lib';\nconst C = targetFn();\n</script>\n<svelte:component this={C} />\n",
            "svelte:component",
            5,
        ),
        // 8. Unhandled inline DOM onclick attribute outside extracted blocks (soundness net)
        (
            "src/InlineOnclick.astro",
            "---\nimport { targetFn } from './lib';\n---\n<button onclick=\"targetFn()\">go</button>\n",
            "inline onclick soundness net",
            4,
        ),
    ];

    for &(sfc_path, sfc_src, label, expected_line) in cases {
        let report = run_census(
            &[
                ("src/lib.ts", "export function targetFn(): string { return 'ok'; }\n"),
                (sfc_path, sfc_src),
            ],
            "src/lib.ts",
            "targetFn",
        );
        assert!(
            !report.complete,
            "{label} must NEVER falsely report complete: {report:?}"
        );
        assert!(
            report
                .frontier
                .iter()
                .any(|s| s.path == sfc_path && s.line == expected_line && s.reason == FrontierReason::MacroOrUnparsed),
            "{label}: expected MacroOrUnparsed at {sfc_path}:{expected_line}, got {report:?}"
        );
    }
}

#[test]
fn pre_binding_defaults_and_astro_jsx_loops_certify_and_catch_unlisted_callers() {
    // F1: Vue `<template><pre>{{ target() }}</pre></template>` both certifies complete when reported
    // and stays open (`UnaccountedCall`) if omitted from the reported graph.
    let lib = "export function target(): string { return 'ok'; }\n";
    let vue_pre = "<script setup lang=\"ts\">\nimport { target } from './lib';\n</script>\n<template><pre>{{ target() }}</pre></template>\n";
    let pre_ok = run_census(&[("src/lib.ts", lib), ("src/Pre.vue", vue_pre)], "src/lib.ts", "target");
    assert!(pre_ok.complete, "Vue <pre> call should be reported and complete: {pre_ok:?}");

    let mut idx = CodeSearchIndex::new();
    assert!(idx.upsert_file("src/lib.ts", lib));
    assert!(idx.upsert_file("src/Pre.vue", vue_pre));
    let sym = &idx.symbols_in("src/lib.ts")[0];
    let allowed = HashSet::from(["src/lib.ts", "src/Pre.vue"]);
    let pre_missed = census(
        idx.graph_view(&Default::default()), None,
        "src/lib.ts",
        sym,
        &SymbolGraph::default(),
        &allowed,
        [("src/lib.ts", lib), ("src/Pre.vue", vue_pre)],
    );
    assert!(!pre_missed.complete, "omitted Vue <pre> call must NOT be complete: {pre_missed:?}");
    assert_eq!(pre_missed.frontier[0].line, 4);
    assert_eq!(pre_missed.frontier[0].reason, FrontierReason::UnaccountedCall);

    // F2: Svelte `#each` and Vue `#default` binding default initializers certify complete when
    // reported and catch omitted callers (never silently excluded as non-executable).
    let svelte_each = "<script lang=\"ts\">\nimport { target } from './lib';\nconst rows = [{}];\n</script>\n{#each rows as { value = target() }}{value}{/each}\n";
    let each_ok = run_census(&[("src/lib.ts", lib), ("src/Each.svelte", svelte_each)], "src/lib.ts", "target");
    assert!(each_ok.complete, "Svelte #each default initializer should be complete: {each_ok:?}");

    let vue_slot = "<script setup lang=\"ts\">\nimport { target } from './lib';\n</script>\n<template>\n  <Card #default=\"{ value = target() }\">{{ value }}</Card>\n</template>\n";
    let slot_ok = run_census(&[("src/lib.ts", lib), ("src/Slot.vue", vue_slot)], "src/lib.ts", "target");
    assert!(slot_ok.complete, "Vue #default binding default should be complete: {slot_ok:?}");

    let mut bind_idx = CodeSearchIndex::new();
    assert!(bind_idx.upsert_file("src/lib.ts", lib));
    assert!(bind_idx.upsert_file("src/Each.svelte", svelte_each));
    assert!(bind_idx.upsert_file("src/Slot.vue", vue_slot));
    let sym = &bind_idx.symbols_in("src/lib.ts")[0];
    let allowed = HashSet::from(["src/lib.ts", "src/Each.svelte", "src/Slot.vue"]);
    let bind_missed = census(
        bind_idx.graph_view(&Default::default()), None,
        "src/lib.ts",
        sym,
        &SymbolGraph::default(),
        &allowed,
        [("src/lib.ts", lib), ("src/Each.svelte", svelte_each), ("src/Slot.vue", vue_slot)],
    );
    assert!(!bind_missed.complete, "omitted binding defaults must NOT be complete: {bind_missed:?}");
    assert!(
        bind_missed
            .frontier
            .iter()
            .any(|s| s.path == "src/Each.svelte" && s.line == 5 && s.reason == FrontierReason::UnaccountedCall),
        "{bind_missed:?}"
    );
    assert!(
        bind_missed
            .frontier
            .iter()
            .any(|s| s.path == "src/Slot.vue" && s.line == 5 && s.reason == FrontierReason::UnaccountedCall),
        "{bind_missed:?}"
    );

    let bad_slot = "<script setup lang=\"ts\">\nimport { target } from './lib';\n</script>\n<template>\n  <Card #default=\"{ value = target( }\">{{ value }}</Card>\n</template>\n";
    let bad_slot_report = run_census(&[("src/lib.ts", lib), ("src/BadSlot.vue", bad_slot)], "src/lib.ts", "target");
    assert!(!bad_slot_report.complete, "unparseable binding default must fail open: {bad_slot_report:?}");
    assert!(
        bad_slot_report
            .frontier
            .iter()
            .any(|s| s.path == "src/BadSlot.vue" && s.line == 5 && s.reason == FrontierReason::MacroOrUnparsed),
        "{bad_slot_report:?}"
    );

    // F3: Astro paired JSX element inside `{items.map(item => <li>{format(item)}</li>)}`
    // followed by a second expression `{after()}` certifies both callers complete.
    let helpers = "export function format(x: string): string { return x; }\nexport function after(): string { return 'done'; }\n";
    let astro_loop = concat!(
        "---\n",
        "import { format, after } from './helpers';\n",
        "const items = ['a'];\n",
        "---\n",
        "<ul>{items.map(item => <li>don't break {format(item)}</li>)}</ul>\n",
        "<p>{after()}</p>\n",
    );
    let fmt_ok = run_census(&[("src/helpers.ts", helpers), ("src/List.astro", astro_loop)], "src/helpers.ts", "format");
    assert!(fmt_ok.complete, "Astro JSX loop call should certify complete: {fmt_ok:?}");
    let after_ok = run_census(&[("src/helpers.ts", helpers), ("src/List.astro", astro_loop)], "src/helpers.ts", "after");
    assert!(after_ok.complete, "Astro expr after JSX loop should certify complete: {after_ok:?}");

    // Astro JSX text containing an apostrophe before a void tag (`<br>`) normalizes cleanly and certifies complete.
    let astro_apostrophe_void = concat!(
        "---\n",
        "import { target } from './lib';\n",
        "---\n",
        "{<p>Don't forget<br>{target()}</p>}\n",
    );
    let void_ok = run_census(
        &[("src/lib.ts", lib), ("src/Void.astro", astro_apostrophe_void)],
        "src/lib.ts",
        "target",
    );
    assert!(void_ok.complete, "Astro apostrophe + void tag should certify complete: {void_ok:?}");

    // Whitespace-only Vue `v-for` alias fails open cleanly without panicking.
    let incomplete_vue = "<script setup lang=\"ts\">import { target } from './lib';</script>\n<template><li v-for=\"  in target()\"></li></template>\n";
    let incomplete_report = run_census(
        &[("src/lib.ts", lib), ("src/Incomplete.vue", incomplete_vue)],
        "src/lib.ts",
        "target",
    );
    assert!(!incomplete_report.complete, "incomplete v-for must fail open: {incomplete_report:?}");
    assert!(
        incomplete_report
            .frontier
            .iter()
            .any(|s| s.path == "src/Incomplete.vue" && s.line == 2 && s.reason == FrontierReason::MacroOrUnparsed),
        "{incomplete_report:?}"
    );
}
