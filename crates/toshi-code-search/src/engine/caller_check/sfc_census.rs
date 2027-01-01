//! Sound caller-check census for source-mapped `.astro`, `.vue`, and `.svelte` SFC files.
//!
//! Parses each extracted script/frontmatter block and template expression with tree-sitter,
//! classifies every target/alias identifier via [`Census::classify`] at its remapped 1-based SFC
//! line, checks component/directive tags against reported graph edges, and fails open on dynamic
//! bindings, external scripts, malformed SFC syntax, or any word-level mention falling outside
//! both extracted executable blocks and known non-executable spans.

use std::collections::BTreeMap;
use std::ops::Range;

use tree_sitter::{Node, Parser};

use super::set_aside::MentionStatus;
use super::{
    Census, FileScan, FrontierReason, MAX_PARSE_BYTES, NAME_KINDS, ast_langs, interpolations,
};
use crate::engine::ast::{AstLang, Ctx, start_line};
use crate::engine::sfc::{self, SfcDocument};

pub(super) fn scan_sfc_file(
    census: &Census<'_>,
    parser: &mut Parser,
    doc_path: &str,
    content: &str,
    targets: &[&str],
    report: &mut FileScan,
) {
    let mentions = word_mentions(content, targets);
    if mentions.is_empty() {
        return;
    }
    let starts = sfc::line_starts(content);
    if content.len() > MAX_PARSE_BYTES {
        report.unverified_files += 1;
        for (start, _) in mentions {
            report.open(sfc::line_at(&starts, start), FrontierReason::MacroOrUnparsed);
        }
        return;
    }

    let Some(doc) = sfc::extract_sfc(doc_path, content) else {
        report.unverified_files += 1;
        for (start, _) in mentions {
            report.open(sfc::line_at(&starts, start), FrontierReason::MacroOrUnparsed);
        }
        return;
    };

    let mut open: BTreeMap<usize, FrontierReason> = BTreeMap::new();

    // 1. Fail-open hazards: malformed SFCs, external `<script src>`, and dynamic template bindings
    //    (`set:html`, `v-html`, `v-on`, `v-bind`, `<component :is>`, `{@html}`, `<svelte:component>`,
    //    `<svelte:element>`) must never certify complete when the file mentions a target or alias.
    if !doc.fail_open.is_empty() {
        if doc.malformed
            || doc
                .fail_open
                .iter()
                .any(|h| matches!(h.kind, "external_script" | "unsupported_script_lang" | "unsupported_template_lang"))
        {
            report.unverified_files += 1;
        }
        for hazard in &doc.fail_open {
            open.entry(hazard.line).or_insert(FrontierReason::MacroOrUnparsed);
        }
    }

    // 2. Scan extracted inline `<script>` and frontmatter blocks with exact 1-based line offsets.
    for block in &doc.scripts {
        let Some(slice) = content.get(block.byte_start..block.byte_end) else {
            continue;
        };
        if !targets.iter().any(|t| slice.contains(t)) {
            continue;
        }
        let tree = super::parse_cache::parse_cached(block.lang, slice, || {
            parser.reset();
            let parsed = parser
                .set_language(&block.lang.grammar())
                .ok()
                .and_then(|()| parser.parse(slice, None));
            parser.reset();
            parsed
        });
        let Some(tree) = tree else {
            report.transient = true;
            report.unverified_files += 1;
            open.entry(block.start_line)
                .or_insert(FrontierReason::UnreadableOrDrifted);
            continue;
        };
        let ctx = Ctx {
            src: slice.as_bytes(),
            lang: block.lang,
            header: false,
        };
        scan_tree(
            census,
            &ctx,
            doc_path,
            tree.root_node(),
            targets,
            |node| block.start_line + start_line(node) - 1,
            &mut open,
            report,
        );
    }

    // 3. Scan extracted template expressions (`{...}`, `{{...}}`, Vue directives, Svelte blocks).
    for expr in &doc.expressions {
        let Some(slice) = content.get(expr.byte_start..expr.byte_end) else {
            continue;
        };
        if !targets.iter().any(|t| slice.contains(t)) {
            continue;
        }
        let Some(parsed) = sfc::parse_sfc_expression(parser, content, expr, doc.dialect) else {
            report.transient = true;
            let start_idx = mentions.partition_point(|&(ms, _)| ms < expr.byte_start);
            for &(ms, _) in &mentions[start_idx..] {
                if ms >= expr.byte_end {
                    break;
                }
                open.entry(sfc::line_at(&starts, ms))
                    .or_insert(FrontierReason::MacroOrUnparsed);
            }
            continue;
        };
        let ctx = Ctx {
            src: parsed.virtual_src.as_bytes(),
            lang: AstLang::Tsx,
            header: false,
        };
        scan_tree(
            census,
            &ctx,
            doc_path,
            parsed.tree.root_node(),
            targets,
            |node| parsed.map_line(node.start_byte(), &starts).unwrap_or(expr.start_line),
            &mut open,
            report,
        );
    }

    // 4. Check extracted component tags (`<Badge />`, `<UI.Card />`, `<my-card />`) and Svelte
    //    callable directives (`use:tooltip`, `transition:fade`) against reported graph edges.
    for comp in &doc.component_refs {
        if !targets.contains(&comp.name.as_str()) {
            continue;
        }
        if let std::collections::btree_map::Entry::Vacant(slot) = open.entry(comp.line) {
            if census.reported.contains(&(doc_path, comp.line)) {
                continue;
            }
            if let Some(recv) = comp.receiver.as_deref()
                && Some(recv) != census.container
                && census
                    .graph
                    .is_known_type(recv, &census.symbol.name, &|p: &str| census.allowed.contains(p))
            {
                continue;
            }
            slot.insert(if comp.receiver.is_some() {
                FrontierReason::DynamicReceiver
            } else {
                FrontierReason::UnaccountedCall
            });
        }
    }

    // 5. Soundness net: any word-level mention falling outside all extracted blocks, component
    //    refs, and known non-executable spans (e.g. `onclick="target()"`, unknown directives, or
    //    syntax after a parse error) fails open as `MacroOrUnparsed`.
    let covered = merged_covered_spans(&doc);
    for (ms, me) in mentions {
        if !is_covered(&covered, ms, me) {
            open.entry(sfc::line_at(&starts, ms))
                .or_insert(FrontierReason::MacroOrUnparsed);
        }
    }

    for (line, reason) in open {
        report.open(line, reason);
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_tree(
    census: &Census<'_>,
    ctx: &Ctx<'_>,
    doc_path: &str,
    root: Node<'_>,
    targets: &[&str],
    map_line: impl Fn(Node<'_>) -> usize,
    open: &mut BTreeMap<usize, FrontierReason>,
    report: &mut FileScan,
) {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    let mut children = Vec::new();
    let mut found = Vec::new();
    while let Some(node) = stack.pop() {
        if ast_langs::is_opaque(node.kind()) {
            interpolations(node, &mut found);
            stack.extend(found.drain(..).rev());
            continue;
        }
        if NAME_KINDS.contains(&node.kind()) && targets.contains(&ctx.text(node)) {
            let line = map_line(node);
            if let std::collections::btree_map::Entry::Vacant(slot) = open.entry(line) {
                match classify_sfc_node(census, ctx, doc_path, node, line) {
                    MentionStatus::Accounted => {}
                    MentionStatus::SetAside => report.set_aside_count += 1,
                    MentionStatus::Open(reason) => {
                        slot.insert(reason);
                    }
                }
            }
        }
        cursor.reset(node);
        if cursor.goto_first_child() {
            loop {
                children.push(cursor.node());
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }
        stack.extend(children.drain(..).rev());
    }
}

/// Classify a node inside an SFC script or TSX template expression, treating JSX element tags
/// (`<Badge />`, `<Badge>...</Badge>`) as component render calls before delegating to [`Census::classify`].
fn classify_sfc_node(
    census: &Census<'_>,
    ctx: &Ctx<'_>,
    doc_path: &str,
    node: Node<'_>,
    line: usize,
) -> MentionStatus {
    if let Some(parent) = node.parent() {
        match parent.kind() {
            "jsx_opening_element" | "jsx_self_closing_element"
                if parent.child_by_field_name("name") == Some(node) =>
            {
                return if census.reported.contains(&(doc_path, line)) {
                    MentionStatus::Accounted
                } else {
                    MentionStatus::Open(FrontierReason::UnaccountedCall)
                };
            }
            "jsx_closing_element" if parent.child_by_field_name("name") == Some(node) => {
                // Closing tag `</Badge>` pairs with its opening tag; do not double-flag it as a value use.
                return MentionStatus::Accounted;
            }
            _ => {}
        }
    }
    census.classify(ctx, doc_path, node, line)
}

/// Find every ASCII-word-bounded occurrence `(byte_start, byte_end)` of any target in `content`.
fn word_mentions(content: &str, targets: &[&str]) -> Vec<(usize, usize)> {
    let bytes = content.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut out = Vec::new();
    for &word in targets {
        if word.is_empty() {
            continue;
        }
        for (start, _) in content.match_indices(word) {
            let end = start + word.len();
            let before = start.checked_sub(1).map(|j| bytes[j]);
            let after = bytes.get(end).copied();
            if !before.is_some_and(is_word) && !after.is_some_and(is_word) {
                out.push((start, end));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn merged_covered_spans(doc: &SfcDocument) -> Vec<Range<usize>> {
    let mut spans: Vec<Range<usize>> = Vec::with_capacity(
        doc.scripts.len() + doc.expressions.len() + doc.component_refs.len() + doc.non_exec_spans.len(),
    );
    for b in &doc.scripts {
        if b.byte_start < b.byte_end {
            spans.push(b.byte_start..b.byte_end);
        }
    }
    for e in &doc.expressions {
        if e.byte_start < e.byte_end {
            spans.push(e.byte_start..e.byte_end);
        }
    }
    for c in &doc.component_refs {
        if c.byte_start < c.byte_end {
            spans.push(c.byte_start..c.byte_end);
        }
    }
    for s in &doc.non_exec_spans {
        if s.start < s.end {
            spans.push(s.clone());
        }
    }
    spans.sort_unstable_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = merged.last_mut()
            && span.start <= last.end
        {
            last.end = last.end.max(span.end);
        } else {
            merged.push(span);
        }
    }
    merged
}

fn is_covered(merged: &[Range<usize>], start: usize, end: usize) -> bool {
    let idx = merged.partition_point(|r| r.start <= start);
    idx > 0 && merged[idx - 1].end >= end
}
