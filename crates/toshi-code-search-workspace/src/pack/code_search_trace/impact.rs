//! `code_search`'s blast-radius views: `mode: "trace"`'s co-change line, a type's `impls:` line, a file's
//! blast radius, and the removed-symbol audit of a unified diff; and the names and detail a multi-symbol trace uses.
//!
//! Every path named is one [`Scope::allows`] and whose file reads back through the asking session's backend as
//! indexed ([`Scope::confirm`]); a path that doesn't is neither named nor counted in any total.

use std::collections::HashSet;

use super::super::super::fs::is_not_found;
use super::super::{LINE_BYTES, clip};
use super::{Scope, TOP_HIT_BODY_BYTES, ecosystem_of, verify_commands};
use crate::code_search::{
    CochangePeer, DEFAULT_MAX_SITES_PER_SYMBOL, FileDiff, MAX_ALSO_CHANGED, RemovedSymbolsReport,
    SearchHit, SurvivingSiteKind, SymbolDef, SymbolGraph, SymbolKind, SymbolLocation,
    WorkspaceCodeSearch,
};
use crate::pack::provenance::{
    Answer, MAX_REFERENCED_PATHS, PathRole, Provenance, RenderedBlock, distinct_paths,
};
use crate::test_reports::VerifyTarget;

/// Most dependents [`format_file_impact`] asks the index for, and most defined symbols it names.
const FILE_IMPACT_CAP: usize = 15;
/// Most removed symbols [`removed_symbols_report`] names whole.
const MAX_REMOVED_SHOWN: usize = 20;
/// Longest one comma-separated list line of a blast-radius or removed-symbol answer.
const LIST_BYTES: usize = 4 * LINE_BYTES;
/// Most dependents, and most related tests, [`format_file_impact`] reads back; past it the count is a floor.
const MAX_IMPACT_CONFIRM: usize = 60;
/// Most surviving sites per removed symbol [`removed_symbols`] asks for, and most of their files it reads back.
const MAX_REMOVED_CONFIRM_SITES_PER_SYMBOL: usize = 48;
const MAX_REMOVED_CONFIRM_PATHS: usize = 128;
pub(super) fn def_hit(found: SymbolLocation) -> SearchHit {
    SearchHit {
        path: found.path,
        score: 1.0,
        snippet: String::new(),
        snippet_start_line: found.def.start_line,
        snippet_end_line: found.def.end_line,
        total_lines: 0,
        is_test_file: found.is_test,
        matched_symbols: vec![found.def],
    }
}

/// The distinct symbol-like names of `query` (`parse`, `Foo::parse`, `Foo.parse()`), split on whitespace and
/// commas, at most [`MAX_TRACE_TOKENS`] of them.
pub(super) fn symbol_tokens(query: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for raw in query.split(|c: char| c.is_whitespace() || c == ',') {
        let token = raw.trim_end_matches([',', ';']).trim_end_matches("()");
        let symbolish = token
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '.'))
            && token.chars().any(|c| c.is_alphabetic() || c == '_');
        if symbolish
            && !tokens.iter().any(|known| known == token)
            && tokens.len() < MAX_TRACE_TOKENS
        {
            tokens.push(token.to_owned());
        }
    }
    tokens
}

/// How much of each definition a trace shows, by how many it shows: one with a 4 KiB body, its depth-2 callers,
/// call lines and verify commands; two or three with a 2 KiB body, depth-2 callers and shorter call lines; more
/// with a 1 KiB body and the 1-hop graph alone. Each keeps its `caller_check:` line.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Detail {
    Full,
    Medium,
    Outline,
}

impl Detail {
    pub(super) fn of(defs: usize) -> Self {
        match defs {
            0 | 1 => Detail::Full,
            2 | 3 => Detail::Medium,
            _ => Detail::Outline,
        }
    }

    pub(super) fn body_bytes(self) -> usize {
        match self {
            Detail::Full => TOP_HIT_BODY_BYTES,
            Detail::Medium => 2_048,
            Detail::Outline => 1_024,
        }
    }
}

/// One traced definition's lines in the parts [`Block::fit`] may trim, and its graph.
pub(super) struct Block {
    /// Its header and `impls:` line.
    pub(super) head: RenderedBlock,
    /// Its numbered symbol body lines.
    pub(super) body: String,
    /// Its graph lines and depth sections, each line with the files it names.
    pub(super) footer: Vec<(String, Provenance)>,
    pub(super) depth2: Vec<(String, Provenance)>,
    /// Phase 1 compact 1-line call-site headers (`  path:line | call line`).
    pub(super) compact_sites: RenderedBlock,
    /// Phase 2 multi-line context snippets (open-frontier first, then confirmed callers).
    pub(super) context_snippets: RenderedBlock,
    /// Step-down fallback holding ONLY open-frontier snippets so confirmed snippets drop first.
    pub(super) open_snippets_only: Option<RenderedBlock>,
    /// Protected `caller_check:` headline line.
    pub(super) caller_check: RenderedBlock,
    /// Reason-grouped open-frontier breakdown lines (trimmable before `compact_sites`).
    pub(super) frontier_details: RenderedBlock,
    /// Verify-command lines, dropped only where the block would name too many files.
    pub(super) verify: RenderedBlock,
    pub(super) graph: SymbolGraph,
}

/// Bytes of `footer`'s primary `callers:` line, or 0 where it has none: the floor [`Block::trim_to`] keeps.
pub(super) fn callers_line_len(footer: &[(String, Provenance)]) -> usize {
    footer
        .first()
        .filter(|(line, _)| line.starts_with("callers: "))
        .map_or(0, |(line, _)| line.len())
}

fn lines_len(lines: &[(String, Provenance)]) -> usize {
    lines.iter().map(|(line, _)| line.len()).sum()
}

impl Block {
    pub(super) fn len(&self) -> usize {
        self.parts().map(|part| part.text.len()).sum::<usize>()
            + self.body.len()
            + lines_len(&self.footer)
            + lines_len(&self.depth2)
    }

    fn parts(&self) -> impl Iterator<Item = &RenderedBlock> {
        [
            &self.head,
            &self.caller_check,
            &self.frontier_details,
            &self.verify,
            &self.compact_sites,
            &self.context_snippets,
        ]
        .into_iter()
    }

    /// Whether the block names more files than one answer may.
    fn too_many_paths(&self) -> bool {
        let lines = self.footer.iter().chain(&self.depth2).map(|(_, p)| p);
        distinct_paths(self.parts().map(|part| &part.provenance).chain(lines))
            > MAX_REFERENCED_PATHS
    }

    fn over(&self, room: usize) -> bool {
        self.len() > room || self.too_many_paths()
    }

    fn render(self) -> (RenderedBlock, SymbolGraph) {
        let mut out = self.head;
        let mut push = |part: RenderedBlock| {
            out.text.push_str(&part.text);
            out.provenance.absorb(part.provenance);
        };
        for line in self.footer.into_iter().chain(self.depth2) {
            push(line.into());
        }
        push(self.caller_check);
        push(self.frontier_details);
        push(self.verify);
        push((self.body, Provenance::default()).into());
        push(self.compact_sites);
        push(self.context_snippets);
        (out, self.graph)
    }

    /// The block in at most `room` bytes where it can be: multi-line context snippets drop first
    /// (confirmed snippets before open-frontier snippets), then open-frontier breakdown lines,
    /// then compact call-site lines, body lines, deepest graph levels, then footer lines last-first; its header,
    /// `caller_check:` headline and verify lines are kept whole.
    pub(super) fn fit(mut self, room: usize) -> (RenderedBlock, SymbolGraph) {
        self.trim_to(room, false);
        self.render()
    }

    /// Trimmed to `fair_cap` keeping the `callers:` line, then — where `allow_drop_callers_over_hard` and still
    /// over `hard_cap` — to `hard_cap` without that floor, so one definition cannot starve the ones after it.
    pub(super) fn fit_shared(
        mut self,
        fair_cap: usize,
        hard_cap: usize,
        allow_drop_callers_over_hard: bool,
    ) -> (RenderedBlock, SymbolGraph) {
        self.trim_to(fair_cap, true);
        if allow_drop_callers_over_hard && self.len() > hard_cap {
            self.trim_to(hard_cap, false);
        }
        self.render()
    }

    fn trim_to(&mut self, room: usize, keep_callers: bool) {
        if self.over(room)
            && let Some(open_only) = self.open_snippets_only.take()
        {
            self.context_snippets = open_only;
        }
        if self.over(room) {
            self.context_snippets = RenderedBlock::default();
        }
        if self.over(room) {
            self.frontier_details = RenderedBlock::default();
        }
        if self.over(room) {
            self.compact_sites = RenderedBlock::default();
        }
        if self.len() > room && !self.body.is_empty() {
            let target = self.body.len().saturating_sub(self.len() - room);
            let mut at = target.min(self.body.len());
            while at > 0 && !self.body.is_char_boundary(at) {
                at -= 1;
            }
            let keep = self.body[..at].rfind('\n').map_or(0, |nl| nl + 1);
            self.body.truncate(keep);
            if !self.body.is_empty() && !self.body.ends_with('\n') {
                self.body.push('\n');
            }
        }
        while self.over(room) && super::depth::trim_deepest_level(&mut self.depth2) {}
        if self.too_many_paths() {
            self.verify = RenderedBlock::default();
        }
        let floor = if keep_callers {
            callers_line_len(&self.footer)
        } else {
            0
        };
        while self.over(room) && lines_len(&self.footer) > floor {
            self.footer.pop();
        }
    }
}

/// Most names [`symbol_tokens`] takes from one query.
const MAX_TRACE_TOKENS: usize = 6;
/// Most files [`impls_line`] names, and most methods it names per `impl` block.
const MAX_IMPL_FILES: usize = 8;
const MAX_IMPL_METHODS: usize = 6;

/// `impls: path:start-end (method, ...), ...` for the struct, enum or trait `symbol`: the `impl` blocks of its
/// name in at most [`MAX_IMPL_FILES`] files `scope` admits whose file reads back through its backend as indexed,
/// each with the first [`MAX_IMPL_METHODS`] functions inside it. One line of at most [`LINE_BYTES`], empty where
/// there is none or `symbol` is no type.
pub(super) fn impls_line(
    search: &WorkspaceCodeSearch,
    symbol: &SymbolDef,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    if !matches!(
        symbol.kind,
        SymbolKind::Struct | SymbolKind::Enum | SymbolKind::Trait
    ) {
        return String::new();
    }
    let is_impl = |def: &SymbolDef| def.kind == SymbolKind::Impl && def.name == symbol.name;
    let files = search.impl_files_for(&symbol.name, MAX_IMPL_FILES, |rel| {
        scope.allows(search, rel)
    });
    scope.confirm(search, files.iter().map(String::as_str));
    let mut items = Vec::new();
    for rel in files
        .iter()
        .map(String::as_str)
        .filter(|rel| scope.read_back_ok(rel))
    {
        let symbols = search.symbols_in(rel);
        for block in symbols.iter().filter(|def| is_impl(def)) {
            let methods: Vec<&str> = symbols
                .iter()
                .filter(|def| {
                    def.kind == SymbolKind::Function
                        && (block.start_line..=block.end_line).contains(&def.start_line)
                })
                .map(|def| def.name.as_str())
                .take(MAX_IMPL_METHODS)
                .collect();
            items.push(format!(
                "{}:{}-{} ({})",
                scope.shown(PathRole::Evidence, under, rel),
                block.start_line,
                block.end_line,
                methods.join(", ")
            ));
        }
    }
    if items.is_empty() {
        return String::new();
    }
    format!(
        "{}\n",
        clip(&format!("impls: {}", items.join(", ")), LINE_BYTES)
    )
}

/// `label` and `items` joined by `, ` on one line of at most `limit` bytes: each item cut to [`LINE_BYTES`], the
/// items that don't fit (and the `hidden` the caller already left out) rolled up as `, ... +N more`; with the files the
/// items shown name.
pub(super) fn bounded_list(
    label: &str,
    items: &[(String, Provenance)],
    hidden: usize,
    limit: usize,
) -> (String, Provenance) {
    let mut line = String::from(label);
    let mut provenance = Provenance::default();
    let item_max = LINE_BYTES
        .min(limit.saturating_sub(label.len() + 20))
        .max(32);
    let mut shown = 0;
    for (item, paths) in items {
        let item = clip(item, item_max);
        let sep = if shown == 0 { "" } else { ", " };
        let more = format!(", ... +{} more", hidden + items.len() - shown - 1);
        if shown > 0 && line.len() + sep.len() + item.len() + more.len() > limit {
            break;
        }
        line.push_str(sep);
        line.push_str(&item);
        provenance.absorb(paths.clone());
        shown += 1;
    }
    let left = hidden + items.len() - shown;
    if left > 0 {
        line.push_str(&format!(", ... +{left} more"));
    }
    line.push('\n');
    (line, provenance)
}

/// `names` as list items that name no file.
fn unplaced(names: impl IntoIterator<Item = String>) -> Vec<(String, Provenance)> {
    names
        .into_iter()
        .map(|name| (name, Provenance::default()))
        .collect()
}

/// The `label` line of removed symbols that no surviving site is shown for, as a block naming the files they were
/// removed from.
fn removed_line<'a>(label: &str, removed: impl Iterator<Item = (&'a str, &'a str)>) -> Answer {
    let names: Vec<(String, Provenance)> = removed
        .map(|(name, path)| {
            let mut provenance = Provenance::default();
            provenance.note(PathRole::Primary, path);
            (name.to_owned(), provenance)
        })
        .collect();
    let (line, provenance) = bounded_list(label, &names, 0, LIST_BYTES);
    Answer::of(line, provenance)
}

/// The text of the 1-based `line` of the indexed file `path`.
pub(super) fn indexed_line(
    search: &WorkspaceCodeSearch,
    path: &str,
    line: usize,
) -> Option<String> {
    search
        .file_content(path)?
        .lines()
        .nth(line.checked_sub(1)?)
        .map(str::to_owned)
}

/// `also changed with: path (jaccard, Nx), ...` for `rel_path`: peers from git history that pass the Jaccard
/// count floors, were admitted by `scope`, and read back through its backend as indexed. Empty where no
/// history provider is attached or no peer qualifies, so the trace is unchanged.
pub(super) fn also_changed_line(
    search: &WorkspaceCodeSearch,
    rel_path: &str,
    under: &str,
    scope: &Scope<'_>,
) -> Option<(String, Provenance)> {
    let peers = search.also_changed_readable(rel_path, MAX_ALSO_CHANGED * 2, scope.policy, |p| {
        scope.allows(search, p)
    });
    format_also_changed_peers(search, peers, under, scope)
}

fn format_also_changed_peers(
    search: &WorkspaceCodeSearch,
    mut peers: Vec<CochangePeer>,
    under: &str,
    scope: &Scope<'_>,
) -> Option<(String, Provenance)> {
    if peers.is_empty() {
        return None;
    }
    scope.confirm(search, peers.iter().map(|p| p.path.as_str()));
    peers.retain(|p| scope.allows(search, &p.path) && scope.read_back_ok(&p.path));
    peers.truncate(MAX_ALSO_CHANGED);
    if peers.is_empty() {
        return None;
    }
    let items: Vec<(String, Provenance)> = peers
        .iter()
        .map(|p| {
            scope.capture(|| {
                let shown = scope.shown(PathRole::Evidence, under, &p.path);
                format!("{shown} ({:.2}, {}x)", p.jaccard, p.co_count)
            })
        })
        .collect();
    Some(bounded_list("also changed with: ", &items, 0, LIST_BYTES))
}

/// `raw` as a workspace-relative path: `\\` read as `/`, the workspace root or a leading `./` taken off. `None`
/// for an absolute path outside the root.
fn workspace_relative(search: &WorkspaceCodeSearch, raw: &str) -> Option<String> {
    let mut path = raw.replace('\\', "/");
    let root = search.workspace_root().trim_end_matches('/');
    if let Some(rest) = path
        .strip_prefix(root)
        .and_then(|rest| rest.strip_prefix('/'))
    {
        path = rest.to_owned();
    } else if path.starts_with('/') {
        return None;
    }
    while let Some(rest) = path.strip_prefix("./") {
        path = rest.to_owned();
    }
    (!path.is_empty()).then_some(path)
}

/// The indexed workspace file `query` names alone, at a path `scope` admits: as written, else below `under`.
fn resolve_indexed_file(
    search: &WorkspaceCodeSearch,
    query: &str,
    under: &str,
    scope: &Scope<'_>,
) -> Option<String> {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.contains('\n') {
        return None;
    }
    let rel = workspace_relative(search, trimmed)?;
    let mut candidates = vec![rel.clone()];
    if !under.is_empty() {
        candidates.push(format!("{}/{rel}", under.trim_end_matches('/')));
    }
    candidates
        .into_iter()
        .find(|rel| search.has_file(rel) && scope.allows(search, rel))
}

/// The file-level blast radius of the indexed file `query` names ([`resolve_indexed_file`]): its defined symbols,
/// the files that depend on it, their tests and the tests' verify commands. Every path named is one `scope` admits
/// whose file reads back through its backend as indexed; a dependent that doesn't is neither named nor counted.
/// `None` where `query` names no such file.
#[cfg(test)]
pub(in crate::pack::code_search) fn format_file_impact(
    search: &WorkspaceCodeSearch,
    query: &str,
    under: &str,
    scope: &Scope<'_>,
) -> Option<String> {
    file_impact(search, query, under, scope).map(|answer| answer.text())
}

/// [`format_file_impact`] as blocks: the file and its symbols, its dependents, its tests, and what changes with it.
pub(in crate::pack::code_search) fn file_impact(
    search: &WorkspaceCodeSearch,
    query: &str,
    under: &str,
    scope: &Scope<'_>,
) -> Option<Answer> {
    let rel = resolve_indexed_file(search, query, under, scope)?;
    scope.confirm(search, [rel.as_str()]);
    if !scope.read_back_ok(&rel) {
        return None;
    }
    // One dependent past [`MAX_IMPACT_CONFIRM`] is asked for, and all are read back before the floor is told, so
    // only dependents that read back are named or counted and a refused one never shows as a `+`.
    let mut impact = search.file_impact(&rel, MAX_IMPACT_CONFIRM + 1, |path| {
        scope.allows(search, path)
    });
    impact.related_tests.truncate(MAX_IMPACT_CONFIRM);
    scope.confirm(
        search,
        impact
            .dependent_files
            .iter()
            .map(|dep| dep.path.as_str())
            .chain(impact.related_tests.iter().map(String::as_str)),
    );
    impact
        .dependent_files
        .retain(|dep| scope.read_back_ok(&dep.path));
    impact.related_tests.retain(|test| scope.read_back_ok(test));
    let dependents_capped = impact.dependent_files.len() > MAX_IMPACT_CONFIRM;
    impact.dependent_files.truncate(MAX_IMPACT_CONFIRM);
    let total = impact.dependent_files.len();
    impact.dependent_files.truncate(FILE_IMPACT_CAP);

    let floor = if dependents_capped { "+" } else { "" };
    let (mut text, provenance) = scope.capture(|| {
        format!(
            "{} [file blast radius: {} symbols, {total}{floor} dependents]\n",
            scope.shown(PathRole::Primary, under, &rel),
            impact.defined_symbols.len()
        )
    });
    if !impact.defined_symbols.is_empty() {
        let names: Vec<String> = impact
            .defined_symbols
            .iter()
            .take(FILE_IMPACT_CAP)
            .cloned()
            .collect();
        let hidden = impact.defined_symbols.len() - names.len();
        text.push_str(&bounded_list("symbols: ", &unplaced(names), hidden, LIST_BYTES).0);
    }
    let mut answer = Answer::of(text, provenance);
    let add = |answer: &mut Answer, (text, provenance): (String, Provenance)| {
        if !answer.try_append(Answer::of(text, provenance)) {
            answer.push_str("... (more related files than one answer names)\n");
        }
    };
    if !impact.dependent_files.is_empty() {
        let items: Vec<(String, Provenance)> = impact
            .dependent_files
            .iter()
            .map(|dep| {
                scope.capture(|| {
                    let path = scope.shown(PathRole::Via, under, &dep.path);
                    let imports = (!dep.imported_names.is_empty())
                        .then(|| format!("imports: {}", dep.imported_names.join(", ")));
                    match (dep.call_count, imports) {
                        (0, Some(imports)) => format!("{path} ({imports})"),
                        (0, None) => path,
                        (n, Some(imports)) => format!("{path} ({n} refs; {imports})"),
                        (n, None) => format!("{path} ({n} refs)"),
                    }
                })
            })
            .collect();
        let hidden = total.saturating_sub(items.len());
        add(
            &mut answer,
            bounded_list("dependents: ", &items, hidden, LIST_BYTES),
        );
    }
    if !impact.related_tests.is_empty() {
        let tests: Vec<(String, Provenance)> = impact
            .related_tests
            .iter()
            .map(|test| scope.capture(|| scope.shown(PathRole::Via, under, test)))
            .collect();
        add(&mut answer, bounded_list("tests: ", &tests, 0, LIST_BYTES));
        let mut targets: Vec<VerifyTarget> = Vec::new();
        for test in &impact.related_tests {
            if let Some(ecosystem) = ecosystem_of(test) {
                let target = VerifyTarget {
                    ecosystem,
                    rel_path: test.clone(),
                    test_name: None,
                };
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
        }
        let verify = scope.capture(|| verify_commands(search, &targets, scope));
        if !verify.0.is_empty() {
            add(&mut answer, verify);
        }
    }
    if let Some(peers) = also_changed_line(search, &rel, under, scope) {
        add(&mut answer, peers);
    }
    Some(answer)
}

/// Whether `query` is a unified diff: a `--- ` and a `+++ ` file header and an `@@ ` hunk header, each at a line's
/// start.
pub(in crate::pack::code_search) fn looks_like_unified_diff(query: &str) -> bool {
    let has = |prefix: &str| query.lines().any(|line| line.starts_with(prefix));
    has("--- ") && has("+++ ") && has("@@ ")
}

/// The old and new line counts of the hunk header `@@ -a[,b] +c[,d] @@`; unbounded where it can't be read.
fn hunk_counts(header: &str) -> (usize, usize) {
    let count = |token: Option<&str>, sign: char| -> Option<usize> {
        let spec = token?.strip_prefix(sign)?;
        match spec.split_once(',') {
            Some((_, n)) => n.parse().ok(),
            None => Some(1),
        }
    };
    let mut parts = header.split_whitespace().skip(1);
    match (count(parts.next(), '-'), count(parts.next(), '+')) {
        (Some(old), Some(new)) => (old, new),
        _ => (usize::MAX, usize::MAX),
    }
}

/// The old and new start lines of the hunk header `@@ -a[,b] +c[,d] @@`; `None` where it can't be read.
fn hunk_starts(header: &str) -> Option<(usize, usize)> {
    let start = |token: Option<&str>, sign: char| -> Option<usize> {
        token?.strip_prefix(sign)?.split(',').next()?.parse().ok()
    };
    let mut parts = header.split_whitespace().skip(1);
    Some((start(parts.next(), '-')?, start(parts.next(), '+')?))
}

/// One hunk of a unified diff: where it starts in the old and the new file (1-based) and its rows, each a marker
/// (`b' '`, `b'-'` or `b'+'`) and the line's text.
struct Hunk<'a> {
    old_start: usize,
    new_start: usize,
    rows: Vec<(u8, &'a str)>,
}

/// `current` with `hunks` applied forward (its `-` rows dropped, its `+` rows added) or, where `forward` is
/// false, in reverse; `None` where a context row or the rows being dropped don't match `current` line for line.
fn apply_hunks(current: &str, hunks: &[Hunk<'_>], forward: bool) -> Option<String> {
    let lines: Vec<&str> = current.lines().collect();
    let (source, target) = if forward { (b'-', b'+') } else { (b'+', b'-') };
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    let mut at = 0;
    for hunk in hunks {
        let (start, held) = if forward {
            (hunk.old_start, b'-')
        } else {
            (hunk.new_start, b'+')
        };
        let len = hunk
            .rows
            .iter()
            .filter(|(mark, _)| *mark == b' ' || *mark == held)
            .count();
        let begin = if len == 0 {
            start
        } else {
            start.checked_sub(1)?
        };
        if begin < at || begin > lines.len() {
            return None;
        }
        out.extend(&lines[at..begin]);
        at = begin;
        for &(mark, row) in &hunk.rows {
            if mark == b' ' || mark == source {
                if lines.get(at) != Some(&row) {
                    return None;
                }
                at += 1;
            }
            if mark == b' ' || mark == target {
                out.push(row);
            }
        }
    }
    out.extend(&lines[at..]);
    let mut text = out.join("\n");
    if !out.is_empty() && current.ends_with('\n') {
        text.push('\n');
    }
    Some(text)
}

/// The whole text of the indexed file `rel` before and after `hunks`, where `rel` is one `scope` admits whose file
/// reads back through its backend as indexed and the hunks apply cleanly to its text, forward (the diff is still
/// to be made) or in reverse (it is already in the text). So an edit far from a call never hides the call from the
/// audit. `None` where either fails: the diff's own rows then stand in for the file.
fn full_file_overlay(
    search: &WorkspaceCodeSearch,
    scope: &Scope<'_>,
    rel: &str,
    hunks: &[Hunk<'_>],
) -> Option<(String, String)> {
    let current = search
        .file_content(rel)
        .filter(|_| scope.allows(search, rel))?;
    let current = &*current;
    scope.confirm(search, [rel]);
    if !scope.read_back_ok(rel) {
        return None;
    }
    match apply_hunks(current, hunks, true) {
        Some(after) => Some((current.to_owned(), after)),
        None => apply_hunks(current, hunks, false).map(|before| (before, current.to_owned())),
    }
}

/// The workspace-relative path a diff header names, with git's `a/` or `b/` (`marker`) taken off where that leaves
/// an indexed file or the file isn't indexed as written; `None` for `/dev/null` or a path outside the workspace.
pub(in crate::pack::code_search) fn diff_path(
    search: &WorkspaceCodeSearch,
    header: &str,
    marker: &str,
) -> Option<String> {
    let raw = header.split('\t').next().unwrap_or(header).trim();
    if raw == "/dev/null" {
        return None;
    }
    let as_written = workspace_relative(search, raw);
    let stripped = raw
        .strip_prefix(marker)
        .and_then(|rest| workspace_relative(search, rest));
    let indexed = |rel: &Option<String>| rel.as_deref().is_some_and(|rel| search.has_file(rel));
    if indexed(&stripped) {
        stripped
    } else if indexed(&as_written) {
        as_written
    } else {
        stripped.or(as_written)
    }
}

/// The files of the unified diff `query` as [`FileDiff`]s, each file's `before` rebuilt from its hunks' context
/// and removed lines and its `after` from their context and added lines (`None` for `/dev/null`). A file at a
/// path `scope` doesn't admit is left out. Where the file is indexed and read back, and the hunks apply to its
/// text (forward, or in reverse where the diff is already made), its whole text stands in for the hunk rows
/// ([`full_file_overlay`]). Pure text: no git, no file system.
pub(in crate::pack::code_search) fn parse_unified_diff_to_file_diffs(
    search: &WorkspaceCodeSearch,
    query: &str,
    scope: &Scope<'_>,
) -> Vec<FileDiff> {
    let lines: Vec<&str> = query.lines().collect();
    let text = |rows: &[&str]| {
        if rows.is_empty() {
            String::new()
        } else {
            format!("{}\n", rows.join("\n"))
        }
    };
    let mut diffs = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let (Some(old_header), Some(new_header)) = (
            lines[i].strip_prefix("--- "),
            lines.get(i + 1).and_then(|line| line.strip_prefix("+++ ")),
        ) else {
            i += 1;
            continue;
        };
        i += 2;
        let (mut before, mut after, mut hunks) = (Vec::new(), Vec::new(), Vec::new());
        while i < lines.len() && lines[i].starts_with("@@ ") {
            let (mut old_left, mut new_left) = hunk_counts(lines[i]);
            let (old_start, new_start) = hunk_starts(lines[i]).unwrap_or((0, 0));
            let mut rows = Vec::new();
            i += 1;
            while i < lines.len() && (old_left > 0 || new_left > 0) {
                let line = lines[i];
                let next_file = line.starts_with("--- ")
                    && lines
                        .get(i + 1)
                        .is_some_and(|next| next.starts_with("+++ "));
                if next_file && old_left == usize::MAX {
                    break;
                }
                match line.as_bytes().first() {
                    Some(b' ') | None => {
                        let row = line.get(1..).unwrap_or("");
                        before.push(row);
                        after.push(row);
                        rows.push((b' ', row));
                        old_left = old_left.saturating_sub(1);
                        new_left = new_left.saturating_sub(1);
                    }
                    Some(b'-') => {
                        before.push(&line[1..]);
                        rows.push((b'-', &line[1..]));
                        old_left = old_left.saturating_sub(1);
                    }
                    Some(b'+') => {
                        after.push(&line[1..]);
                        rows.push((b'+', &line[1..]));
                        new_left = new_left.saturating_sub(1);
                    }
                    Some(b'\\') => {}
                    Some(_) => break,
                }
                i += 1;
            }
            hunks.push(Hunk {
                old_start,
                new_start,
                rows,
            });
        }
        if hunks.is_empty() {
            continue;
        }
        let old_path = diff_path(search, old_header, "a/");
        let new_path = diff_path(search, new_header, "b/");
        let full = match (&old_path, &new_path) {
            (Some(old), Some(new)) if old == new => full_file_overlay(search, scope, old, &hunks),
            _ => None,
        };
        let mut push = |path: String, before: Option<String>, after: Option<String>| {
            if scope.allows(search, &path) {
                diffs.push(FileDiff {
                    path,
                    before,
                    after,
                });
            }
        };
        match (old_path, new_path) {
            (Some(old), Some(new)) if old == new => {
                let (before, after) = full.unwrap_or_else(|| (text(&before), text(&after)));
                push(old, Some(before), Some(after));
            }
            (Some(old), Some(new)) => {
                push(old, Some(text(&before)), None);
                push(new, None, Some(text(&after)));
            }
            (Some(old), None) => push(old, Some(text(&before)), None),
            (None, Some(new)) => push(new, None, Some(text(&after))),
            (None, None) => {}
        }
    }
    diffs
}

/// The symbols the unified diff `query` removes and what still names them ([`removed_symbols_report`]):
/// every surviving site is at a path `scope` admits whose file reads back through its backend as indexed, and
/// one that doesn't is neither named nor counted. Empty where no file of the diff is in scope.
#[cfg(test)]
pub(in crate::pack::code_search) fn format_removed_symbols(
    search: &WorkspaceCodeSearch,
    query: &str,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    removed_symbols(search, query, under, scope).text()
}

/// [`format_removed_symbols`] as blocks, one per symbol still used.
pub(in crate::pack::code_search) fn removed_symbols(
    search: &WorkspaceCodeSearch,
    query: &str,
    under: &str,
    scope: &Scope<'_>,
) -> Answer {
    let mut diffs = parse_unified_diff_to_file_diffs(search, query, scope);
    // A target is admitted only where its file reads back through the backend as indexed or, for a deletion, the
    // backend says it is not there; any other refusal or error rejects it.
    scope.confirm(search, diffs.iter().map(|diff| diff.path.as_str()));
    let root = search.workspace_root().trim_end_matches('/');
    diffs.retain(|diff| {
        scope.read_back_ok(&diff.path)
            || (diff.after.is_none()
                && scope
                    .fs
                    .read(&format!("{root}/{}", diff.path))
                    .is_err_and(|e| is_not_found(&e)))
    });
    if diffs.is_empty() {
        return Answer::default();
    }
    // At most [`MAX_REMOVED_CONFIRM_SITES_PER_SYMBOL`] sites each, in at most [`MAX_REMOVED_CONFIRM_PATHS`] files,
    // are read back, and only those that do are named or counted, so a refused one never inflates a total.
    let mut report =
        search.audit_removed_symbols(&diffs, MAX_REMOVED_CONFIRM_SITES_PER_SYMBOL, |rel| {
            scope.allows(search, rel)
        });
    // The paths are taken round-robin, each symbol's next site in turn, so no symbol's sites starve another's.
    let mut chosen: HashSet<&str> = HashSet::new();
    for depth in 0..MAX_REMOVED_CONFIRM_SITES_PER_SYMBOL {
        for site in report
            .removed
            .iter()
            .filter_map(|removed| removed.used_by.get(depth))
        {
            if chosen.len() < MAX_REMOVED_CONFIRM_PATHS {
                chosen.insert(&site.path);
            }
        }
    }
    // A symbol with a site left unread may still be used: with none read back, it is noted unchecked, never clean.
    let skipped: Vec<bool> = report
        .removed
        .iter()
        .map(|removed| {
            removed.used_by_total > removed.used_by.len()
                || removed
                    .used_by
                    .iter()
                    .any(|site| !chosen.contains(site.path.as_str()))
        })
        .collect();
    scope.confirm(search, chosen);
    let (mut skipped, mut unchecked) = (skipped.into_iter(), Vec::new());
    report.removed.retain_mut(|removed| {
        removed
            .used_by
            .retain(|site| scope.read_back_ok(&site.path));
        removed.used_by_total = removed.used_by.len();
        removed.used_by.truncate(DEFAULT_MAX_SITES_PER_SYMBOL);
        let unread = skipped.next().unwrap_or(true) && removed.used_by_total == 0;
        if unread {
            unchecked.push((removed.name.clone(), removed.path.clone()));
        }
        !unread
    });
    report.still_used_total = report
        .removed
        .iter()
        .filter(|removed| removed.used_by_total > 0)
        .count();
    let mut answer = removed_symbols_report(&report, under, scope);
    if !unchecked.is_empty() {
        let label = "  unchecked (confirm cap): ";
        let unchecked = unchecked.iter().map(|(name, path)| (&**name, &**path));
        answer.try_append(removed_line(label, unchecked));
    }
    let diff_paths: Vec<&str> = diffs.iter().map(|d| d.path.as_str()).collect();
    let peers = search.also_changed_for_files_readable(
        &diff_paths,
        MAX_ALSO_CHANGED * 2,
        scope.policy,
        |p| scope.allows(search, p),
    );
    if let Some((text, provenance)) = format_also_changed_peers(search, peers, under, scope) {
        answer.try_append(Answer::of(text, provenance));
    }
    answer
}

/// `removed_symbols: N removed (M still referenced)`, then each removed symbol that is still used as
/// `  path:line name (K refs): site, ...` (a site as `path:line symbol [kind]`), most used first, then the cleanly
/// removed ones on one line.
fn removed_symbols_report(report: &RemovedSymbolsReport, under: &str, scope: &Scope<'_>) -> Answer {
    let mut answer = Answer::plain(format!(
        "removed_symbols: {} removed ({} still referenced)\n",
        report.removed_total, report.still_used_total
    ));
    let (broken, clean): (Vec<_>, Vec<_>) = report
        .removed
        .iter()
        .partition(|removed| removed.used_by_total > 0);
    let mut shown = 0;
    for removed in broken.iter().take(MAX_REMOVED_SHOWN) {
        let (label, mut provenance) = scope.capture(|| {
            format!(
                "  {}:{} {} ({} refs): ",
                scope.shown(PathRole::Primary, under, &removed.path),
                removed.old_line,
                removed.name,
                removed.used_by_total
            )
        });
        let sites: Vec<(String, Provenance)> = removed
            .used_by
            .iter()
            .map(|site| {
                scope.capture(|| {
                    let kind = match site.kind {
                        SurvivingSiteKind::Call => "call",
                        SurvivingSiteKind::TypeRef => "type",
                        SurvivingSiteKind::Reexport => "reexport",
                        SurvivingSiteKind::Import => "import",
                    };
                    let test = if site.is_test { " test" } else { "" };
                    let path = scope.shown(PathRole::Via, under, &site.path);
                    let at = format!("{path}:{}", site.line);
                    match &site.symbol {
                        Some(name) => format!("{at} {name} [{kind}{test}]"),
                        None => format!("{at} [{kind}{test}]"),
                    }
                })
            })
            .collect();
        let hidden = removed.used_by_total.saturating_sub(sites.len());
        let (line, sites) = bounded_list(&label, &sites, hidden, LIST_BYTES);
        provenance.absorb(sites);
        if !answer.try_append(Answer::of(line, provenance)) {
            break;
        }
        shown += 1;
    }
    if broken.len() > shown {
        answer.push_str(&format!(
            "  ... +{} more still-referenced symbols\n",
            broken.len() - shown
        ));
    }
    if !clean.is_empty() {
        let clean = clean.iter().map(|removed| (&*removed.name, &*removed.path));
        answer.try_append(removed_line("  cleanly removed: ", clean));
    }
    answer
}
