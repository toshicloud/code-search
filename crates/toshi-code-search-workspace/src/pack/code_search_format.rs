//! Answer formatting for `code_search`: the hits as the model reads them, shaped by confidence,
//! with bounded lines and shown paths.

#[path = "code_search_atlas.rs"]
mod atlas;
#[path = "code_search_contracts.rs"]
mod contracts;
#[cfg(test)]
#[path = "code_search_format_lines_tests.rs"]
mod format_lines_tests;
#[path = "code_search_format_lines.rs"]
mod lines;
#[path = "code_search_slice.rs"]
mod slice;
#[path = "code_search_uncertainty.rs"]
mod uncertainty;
pub(super) use uncertainty::looks_like_regex_or_code_syntax;

pub(crate) use lines::{
    bounded, bounded_numbered, bounded_numbered_to, bounded_to, clip, shown_path,
};
pub(super) use lines::{cut_to_lines, sanitize_owned, shown_dir};

use super::trace::{self, Scope};
use super::{
    COMPACT_SNIPPET_LINES, CodeSearchArgs, LINE_BYTES, WIDE_HITS, WIDE_LINES_AFTER,
    WIDE_LINES_BEFORE, WIDE_LINES_MAX,
};
use super::{diff, skeleton, stacktrace};
use crate::code_search::{
    ConfidenceTier, GraphCaps, SearchHit, ShapedSearch, SymbolDef, SymbolKind, WorkspaceCodeSearch,
    classify_search,
};
use crate::pack::provenance::{Answer, BlockSeed, PathRole, Provenance};

/// Most bytes a ranked answer spends, a note its caller puts before it included.
pub(crate) const SEARCH_MAX_BYTES: usize = 10_000;
/// Bytes of [`SEARCH_MAX_BYTES`] left for that note (`trace`'s downgrade note).
const PREFACE_BYTES: usize = 192;
const SEARCH_INLINE_CALLER_CHECK_CAP: usize = 48;
const CALLER_CHECK_MIN_MAX_BYTES: usize = 2048;
/// Most lines the window of a widened hit shows where many hits match.
const BROAD_LINES_MAX: usize = 40;
/// How many of the best hits are widened where many hits match; only production ones unless the query asks for tests.
const BROAD_WIDE_HITS: usize = 2;
const SECONDARY_BODY_LINES: usize = 25;

/// The hits as the model reads them, shaped by how confidently they answer the query ([`classify_search`]), at most
/// the display limit of them: each `path:start-end (score X.XX) (file: N lines) [symbols]`, then its lines, each kept to
/// [`LINE_BYTES`] bytes a line and [`super::SNIPPET_BYTES`] together. With one clear best hit, it shows its matched symbol
/// whole where short enough ([`body_fold::VERBATIM_LINE_THRESHOLD`]), else folded around the hit, its 1-hop `callers:`, `tests:` and `callees:` and its
/// `caller_check:` line, then its tests' verify commands ([`trace::verify_lines`]), and the rest a short snippet. With a few comparable hits, the best shows its symbol whole
/// or a window, the next a window, each of those three with its 1-hop graph, and the rest a short snippet. With many,
/// the best two production hits show a longer window and their graph, the rest a short snippet, and the hits past the
/// limit are rolled up by folder. A ranked answer defaults to [`SEARCH_MAX_BYTES`], ending in a count of what it
/// shows wherever it leaves hits out or ranks test files down. Every graph line names only paths
/// `scope` admits. In `mode: "trace"` each definition the query names is shown whole instead, with more of each
/// ([`trace::format_trace`]).
#[cfg(test)]
pub(crate) fn format_code_search(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    hits: &[SearchHit],
    scope: &Scope<'_>,
) -> String {
    answer_hits(search, args, hits, "", scope).text()
}

/// The answer to `query` where no file matches it.
pub(crate) fn no_hits(query: &str) -> String {
    format!("No indexed file matches {query:?}.")
}

/// [`format_code_search`], each hit's path shown below the folder `under` where it isn't empty.
#[cfg(test)]
pub(crate) fn format_hits(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> String {
    answer_hits(search, args, hits, under, scope).text()
}

/// The answer [`format_code_search`] describes, as blocks that each carry every file they name, held to the path budget
/// and to `args`' byte budget.
pub(crate) fn answer_hits(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> Answer {
    let (mut answer, stray) = scope.capture(|| render_hits(search, args, hits, under, scope));
    debug_assert!(stray.is_empty(), "paths no block claimed: {stray:?}");
    // A path a renderer failed to give a block still reaches the authority list, with the first block.
    if let Some(first) = answer.blocks.first_mut() {
        first.provenance.absorb(stray);
    }
    answer.sanitize(sanitize_owned);
    answer.enforce(args.max_bytes);
    answer
}

fn render_hits(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> Answer {
    if args.mode.as_deref() == Some("atlas") {
        return atlas::atlas(search, args, under, scope);
    }
    if args.mode.as_deref() == Some("skeleton") {
        return skeleton::skeleton(search, args, under, scope);
    }
    if let Ok(Some(kind)) = args.diff_kind() {
        return diff::structured_diff(search, args, kind, under, scope);
    }
    let tracing = args.is_trace() || args.to.as_deref().is_some_and(|s| !s.trim().is_empty());
    // A pasted panic, traceback or stack trace is answered by its in-scope frames, in either mode; where none
    // resolves, it is searched as any query is.
    let mut trace_header = None;
    let mut answer = if stacktrace::looks_like_stacktrace(&args.query)
        && let Some((resolved, header)) =
            stacktrace::format_stacktrace(search, &args.query, args.display_limit(), under, scope)
    {
        trace_header = Some(header);
        resolved
    } else if args.mode.as_deref() == Some("slice") {
        let ((text, truncated), provenance) =
            scope.capture(|| slice::format_slice_outcome(search, args, hits, under, scope));
        let mut slice = Answer::of(text, provenance);
        slice.truncated = truncated;
        return slice;
    } else if tracing {
        trace::trace_answer(
            search,
            hits,
            &args.query,
            under,
            scope,
            args.trace_options().unwrap_or_default(),
            view_budget(args),
        )
    } else if args.is_auto()
        && let Some(auto) = format_auto_locate(search, args, hits, under, scope)
    {
        auto
    } else {
        render_ranked(search, args, hits, under, scope)
    };
    let (section, provenance) = scope
        .capture(|| contracts::format_query_contracts(search, &args.query, hits, under, scope));
    let mut after_frames = 0;
    if let Some(section) = section {
        let budget = args.max_bytes.unwrap_or(if tracing {
            trace::TRACE_MAX_BYTES
        } else {
            SEARCH_MAX_BYTES
        });
        let fits = if args.max_bytes.is_some() {
            let sep = usize::from(!answer.is_empty() && !answer.ends_with_newline());
            answer.len() + sep + section.len() <= budget
        } else if budget > section.len() + 1 {
            answer.cut_to_lines(budget - section.len() - 1);
            true
        } else {
            false
        };
        if fits && answer.has_path_room(&provenance) {
            if !answer.is_empty() && !answer.ends_with_newline() {
                answer.push_str("\n");
            }
            answer.push(section, provenance);
            after_frames = 1;
        } else {
            answer.truncated = true;
        }
    }
    if let Some(header) = trace_header {
        header.recount(&mut answer, after_frames, args.max_bytes);
    }
    if answer.is_empty() {
        let base = no_hits(&args.query);
        answer.push_str(&match uncertainty::zero_hit_note(search, args, scope) {
            Some(note) => format!("{base}\n{}", note.rendered_line()),
            None => base,
        });
    }
    answer
}

/// The bytes a trace is trimmed to: its own cap, or the caller's where that is less.
pub(super) fn view_budget(args: &CodeSearchArgs) -> usize {
    args.max_bytes.map_or(trace::TRACE_MAX_BYTES, |cap| {
        cap.min(trace::TRACE_MAX_BYTES)
    })
}

#[path = "code_search_disambig.rs"]
pub(super) mod disambig;

/// [`format_hits`] in `mode: "search"`.
#[cfg(test)]
pub(crate) fn format_ranked(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> String {
    let mut answer = render_ranked(search, args, hits, under, scope);
    answer.enforce(args.max_bytes);
    answer.text()
}

pub(super) fn render_ranked(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> Answer {
    let mut truncated = false;
    let shaped = classify_search(hits, &args.query, args.display_limit());
    // How many of the best hits show a window and their 1-hop graph.
    let wants_tests = SearchHit::query_wants_tests(&args.query);
    let broad = matches!(
        shaped.tier,
        ConfidenceTier::BroadFanout | ConfidenceTier::HighFanIn
    );
    let wide_hits = match shaped.tier {
        ConfidenceTier::HighConfidence => 1,
        ConfidenceTier::AmbiguousCluster => WIDE_HITS,
        ConfidenceTier::BroadFanout | ConfidenceTier::HighFanIn => BROAD_WIDE_HITS,
    };
    let total = hits.len();
    let tests = hits.iter().filter(|hit| hit.is_test_file).count();
    let mut down_ranked = String::new();
    if !wants_tests && tests > 0 {
        down_ranked.push_str("; tests down-ranked");
    }
    // Counted over the hits themselves, each in scope and read back, so no file the asker can't read shows in it.
    let demoted = hits.iter().filter(|hit| hit.demoted).count();
    if demoted > 0 {
        down_ranked.push_str(&format!("; {demoted} generated or fixture down-ranked"));
    }
    let summary = |shown: usize| {
        let prod = total - tests;
        format!("Showing {shown} of {total} matches ({prod} prod, {tests} test{down_ranked}).")
    };
    let ws_rel = session_workspace_rel(args, scope);
    let current_rel_prefix = args
        .path_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('/') && !s.starts_with("agent://"))
        .and_then(|raw| crate::pack::path::resolve(raw, Some("/")).ok())
        .map(|folded| {
            folded
                .trim_start_matches('/')
                .trim_end_matches('/')
                .to_owned()
        })
        .unwrap_or_default();
    let retry_dir = |dir: &str| -> Option<String> {
        let ws = ws_rel.as_deref()?;
        let clean = dir.trim_end_matches('/');
        if clean.is_empty() || clean == "." {
            return None;
        }
        let cwd_rel = if ws.is_empty() {
            clean
        } else {
            clean.strip_prefix(ws)?.strip_prefix('/')?
        };
        if cwd_rel.is_empty() || cwd_rel == current_rel_prefix {
            return None;
        }
        Some(cwd_rel.to_owned())
    };
    let rollup_of = |shaped: &ShapedSearch| {
        shaped
            .format_rollup_bounded(|dir| shown_dir(under, dir), retry_dir, LINE_BYTES)
            .filter(|_| broad)
            .map(|rollup| format!("{}\n", clip(&rollup, LINE_BYTES)))
    };
    let (disambig_header, disambig_paths) = scope
        .capture(|| disambig::format_search_disambig(search, args, &shaped, hits, under, scope));
    let limit = args.max_bytes.unwrap_or(SEARCH_MAX_BYTES - PREFACE_BYTES);
    // Room for the summary and its line breaks, and for the rollup/discriminator where they leave half the answer to the hits.
    let broad_preview = disambig::format_broad_glob_hint(
        &shaped,
        total,
        total.saturating_sub(shaped.hidden_hits),
        tests > 0,
        wants_tests,
        under,
        retry_dir,
    );
    // With an explicit cap, prefer the hit and its graph to the trailing counts.
    let mut reserve = if args.max_bytes.is_some() {
        0
    } else {
        summary(total).len() + 2
    };
    if let Some(rollup) = rollup_of(&shaped).filter(|rollup| reserve + rollup.len() <= limit / 2) {
        reserve += rollup.len();
    }
    if let Some(broad) = broad_preview
        .as_ref()
        .filter(|broad| reserve + broad.len() <= limit / 2)
    {
        reserve += broad.len() + 10;
    }
    let header_block = disambig_header
        .as_ref()
        .filter(|header| header.len() + 1 + reserve <= limit);
    truncated |= args.max_bytes.is_some() && disambig_header.is_some() && header_block.is_none();
    let mut answer = Answer::default();
    if let Some(header) = header_block {
        answer.push(format!("{header}\n"), disambig_paths);
    }
    if shaped.shown_hits > 1 && header_block.is_none() {
        let (index, provenance) = scope.capture(|| {
            lines::format_hits_index(search, &hits[..shaped.shown_hits.min(5)], under, scope)
        });
        if index.len() + 1 + reserve + 512 <= limit {
            answer.push(format!("{index}\n"), provenance);
        }
    }
    let mut shown_count = 0;
    let mut widened_count = 0usize;
    let ambiguous = shaped.tier == ConfidenceTier::AmbiguousCluster;
    let mut seen_verify: Vec<String> = Vec::new();
    for (idx, hit) in hits[..shaped.shown_hits].iter().enumerate() {
        let symbols: Vec<String> = hit
            .matched_symbols
            .iter()
            .map(|symbol| trace::display_symbol_name(search, &hit.path, symbol))
            .collect();
        let primary = primary_symbol(hit, &args.query);
        let can_widen = !broad || wants_tests || !hit.is_test_file;
        let widened = can_widen && widened_count < wide_hits;
        let wide = if widened {
            widened_count += 1;
            widen(search, hit, broad, !wants_tests && !hit.is_test_file)
        } else {
            None
        };
        let wide = if widened && (widened_count == 1 || ambiguous) {
            trace::top_body(search, hit, primary, wide, &args.query)
        } else {
            wide
        };
        let (start, mut end, mut body) = wide.unwrap_or_else(|| {
            let lines: Vec<&str> = hit.snippet.lines().take(COMPACT_SNIPPET_LINES).collect();
            let (shown, body) = bounded(&lines);
            let end = (hit.snippet_start_line + shown.saturating_sub(1)).min(hit.snippet_end_line);
            (
                hit.snippet_start_line,
                end.max(hit.snippet_start_line),
                body,
            )
        });
        if ambiguous && widened_count > 1 && body.lines().count() > SECONDARY_BODY_LINES {
            let capped_lines: Vec<&str> = body.lines().take(SECONDARY_BODY_LINES).collect();
            let capped = capped_lines.join("\n");
            end = capped_lines
                .iter()
                .rev()
                .copied()
                .find_map(lines::parse_body_line_no)
                .unwrap_or_else(|| (start + capped_lines.len().saturating_sub(1)).min(end));
            body = capped;
        }
        let separator = usize::from(!answer.is_empty());
        let room = limit.saturating_sub(reserve + answer.len() + separator);
        if room == 0 && args.max_bytes.is_some() {
            truncated = true;
            break;
        }
        let remaining = shaped.shown_hits.saturating_sub(idx);
        let hit_cap = if ambiguous && remaining > 1 {
            (room / remaining).max(512).min(room)
        } else {
            room
        };
        scope.open_block();
        let shown = scope.shown(PathRole::Primary, under, &hit.path);
        let file_lines = match hit.total_lines {
            0 => String::new(),
            lines => format!(" (file: {lines} lines)"),
        };
        let tag = search.doc_class(&hit.path).tag();
        let make_header = |s: usize, e: usize| {
            format!(
                "{}\n",
                clip(
                    &format!(
                        "{shown}:{s}-{e} (score {:.2}){file_lines}{tag} [{}]",
                        hit.score,
                        symbols.join(", ")
                    ),
                    LINE_BYTES
                )
            )
        };
        let mut header_line = make_header(start, end);
        let mut graph_block = String::new();
        if let Some(symbol) = primary.filter(|_| widened) {
            let graph = trace::graph_of(search, &hit.path, symbol, GraphCaps::SEARCH, scope);
            graph_block.push_str(&trace::footer(search, &graph, under, scope));
            if shaped.tier == ConfidenceTier::HighConfidence {
                if args
                    .max_bytes
                    .is_none_or(|cap| cap > CALLER_CHECK_MIN_MAX_BYTES)
                {
                    graph_block.push_str(&trace::caller_check_line_with_cap(
                        search,
                        scope,
                        &hit.path,
                        symbol,
                        &graph,
                        under,
                        SEARCH_INLINE_CALLER_CHECK_CAP,
                    ));
                }
                graph_block.push_str(&trace::verify_lines(search, &graph, scope));
            } else if ambiguous {
                let verify = trace::verify_lines(search, &graph, scope);
                graph_block.push_str(&dedup_verify(&verify, &mut seen_verify));
            }
        }
        if ambiguous && shaped.shown_hits > 1 && graph_block.len() > hit_cap / 2 {
            truncated = true;
            cut_to_lines(&mut graph_block, hit_cap / 2);
        }
        let effective_cap = if ambiguous && remaining > 1 {
            hit_cap.min(room)
        } else {
            room
        };
        let trimmed = body.trim_end_matches('\n');
        if header_line.len() + graph_block.len() + trimmed.len() + usize::from(!trimmed.is_empty())
            > effective_cap
            && effective_cap > header_line.len() + graph_block.len()
        {
            truncated = true;
            let body_room = effective_cap.saturating_sub(header_line.len() + graph_block.len() + 1);
            if args.max_bytes.is_some()
                && body
                    .lines()
                    .next()
                    .is_some_and(|line| line.len() > body_room)
            {
                body.clear();
            } else {
                cut_to_lines(&mut body, body_room);
            }
            body.truncate(body.trim_end_matches('\n').len());
            end = body
                .lines()
                .rev()
                .find_map(lines::parse_body_line_no)
                .unwrap_or_else(|| (start + body.lines().count().saturating_sub(1)).min(end));
            header_line = make_header(start, end);
        }
        let trimmed = body.trim_end_matches('\n');
        let mut provenance = scope.close_block();
        provenance.seed = primary.and_then(|symbol| seed_of(search, &hit.path, symbol));
        let mut block = if trimmed.is_empty() {
            format!("{header_line}{graph_block}")
        } else {
            format!("{header_line}{graph_block}{trimmed}\n")
        };
        if block.len() > room {
            truncated = true;
            if idx == 0 || (ambiguous && room > header_line.len()) {
                cut_to_lines(&mut block, room);
            } else {
                break;
            }
        }
        if !answer.has_path_room(&provenance) {
            truncated = true;
            break;
        }
        if separator > 0 {
            block.insert(0, '\n');
        }
        answer.push(block, provenance);
        shown_count += 1;
    }
    let broad_hint = disambig::format_broad_glob_hint(
        &shaped,
        total,
        shown_count,
        tests > 0,
        wants_tests,
        under,
        retry_dir,
    );
    let mut fits = |bytes: usize| {
        truncated |= args.max_bytes.is_some() && bytes > limit;
        bytes <= limit
    };
    if shown_count < total || !down_ranked.is_empty() {
        // A block of its own, so a byte budget that drops hits drops the count that no longer holds.
        answer.push(
            format!("\n{}\n", summary(shown_count)),
            Provenance::default(),
        );
        let rollup = if shown_count < shaped.shown_hits {
            rollup_of(&classify_search(hits, &args.query, shown_count))
        } else {
            rollup_of(&shaped)
        };
        if let Some(broad) = broad_hint.filter(|broad| fits(answer.len() + broad.len() + 1)) {
            answer.push(format!("{broad}\n"), Provenance::default());
        }
        if let Some(rollup) = rollup.filter(|rollup| fits(answer.len() + rollup.len())) {
            answer.push(rollup, Provenance::default());
        }
    } else {
        if let Some(broad) = broad_hint.filter(|broad| fits(answer.len() + 1 + broad.len())) {
            answer.push(format!("\n{broad}"), Provenance::default());
        }
        if shaped.tier == ConfidenceTier::HighFanIn
            && let Some(rollup) =
                rollup_of(&shaped).filter(|rollup| fits(answer.len() + 1 + rollup.len()))
        {
            answer.push(format!("\n{rollup}"), Provenance::default());
        }
    }
    answer.truncated = truncated;
    answer
}

/// Where `symbol` is named in the indexed file at `path`, for a follow-up by position.
pub(super) fn seed_of(
    search: &WorkspaceCodeSearch,
    path: &str,
    symbol: &SymbolDef,
) -> Option<BlockSeed> {
    let line = symbol.start_line.saturating_sub(1);
    let content = search.file_content(path)?;
    let column = content
        .lines()
        .nth(line)?
        .split_once(&symbol.name)
        .map_or(0, |(before, _)| before.encode_utf16().count());
    Some(BlockSeed {
        path: path.to_owned(),
        symbol: Some(symbol.name.clone()),
        line,
        column,
    })
}

/// `verify` with its header, keeping only command lines no earlier hit emitted (by command text, without its
/// ordinal); empty where none remain. `seen` grows by each kept command.
fn dedup_verify(verify: &str, seen: &mut Vec<String>) -> String {
    let mut lines = verify.lines();
    let Some(header) = lines
        .next()
        .filter(|line| line.starts_with("verify commands, "))
    else {
        return String::new();
    };
    let kept: Vec<&str> = lines
        .filter(|line| !line.starts_with("... "))
        .filter(|line| {
            let key = line.split_once(". ").map_or(*line, |(_, command)| command);
            if seen.iter().any(|prev| prev.as_str() == key) {
                return false;
            }
            seen.push(key.to_owned());
            true
        })
        .collect();
    if kept.is_empty() {
        return String::new();
    }
    let mut out = format!("{}\n", clip(header, LINE_BYTES));
    for command in kept {
        out.push_str(&format!("{}\n", clip(command, LINE_BYTES)));
    }
    out
}

/// Whether `symbol` is a one-line module declaration (`mod foo;`, `pub mod foo;`) with no inline body.
fn is_declaration_stub(symbol: &SymbolDef) -> bool {
    symbol.kind == SymbolKind::Module && symbol.end_line <= symbol.start_line.saturating_add(1)
}

/// The symbol of `hit` a token of `query` names, bare or qualified (`parse`, `Foo::parse`, `Foo.parse`, `parse()`,
/// as [`classify_search`] reads it): substantive symbols first, stubs only where all matched are stubs; then
/// exactly first, then ignoring ASCII case, else the first.
fn primary_symbol<'a>(hit: &'a SearchHit, query: &str) -> Option<&'a SymbolDef> {
    let tokens: Vec<&str> = query
        .split_whitespace()
        .map(|token| {
            let token = token.trim_end_matches(['(', ')', ',', ';', ':', '.']);
            let tail = token.rsplit("::").next().unwrap_or(token);
            tail.rsplit('.').next().unwrap_or(tail)
        })
        .filter(|token| !token.is_empty())
        .collect();
    named_symbol(
        hit.matched_symbols
            .iter()
            .filter(|s| !is_declaration_stub(s)),
        &tokens,
    )
    .or_else(|| named_symbol(hit.matched_symbols.iter(), &tokens))
}

/// The symbol `tokens` names exactly, else ignoring ASCII case, else the first.
fn named_symbol<'a>(
    symbols: impl Iterator<Item = &'a SymbolDef> + Clone,
    tokens: &[&str],
) -> Option<&'a SymbolDef> {
    let exact = |same: fn(&str, &str) -> bool| {
        symbols
            .clone()
            .find(|symbol| tokens.iter().any(|token| same(&symbol.name, token)))
    };
    exact(|name, token| name == token)
        .or_else(|| exact(|name, token| name.eq_ignore_ascii_case(token)))
        .or_else(|| symbols.clone().next())
}

/// Computes the session's `cwd` relative to `search.workspace_root()` (`""` when equal), or
/// `None` when `args.path_prefix` is absolute (so the session root cannot be inferred from
/// `scope.prefix` alone).
pub(super) fn session_workspace_rel(args: &CodeSearchArgs, scope: &Scope<'_>) -> Option<String> {
    let raw = args
        .path_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(raw) = raw else {
        return Some(scope.prefix.unwrap_or("").to_owned());
    };
    if raw.starts_with('/') || raw.starts_with("agent://") {
        return None;
    }
    let folded = crate::pack::path::resolve(raw, Some("/")).ok()?;
    let rel_prefix = folded.trim_start_matches('/').trim_end_matches('/');
    let effective = scope.prefix.unwrap_or("");
    if rel_prefix.is_empty() {
        return Some(effective.to_owned());
    }
    if effective == rel_prefix {
        return Some(String::new());
    }
    effective
        .strip_suffix(rel_prefix)
        .and_then(|head| head.strip_suffix('/'))
        .map(str::to_owned)
}

/// The window of the hit's file around its snippet: up to `WIDE_LINES_BEFORE` lines before the snippet's start
/// and `WIDE_LINES_AFTER` after it, at most `WIDE_LINES_MAX` (or, where `broad`, [`BROAD_LINES_MAX`] from its start),
/// within the byte caps; where `prod_only`, clear of inline test blocks. `None` where the index no longer holds the file.
fn widen(
    search: &WorkspaceCodeSearch,
    hit: &SearchHit,
    broad: bool,
    prod_only: bool,
) -> Option<(usize, usize, String)> {
    let content = search.file_content(&hit.path)?;
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let first = hit.snippet_start_line.max(1);
    let start = first
        .saturating_sub(WIDE_LINES_BEFORE)
        .max(1)
        .min(lines.len());
    let end = if broad {
        start + BROAD_LINES_MAX - 1
    } else {
        (first + WIDE_LINES_AFTER)
            .max(hit.snippet_end_line)
            .min(start + WIDE_LINES_MAX - 1)
    }
    .min(lines.len());
    let (start, end) = if prod_only {
        hit.clear_of_tests(&lines, &search.symbols_in(&hit.path), start, end)
    } else {
        (start, end)
    };
    let (shown, body) = bounded_numbered(start, &lines[start - 1..end]);
    Some((start, start + shown.max(1) - 1, body))
}

/// Bytes of a trace answer held back for related hits where any exist.
const AUTO_RELATED_RESERVE_BYTES: usize = 3_000;
/// Least bytes left for related hits to be worth appending.
const AUTO_RELATED_MIN_BYTES: usize = 1_500;
/// Punctuation stripped from a query token's edges when looking for identifiers.
const EDGE_PUNCT: &str = "'\"()[]{},;?!<>:.";

const CAPITALIZED_STOPWORDS: &[&str] = &[
    "About", "After", "Also", "Although", "Another", "Because", "Been", "Before", "Being",
    "Between", "Both", "Check", "Could", "Describe", "Does", "Done", "During", "Each", "Even",
    "Every", "Explain", "False", "Find", "From", "Have", "Help", "Here", "Into", "Just", "Like",
    "List", "Look", "Make", "Many", "More", "Most", "Much", "Neither", "None", "Null", "Only",
    "Onto", "Other", "Ours", "Over", "Same", "Search", "Should", "Show", "Since", "Some", "Still",
    "Such", "Than", "That", "Their", "Them", "Then", "There", "These", "They", "This", "Those",
    "Though", "Through", "True", "Under", "Unless", "Until", "Very", "Were", "What", "When",
    "Where", "Which", "While", "Whose", "Will", "With", "Within", "Without", "Would", "Your",
];
const ALL_UPPER_STOPWORDS: &[&str] = &[
    "AND", "FOR", "THE", "NOT", "WITH", "FROM", "INTO", "THIS", "THAT", "WHAT", "WHEN", "WHERE",
    "TODO", "FIXME", "NOTE",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum AutoTokenKind {
    Qualified,
    SnakeCase,
    CamelOrCapitalized,
}

struct AutoToken {
    text: String,
    kind: AutoTokenKind,
}

fn is_ident_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && segment.chars().any(|c| c.is_ascii_alphabetic())
}

fn classify_auto_token(token: &str) -> Option<AutoTokenKind> {
    if token.contains("::") {
        let segments: Vec<&str> = token.split("::").collect();
        if segments.len() >= 2 && segments.iter().all(|s| is_ident_segment(s)) {
            return Some(AutoTokenKind::Qualified);
        }
        if !token.contains('.') {
            return None;
        }
    }
    if token.contains('.') {
        let segments: Vec<&str> = token.split('.').collect();
        if segments.len() >= 2 && segments.iter().all(|s| is_ident_segment(s)) {
            return Some(AutoTokenKind::Qualified);
        }
        return None;
    }
    if !is_ident_segment(token) {
        return None;
    }
    if token.contains('_') {
        return if token.len() >= 3 {
            Some(AutoTokenKind::SnakeCase)
        } else {
            None
        };
    }
    let has_upper_after_first = token.chars().skip(1).any(|c| c.is_ascii_uppercase());
    if has_upper_after_first && token.len() >= 2 {
        let all_upper = token.chars().any(|c| c.is_ascii_uppercase())
            && !token.chars().any(|c| c.is_ascii_lowercase());
        if all_upper && ALL_UPPER_STOPWORDS.contains(&token) {
            return None;
        }
        return Some(AutoTokenKind::CamelOrCapitalized);
    }
    let starts_upper = token.chars().next().is_some_and(|c| c.is_ascii_uppercase());
    if starts_upper && token.len() >= 4 && !CAPITALIZED_STOPWORDS.contains(&token) {
        return Some(AutoTokenKind::CamelOrCapitalized);
    }
    None
}

fn is_bare_lowercase_snake(token: &AutoToken) -> bool {
    token.kind == AutoTokenKind::SnakeCase && !token.text.chars().any(|c| c.is_ascii_uppercase())
}

fn extract_auto_tokens(query: &str) -> (usize, Vec<AutoToken>) {
    if query.is_empty() || query.contains('\n') {
        return (0, Vec::new());
    }
    let raw_tokens: Vec<&str> = query.split_whitespace().collect();
    let mut extracted: Vec<AutoToken> = Vec::new();
    for raw in &raw_tokens {
        let token = raw.trim_matches(|c: char| c == '`' || EDGE_PUNCT.contains(c));
        if token.is_empty()
            || token.contains("://")
            || token.contains('/')
            || token.contains(char::from(92u8))
        {
            continue;
        }
        let Some(kind) = classify_auto_token(token) else {
            continue;
        };
        if extracted.iter().any(|t| t.text == token) {
            continue;
        }
        extracted.push(AutoToken {
            text: token.to_owned(),
            kind,
        });
    }
    (raw_tokens.len(), extracted)
}

/// The identifiers in query worth tracing in an auto answer, deduplicated in first-seen order: qualified
/// paths, snake_case names and CamelCase or capitalized names, edge punctuation stripped. A lone bare
/// lowercase snake_case token extracts nothing, as does a lone one in a query asking for tests: those
/// queries keep the ranked search answer they already had unless `format_auto_locate` finds a unique
/// exact symbol definition for the lone token.
pub(crate) fn extract_auto_locate_tokens(query: &str) -> Vec<String> {
    let (raw_count, extracted) = extract_auto_tokens(query);
    if raw_count == 1 && extracted.len() == 1 && is_bare_lowercase_snake(&extracted[0]) {
        return Vec::new();
    }
    if SearchHit::query_wants_tests(query)
        && extracted.len() == 1
        && is_bare_lowercase_snake(&extracted[0])
    {
        return Vec::new();
    }
    extracted.into_iter().map(|t| t.text).collect()
}

fn extract_lone_bare_snake_token(query: &str) -> Option<String> {
    if SearchHit::query_wants_tests(query) {
        return None;
    }
    let (raw_count, mut extracted) = extract_auto_tokens(query);
    if raw_count == 1 && extracted.len() == 1 && is_bare_lowercase_snake(&extracted[0]) {
        Some(extracted.pop()?.text)
    } else {
        None
    }
}

fn format_auto_locate(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> Option<Answer> {
    let mut tokens = extract_auto_locate_tokens(&args.query);
    let mut lone_snake = false;
    if tokens.is_empty() {
        let candidate = extract_lone_bare_snake_token(&args.query)?;
        let exact_count = search
            .find_defs(&candidate, |rel| scope.allows(search, rel))
            .len();
        if exact_count != 1 {
            return None;
        }
        tokens.push(candidate);
        lone_snake = true;
    }
    let defs = trace::resolve_auto_defs(search, &tokens, args.display_limit(), scope);
    if defs.is_empty() || (lone_snake && defs.len() != 1) {
        return None;
    }
    let spans: Vec<(String, usize, usize)> = defs
        .iter()
        .filter_map(|hit| {
            let symbol = hit.matched_symbols.first()?;
            Some((hit.path.clone(), symbol.start_line, symbol.end_line))
        })
        .collect();
    let mut related_hits: Vec<&SearchHit> = hits
        .iter()
        .filter(|hit| {
            scope.allows(search, &hit.path)
                && !spans.iter().any(|(p, s, e)| {
                    p == &hit.path && hit.snippet_start_line <= *e && hit.snippet_end_line >= *s
                })
        })
        .collect();
    scope.confirm(search, related_hits.iter().map(|hit| hit.path.as_str()));
    related_hits.retain(|hit| scope.read_back_ok(&hit.path));
    let whole_budget = view_budget(args);
    let trace_budget = if related_hits.is_empty() || whole_budget < trace::TRACE_MAX_BYTES {
        whole_budget
    } else {
        trace::TRACE_MAX_BYTES - AUTO_RELATED_RESERVE_BYTES
    };
    let mut out = trace::trace_defs_answer(search, &defs, &args.query, under, scope, trace_budget);
    if out.is_empty() {
        return None;
    }
    debug_assert!(out.len() <= trace::TRACE_MAX_BYTES);
    if !related_hits.is_empty() {
        let remaining = whole_budget.saturating_sub(out.len());
        if remaining >= AUTO_RELATED_MIN_BYTES {
            let heading = if out.ends_with_newline() {
                "\nRelated search hits:\n"
            } else {
                "\n\nRelated search hits:\n"
            };
            let mut used = heading.len();
            let mut added = 0usize;
            for hit in related_hits.iter().take(args.display_limit()) {
                let Some(content) = search.file_content(&hit.path) else {
                    continue;
                };
                let lines: Vec<&str> = content.lines().collect();
                let start = hit.snippet_start_line.max(1);
                let end = hit.snippet_end_line.min(lines.len());
                if start > end {
                    continue;
                }
                let take_end = end.min(start + COMPACT_SNIPPET_LINES - 1);
                let (shown, body) = bounded_numbered(start, &lines[start - 1..take_end]);
                let shown_end = (start + shown.saturating_sub(1))
                    .min(hit.snippet_end_line)
                    .max(start);
                let file_lines = match hit.total_lines {
                    0 => String::new(),
                    lines => format!(" (file: {lines} lines)"),
                };
                let symbols: Vec<String> = hit
                    .matched_symbols
                    .iter()
                    .map(|s| trace::display_symbol_name(search, &hit.path, s))
                    .collect();
                let symbols_part = format!(" [{}]", symbols.join(", "));
                let mut provenance = Provenance::default();
                provenance.note(PathRole::Primary, &hit.path);
                provenance.seed = hit
                    .matched_symbols
                    .first()
                    .and_then(|symbol| seed_of(search, &hit.path, symbol));
                let raw_header = format!(
                    "{}:{start}-{shown_end} (score {:.2}){file_lines}{}{symbols_part}",
                    shown_path(under, &hit.path),
                    hit.score,
                    search.doc_class(&hit.path).tag()
                );
                let header = clip(&raw_header, LINE_BYTES);
                let block = format!("{header}\n{body}\n");
                let sep = if added > 0 { 1 } else { 0 };
                if used + sep + block.len() > remaining {
                    break;
                }
                if !out.has_path_room(&provenance) {
                    out.truncated = true;
                    break;
                }
                let lead = if added > 0 { "\n" } else { heading };
                out.push(format!("{lead}{block}"), provenance);
                used += sep + block.len();
                added += 1;
            }
        }
    }
    out.cut_to_lines(trace::TRACE_MAX_BYTES);
    Some(out)
}

#[cfg(test)]
mod format_security_tests {
    use super::*;
    use crate::is_invisible_format_char;
    use crate::pack::fs::test_fs::MemFs;

    #[test]
    fn rendered_search_and_trace_strip_invisible_unicode_while_keeping_utf8() {
        let src = "// \u{E0001}\u{E0069}\u{E0067}\u{E006E}\u{E006F}\u{E0072}\u{E0065} \u{202E}hidden — 解析 🚀\npub fn validate_badge() -> &'static str {\n    \"ok\u{200B}\u{2066}badge\u{2069}\u{FEFF}\"\n}\n";
        let fs = MemFs::from_owned(&[("/ws/src/badge.rs".to_owned(), src.to_owned())]);
        let mut search = WorkspaceCodeSearch::new("/ws").expect("workspace root");
        search.index_workspace(&fs, None).expect("index workspace");
        let scope = Scope::new(None, &[], None, &fs);

        let search_args = CodeSearchArgs {
            query: "validate_badge".into(),
            mode: Some("search".into()),
            ..CodeSearchArgs::default()
        };
        let hits = search.search(&search_args.query, 5);
        scope.read_back_as_indexed(&hits);
        let search_out = format_code_search(&search, &search_args, &hits, &scope);
        assert!(search_out.contains("validate_badge"), "{search_out}");
        assert!(
            search_out.contains("解析 🚀"),
            "normal UTF-8 must be preserved: {search_out}"
        );
        assert!(
            !search_out.chars().any(is_invisible_format_char),
            "search output leaked invisible chars: {search_out:?}"
        );

        let trace_out = trace::format_trace(&search, &hits, "validate_badge", "", &scope);
        assert!(trace_out.contains("validate_badge"), "{trace_out}");
        assert!(
            !trace_out.chars().any(is_invisible_format_char),
            "trace output leaked invisible chars: {trace_out:?}"
        );

        let poisoned_path = shown_path("sub\u{202E}", "src/bad\u{E0001}ge\u{200B}.rs");
        assert_eq!(poisoned_path, "sub/src/badge.rs");
    }
}
