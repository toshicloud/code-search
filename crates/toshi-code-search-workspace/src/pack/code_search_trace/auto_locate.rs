//! Decide when a search can be answered by tracing its named symbols.

use super::*;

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

pub(super) fn format_auto_locate(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    hits: &[SearchHit],
    under: &str,
    scope: &Scope<'_>,
) -> Option<Answer> {
    if scope.wants_tests(&args.query) {
        return None;
    }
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
