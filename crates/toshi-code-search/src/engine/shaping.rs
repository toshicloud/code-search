//! Result shaping for `code_search`: a 4-tier confidence classification of ranked hits, a
//! single-identifier false-exact guard, a 1-line `Few` discriminator, and a grouped directory
//! rollup (with concrete `HighFanIn` narrowing hints) for broad result sets.
//!
//! - [`ConfidenceTier::HighConfidence`]: one symbol hit, or a top hit whose symbol exactly matches
//!   the query and clearly outscores the runner-up (guarded against bare generic identifiers with
//!   competing definitions).
//! - [`ConfidenceTier::AmbiguousCluster`]: a small set (2-5) of comparable candidates (`Few`),
//!   with a 1-line discriminator distinguishing directory/container/kind.
//! - [`ConfidenceTier::BroadFanout`]: many candidates; callers should narrow with `path_prefix`.
//! - [`ConfidenceTier::HighFanIn`]: widespread hub/broad match (`>= 15` hits across `>= 3`
//!   directory buckets); renders top directory/crate counts and a copy-pasteable retry hint.

use super::symbols::{SymbolDef, SymbolKind};
use super::SearchHit;

/// The top hit must score at least this multiple of the runner-up to count as a clear lead.
pub const HIGH_CONFIDENCE_SCORE_RATIO: f64 = 1.5;
/// A hit scoring at least this fraction of the top score counts as comparable to it.
pub const COMPARABLE_SCORE_RATIO: f64 = 0.65;
/// Maximum number of directory groups listed in a rollup.
pub const MAX_DIR_GROUPS: usize = 6;
/// Minimum total hits required to classify a broad result set as [`ConfidenceTier::HighFanIn`].
pub const HIGH_FAN_IN_MIN_HITS: usize = 15;
/// Minimum distinct directory buckets required for [`ConfidenceTier::HighFanIn`].
pub const HIGH_FAN_IN_MIN_DIRS: usize = 3;
/// Largest result set that still counts as an ambiguous cluster rather than a broad fanout.
pub const MAX_CLUSTER_HITS: usize = 5;
/// Maximum candidates listed inline in a `Few` 1-line discriminator.
const MAX_DISCRIMINATOR_ITEMS: usize = 4;

/// How confidently a ranked result set answers the query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfidenceTier {
    HighConfidence,
    AmbiguousCluster,
    BroadFanout,
    HighFanIn,
}

/// Number of hits that fall under one directory bucket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirGroupCount {
    pub dir: String,
    pub count: usize,
}

/// The shaped view of a ranked result set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShapedSearch {
    pub tier: ConfidenceTier,
    pub shown_hits: usize,
    pub hidden_hits: usize,
    pub dir_groups: Vec<DirGroupCount>,
    pub all_dir_groups: Vec<DirGroupCount>,
}

impl ShapedSearch {
    /// True when `query` is a single distinctive code identifier (`snake_case`, `camelCase`/
    /// `PascalCase` with internal uppercase transition, or qualified `Type::sym` / `mod.sym`),
    /// as opposed to a bare generic single word like `parse`, `config`, `new`, or `state`.
    pub fn is_single_code_ident_query(query: &str) -> bool {
        is_single_code_ident_query(query)
    }

    /// Formats the rollup line for hidden hits (or the hub rollup for [`ConfidenceTier::HighFanIn`]),
    /// or `None` when no rollup applies.
    ///
    /// `show_dir` renders each directory bucket (for example to make it relative to a root).
    pub fn format_rollup(&self, show_dir: impl Fn(&str) -> String) -> Option<String> {
        self.format_rollup_bounded(
            &show_dir,
            |dir| (dir != ".").then(|| show_dir(dir)),
            usize::MAX,
        )
    }

    /// Like [`Self::format_rollup`], but keeps the complete line within `max_bytes` by trimming
    /// trailing directory buckets BEFORE the retry hint so [`ConfidenceTier::HighFanIn`] never
    /// clips away its retry hint, and resolves the `path_prefix` hint via `retry_dir` (so a
    /// session whose `cwd` lies below the index root gets a cwd-valid prefix or falls back to
    /// `mode="trace"`).
    pub fn format_rollup_bounded(
        &self,
        show_dir: impl Fn(&str) -> String,
        retry_dir: impl Fn(&str) -> Option<String>,
        max_bytes: usize,
    ) -> Option<String> {
        if self.tier == ConfidenceTier::HighFanIn {
            let (prefix_with_across, prefix_plain, source_groups) = if self.hidden_hits > 0 {
                (format!("... +{} more matches across ", self.hidden_hits), format!("... +{} more matches", self.hidden_hits), &self.dir_groups)
            } else if self.all_dir_groups.is_empty() {
                return None;
            } else {
                (format!("high fan-in: {} matches across ", self.shown_hits), format!("high fan-in: {} matches", self.shown_hits), &self.all_dir_groups)
            };
            let mut suffix = format!("; {}", self.high_fan_in_hint(&retry_dir));
            if prefix_plain.len() + suffix.len() > max_bytes {
                suffix = "; retry with mode=\"trace\"".to_string();
            }
            let group_budget = max_bytes.saturating_sub(prefix_with_across.len() + suffix.len());
            let fitted = fit_dir_groups(source_groups, &show_dir, group_budget);
            return Some(if fitted.is_empty() {
                format!("{prefix_plain}{suffix}")
            } else {
                format!("{prefix_with_across}{fitted}{suffix}")
            });
        }
        if self.hidden_hits == 0 {
            return None;
        }
        let groups = format_dir_groups(&self.dir_groups, &show_dir);
        Some(format!(
            "... +{} more matches across {}; narrow with path_prefix",
            self.hidden_hits, groups
        ))
    }

    /// Formats a crisp 1-line discriminator for [`ConfidenceTier::AmbiguousCluster`] (`Few`) when
    /// 2–5 comparable candidates exist, distinguishing them by path/directory, container, and kind.
    pub fn format_few_discriminator(
        &self,
        hits: &[SearchHit],
        query: &str,
        show_path: impl Fn(&str) -> String,
        container_of: impl Fn(&str, &SymbolDef) -> Option<String>,
    ) -> Option<String> {
        if self.tier != ConfidenceTier::AmbiguousCluster {
            return None;
        }
        let candidates = comparable_candidates(hits, query);
        if candidates.len() < 2 {
            return None;
        }
        let picked: Vec<(&SearchHit, Option<&SymbolDef>)> = candidates
            .iter()
            .map(|hit| (*hit, matched_symbol_for_query(hit, query)))
            .collect();
        let any_sym = picked.iter().any(|(_, sym)| sym.is_some());
        let first_name = picked.iter().find_map(|(_, sym)| sym.map(|s| s.name.as_str()));
        let same_name = first_name.is_some_and(|name| {
            picked
                .iter()
                .filter_map(|(_, sym)| sym.map(|s| s.name.as_str()))
                .all(|n| n.eq_ignore_ascii_case(name))
        });

        let mut parts: Vec<String> = Vec::with_capacity(picked.len().min(MAX_DISCRIMINATOR_ITEMS));
        for (hit, sym) in picked.iter().take(MAX_DISCRIMINATOR_ITEMS) {
            let path = show_path(&hit.path);
            let desc = match sym {
                Some(sym) => {
                    let kind = short_kind(sym.kind);
                    match container_of(&hit.path, sym) {
                        Some(container) if same_name => format!("{path} [{kind} {container}]"),
                        Some(container) => format!("{path} [{kind} {container}::{}]", sym.name),
                        None if same_name => format!("{path} [{kind}]"),
                        None => format!("{path} [{kind} {}]", sym.name),
                    }
                }
                None => format!("{path} [file]"),
            };
            parts.push(desc);
        }
        let label = if any_sym {
            "comparable defs"
        } else {
            "comparable hits"
        };
        let extra = if picked.len() > MAX_DISCRIMINATOR_ITEMS {
            format!(" (+{} more)", picked.len() - MAX_DISCRIMINATOR_ITEMS)
        } else {
            String::new()
        };
        Some(format!(
            "{} {label}: {}{extra} — narrow with path_prefix or mode=\"trace\"",
            picked.len(),
            parts.join(" vs ")
        ))
    }

    fn high_fan_in_hint(&self, retry_dir: &impl Fn(&str) -> Option<String>) -> String {
        let top_prefix = self
            .all_dir_groups
            .iter()
            .chain(self.dir_groups.iter())
            .find_map(|g| {
                let raw = retry_dir(&g.dir)?;
                let clean = sanitize_hint_prefix(&raw);
                (!clean.is_empty() && clean != ".").then_some(clean)
            });
        match top_prefix {
            Some(dir) => format!("retry with path_prefix=\"{dir}\" or mode=\"trace\""),
            None => "retry with mode=\"trace\"".to_string(),
        }
    }
}

fn format_dir_groups(groups: &[DirGroupCount], show_dir: &impl Fn(&str) -> String) -> String {
    groups
        .iter()
        .map(|group| format!("{} ({})", show_dir(&group.dir), group.count))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Formats as many `groups` as fit within `max_bytes`, reserving space for `, ...` if any group
/// is omitted so a trailing retry hint is never clipped.
fn fit_dir_groups(
    groups: &[DirGroupCount],
    show_dir: &impl Fn(&str) -> String,
    max_bytes: usize,
) -> String {
    const ELLIPSIS: &str = ", ...";
    let rendered: Vec<String> = groups
        .iter()
        .map(|group| format!("{} ({})", show_dir(&group.dir), group.count))
        .collect();
    let mut out = String::new();
    for (idx, item) in rendered.iter().enumerate() {
        let sep = if out.is_empty() { 0 } else { 2 };
        let has_more = idx + 1 < rendered.len();
        let reserve = if has_more { ELLIPSIS.len() } else { 0 };
        if out.len() + sep + item.len() + reserve > max_bytes {
            if !out.is_empty() && out.len() + ELLIPSIS.len() <= max_bytes {
                out.push_str(ELLIPSIS);
            }
            break;
        }
        if sep > 0 {
            out.push_str(", ");
        }
        out.push_str(item);
    }
    out
}

fn sanitize_hint_prefix(dir: &str) -> String {
    dir.trim_end_matches('/')
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .collect()
}

pub(crate) fn short_kind(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Function => "fn",
        SymbolKind::Struct => "struct",
        SymbolKind::Enum => "enum",
        SymbolKind::Trait => "trait",
        SymbolKind::Impl => "impl",
        SymbolKind::Type => "type",
        SymbolKind::Const => "const",
        SymbolKind::Module => "mod",
        SymbolKind::Class => "class",
        SymbolKind::Interface => "interface",
        SymbolKind::Message => "message",
        SymbolKind::Service => "service",
        SymbolKind::Rpc => "rpc",
        SymbolKind::Variant => "variant",
    }
}

fn matched_symbol_for_query<'a>(hit: &'a SearchHit, query: &str) -> Option<&'a SymbolDef> {
    let tokens: Vec<&str> = query
        .split_whitespace()
        .map(bare_symbol)
        .filter(|t| !t.is_empty())
        .collect();
    hit.matched_symbols
        .iter()
        .find(|sym| tokens.iter().any(|t| sym.name == *t))
        .or_else(|| {
            hit.matched_symbols
                .iter()
                .find(|sym| tokens.iter().any(|t| sym.name.eq_ignore_ascii_case(t)))
        })
        .or_else(|| hit.matched_symbols.first())
}

fn is_ident_part(seg: &str) -> bool {
    !seg.is_empty()
        && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && seg.chars().any(|c| c.is_ascii_alphabetic())
}

/// True when `query` is a single distinctive code identifier: qualified (`Foo::parse`,
/// `mod.sym`), `snake_case` (`extract_auto_locate_tokens`), or `camelCase`/`PascalCase`
/// with an internal uppercase transition (`WorkspaceCodeSearch`, `parseConfig`).
pub fn is_single_code_ident_query(query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let token = trimmed.trim_end_matches("()");
    if token.is_empty() {
        return false;
    }
    if token.contains("::") {
        let parts: Vec<&str> = token.split("::").collect();
        return parts.len() >= 2 && parts.iter().all(|p| is_ident_part(p));
    }
    if token.contains('.') {
        let parts: Vec<&str> = token.split('.').collect();
        return parts.len() >= 2 && parts.iter().all(|p| is_ident_part(p));
    }
    if !is_ident_part(token) {
        return false;
    }
    if token.contains('_') {
        return token.split('_').filter(|seg| !seg.is_empty()).count() >= 2;
    }
    let has_lower = token.chars().any(|c| c.is_ascii_lowercase());
    let has_internal_upper = token.chars().skip(1).any(|c| c.is_ascii_uppercase());
    has_lower && has_internal_upper
}

/// True when `query` is a single bare non-distinctive identifier (such as `parse`, `config`,
/// `new`, `run`, `build`, `init`, `get`, `set`, `handle`, `error`, `check`, `test`, `state`,
/// `client`, `server`, or capitalized `Config`/`State`).
fn is_bare_single_generic_ident(query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let token = trimmed.trim_end_matches("()");
    is_ident_part(token) && !is_single_code_ident_query(query)
}

/// Returns the bare symbol name a query token refers to: `Foo::parse`, `Foo.parse` and
/// `parse()` all yield `parse`.
fn bare_symbol(token: &str) -> &str {
    let token = token.trim_end_matches(['(', ')', ',', ';', ':', '.']);
    let tail = token.rsplit("::").next().unwrap_or(token);
    tail.rsplit('.').next().unwrap_or(tail)
}

/// True when one of `hit.matched_symbols` is named by a token of `query`, either exactly or
/// case-insensitively, after stripping any `Type::` / `Type.` qualifier from the token.
pub fn exact_symbol_match(hit: &SearchHit, query: &str) -> bool {
    query
        .split_whitespace()
        .map(bare_symbol)
        .filter(|token| !token.is_empty())
        .any(|token| {
            hit.matched_symbols
                .iter()
                .any(|symbol| symbol.name == token || symbol.name.eq_ignore_ascii_case(token))
        })
}

/// Buckets a file path by its leading directories: `.` for a root file, `a/` for one directory,
/// `a/b/` for deeper paths, and `agent/<tier>/<name>/` inside this monorepo's `agent/` tree.
pub fn dir_bucket(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let components: Vec<&str> = normalized
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let dirs = &components[..components.len().saturating_sub(1)];
    match dirs {
        [] => ".".to_string(),
        [only] => format!("{only}/"),
        ["agent", tier, name, ..] => format!("agent/{tier}/{name}/"),
        [first, second, ..] => format!("{first}/{second}/"),
    }
}

/// Counts paths per [`dir_bucket`], sorted by count descending then directory ascending, and
/// keeps at most `max_groups` groups.
pub fn group_dirs<'a>(
    paths: impl IntoIterator<Item = &'a str>,
    max_groups: usize,
) -> Vec<DirGroupCount> {
    let mut groups: Vec<DirGroupCount> = Vec::new();
    for path in paths {
        let dir = dir_bucket(path);
        match groups.iter_mut().find(|group| group.dir == dir) {
            Some(group) => group.count += 1,
            None => groups.push(DirGroupCount { dir, count: 1 }),
        }
    }
    groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.dir.cmp(&b.dir)));
    groups.truncate(max_groups);
    groups
}

fn exact_symbol_match_count(hit: &SearchHit, query: &str) -> usize {
    let tokens: Vec<&str> = query
        .split_whitespace()
        .map(bare_symbol)
        .filter(|token| !token.is_empty())
        .collect();
    hit.matched_symbols
        .iter()
        .filter(|symbol| {
            tokens
                .iter()
                .any(|token| symbol.name == *token || symbol.name.eq_ignore_ascii_case(token))
        })
        .count()
}

fn is_high_confidence(hits: &[SearchHit], query: &str) -> bool {
    match hits {
        [only] => {
            if only.matched_symbols.is_empty() {
                return false;
            }
            // Even in a single file, two competing exact definitions of a bare generic identifier
            // (e.g. two `parse` methods on different types) are not uniquely high-confidence.
            if is_bare_single_generic_ident(query) && exact_symbol_match_count(only, query) >= 2 {
                return false;
            }
            true
        }
        [top, runner_up, ..] => {
            if !exact_symbol_match(top, query) {
                return false;
            }
            if runner_up.score > 0.0 && top.score < runner_up.score * HIGH_CONFIDENCE_SCORE_RATIO {
                return false;
            }
            // Single-identifier false-exact guard: a bare generic identifier (e.g. `parse`,
            // `config`, `new`, `run`, `state`) must not claim HighConfidence when multiple
            // definitions exist in the same file or another file.
            if is_bare_single_generic_ident(query) {
                if exact_symbol_match_count(top, query) >= 2 {
                    return false;
                }
                let wants_tests = super::scoring::query_wants_tests(query);
                let comparable_floor = top.score * COMPARABLE_SCORE_RATIO;
                let has_competing_def = hits[1..].iter().any(|other| {
                    other.path != top.path
                        && other.score > 0.0
                        && (wants_tests || !other.is_test_file)
                        && (exact_symbol_match(other, query)
                            || (!other.matched_symbols.is_empty()
                                && other.score >= comparable_floor))
                });
                if has_competing_def {
                    return false;
                }
            }
            true
        }
        [] => false,
    }
}

fn comparable_candidates<'a>(hits: &'a [SearchHit], query: &str) -> Vec<&'a SearchHit> {
    let Some(top) = hits.first() else {
        return Vec::new();
    };
    let floor = top.score * COMPARABLE_SCORE_RATIO;
    let bare_generic = is_bare_single_generic_ident(query);
    let wants_tests = super::scoring::query_wants_tests(query);
    hits.iter()
        .filter(|hit| {
            hit.score >= floor
                || (bare_generic
                    && hit.path != top.path
                    && hit.score > 0.0
                    && (wants_tests || !hit.is_test_file)
                    && exact_symbol_match(hit, query))
        })
        .take(MAX_CLUSTER_HITS)
        .collect()
}

fn comparable_hits(hits: &[SearchHit]) -> usize {
    let Some(top) = hits.first() else {
        return 0;
    };
    let floor = top.score * COMPARABLE_SCORE_RATIO;
    hits.iter().filter(|hit| hit.score >= floor).count()
}

/// Classifies ranked `hits` into a [`ConfidenceTier`] and rolls up the hits beyond
/// `display_limit` by directory.
pub fn classify_search(hits: &[SearchHit], query: &str, display_limit: usize) -> ShapedSearch {
    if hits.is_empty() {
        return ShapedSearch {
            tier: ConfidenceTier::BroadFanout,
            shown_hits: 0,
            hidden_hits: 0,
            dir_groups: Vec::new(),
            all_dir_groups: Vec::new(),
        };
    }
    let all_dir_groups = group_dirs(hits.iter().map(|hit| hit.path.as_str()), MAX_DIR_GROUPS);
    let tier = if is_high_confidence(hits, query) {
        ConfidenceTier::HighConfidence
    } else if hits.len() <= MAX_CLUSTER_HITS && comparable_hits(hits) <= MAX_CLUSTER_HITS {
        ConfidenceTier::AmbiguousCluster
    } else if hits.len() >= HIGH_FAN_IN_MIN_HITS && all_dir_groups.len() >= HIGH_FAN_IN_MIN_DIRS {
        ConfidenceTier::HighFanIn
    } else {
        ConfidenceTier::BroadFanout
    };
    let shown_hits = hits.len().min(display_limit);
    let hidden_hits = hits.len().saturating_sub(shown_hits);
    let dir_groups = if hidden_hits > 0 {
        group_dirs(
            hits[shown_hits..].iter().map(|hit| hit.path.as_str()),
            MAX_DIR_GROUPS,
        )
    } else {
        Vec::new()
    };
    ShapedSearch {
        tier,
        shown_hits,
        hidden_hits,
        dir_groups,
        all_dir_groups,
    }
}

#[cfg(test)]
mod tests {
    use super::super::symbols::{SymbolDef, SymbolKind};
    use super::*;

    fn hit(path: &str, score: f64, symbols: &[&str]) -> SearchHit {
        SearchHit {
            path: path.to_string(),
            score,
            matched_symbols: symbols
                .iter()
                .map(|name| SymbolDef {
                    name: (*name).to_string(),
                    kind: SymbolKind::Function,
                    start_line: 1,
                    end_line: 2,
                })
                .collect(),
            snippet: String::new(),
            snippet_start_line: 1,
            snippet_end_line: 1,
            total_lines: 0,
            is_test_file: false,
            demoted: false,
        }
    }

    #[test]
    fn exact_symbol_match_strips_qualifiers_and_ignores_case() {
        let h = hit("src/lib.rs", 1.0, &["parse"]);
        assert!(exact_symbol_match(&h, "parse"));
        assert!(exact_symbol_match(&h, "PARSE"));
        assert!(exact_symbol_match(&h, "Foo::parse"));
        assert!(exact_symbol_match(&h, "Foo.parse"));
        assert!(exact_symbol_match(&h, "where is parse()"));
        assert!(!exact_symbol_match(&h, "parser"));
        assert!(!exact_symbol_match(&hit("src/lib.rs", 1.0, &[]), "parse"));
    }

    #[test]
    fn single_symbol_hit_is_high_confidence() {
        let shaped = classify_search(&[hit("src/lib.rs", 3.0, &["parse"])], "anything", 10);
        assert_eq!(shaped.tier, ConfidenceTier::HighConfidence);
        assert_eq!((shaped.shown_hits, shaped.hidden_hits), (1, 0));
        assert!(shaped.dir_groups.is_empty());
    }

    #[test]
    fn clear_exact_lead_is_high_confidence() {
        let hits = [
            hit("src/a.rs", 9.0, &["parse"]),
            hit("src/b.rs", 4.0, &["parse_all"]),
            hit("src/c.rs", 3.0, &[]),
        ];
        assert_eq!(
            classify_search(&hits, "Foo::parse", 10).tier,
            ConfidenceTier::HighConfidence
        );
        let zero_runner_up = [hit("src/a.rs", 1.0, &["parse"]), hit("src/b.rs", 0.0, &[])];
        assert_eq!(
            classify_search(&zero_runner_up, "parse", 10).tier,
            ConfidenceTier::HighConfidence
        );
    }

    #[test]
    fn close_scores_form_an_ambiguous_cluster() {
        let hits = [
            hit("src/a.rs", 5.0, &["parse"]),
            hit("src/b.rs", 4.5, &["parse"]),
            hit("src/c.rs", 4.0, &[]),
        ];
        let shaped = classify_search(&hits, "parse", 10);
        assert_eq!(shaped.tier, ConfidenceTier::AmbiguousCluster);
        let no_symbol = [hit("src/a.rs", 1.0, &[])];
        assert_eq!(
            classify_search(&no_symbol, "parse", 10).tier,
            ConfidenceTier::AmbiguousCluster
        );
    }

    #[test]
    fn many_hits_are_a_broad_fanout_with_rollup() {
        let hits: Vec<SearchHit> = (0..8)
            .map(|i| {
                let dir = if i % 2 == 0 { "src/server" } else { "docs" };
                hit(&format!("{dir}/f{i}.rs"), 10.0 - f64::from(i), &[])
            })
            .collect();
        let shaped = classify_search(&hits, "parse", 3);
        assert_eq!(shaped.tier, ConfidenceTier::BroadFanout);
        assert_eq!((shaped.shown_hits, shaped.hidden_hits), (3, 5));
        assert_eq!(
            shaped.dir_groups,
            vec![
                DirGroupCount {
                    dir: "docs/".into(),
                    count: 3
                },
                DirGroupCount {
                    dir: "src/server/".into(),
                    count: 2
                },
            ]
        );
    }

    #[test]
    fn empty_hits_are_broad_fanout_without_rollup() {
        let shaped = classify_search(&[], "parse", 10);
        assert_eq!(shaped.tier, ConfidenceTier::BroadFanout);
        assert_eq!((shaped.shown_hits, shaped.hidden_hits), (0, 0));
        assert_eq!(shaped.format_rollup(str::to_string), None);
    }

    #[test]
    fn dir_bucket_uses_leading_directories() {
        assert_eq!(dir_bucket("Cargo.toml"), ".");
        assert_eq!(dir_bucket("./README.md"), ".");
        assert_eq!(dir_bucket("src/lib.rs"), "src/");
        assert_eq!(dir_bucket("src/server/foo.rs"), "src/server/");
        assert_eq!(dir_bucket("src\\server\\deep\\foo.rs"), "src/server/");
        assert_eq!(dir_bucket("agent/libs/x.rs"), "agent/libs/");
        assert_eq!(
            dir_bucket("agent/plugins/toshi.tool-runtime/src/pack/x.rs"),
            "agent/plugins/toshi.tool-runtime/"
        );
    }

    #[test]
    fn group_dirs_sorts_by_count_then_name_and_truncates() {
        let paths = ["b/x.rs", "a/x.rs", "c/d/x.rs", "c/d/y.rs", "z.rs"];
        let groups = group_dirs(paths, 3);
        let flat: Vec<(&str, usize)> = groups.iter().map(|g| (g.dir.as_str(), g.count)).collect();
        assert_eq!(flat, vec![("c/d/", 2), (".", 1), ("a/", 1)]);
        assert!(group_dirs(paths, 0).is_empty());
    }

    #[test]
    fn format_rollup_lists_groups_only_when_hits_are_hidden() {
        let mut shaped = ShapedSearch {
            tier: ConfidenceTier::BroadFanout,
            shown_hits: 2,
            hidden_hits: 4,
            dir_groups: vec![
                DirGroupCount {
                    dir: "src/".into(),
                    count: 3,
                },
                DirGroupCount {
                    dir: ".".into(),
                    count: 1,
                },
            ],
            all_dir_groups: Vec::new(),
        };
        assert_eq!(
            shaped.format_rollup(|dir| format!("<{dir}>")).as_deref(),
            Some("... +4 more matches across <src/> (3), <.> (1); narrow with path_prefix")
        );
        shaped.hidden_hits = 0;
        assert_eq!(shaped.format_rollup(str::to_string), None);
    }

    fn typed_hit(path: &str, score: f64, name: &str, kind: SymbolKind) -> SearchHit {
        SearchHit {
            matched_symbols: vec![SymbolDef { name: name.into(), kind, start_line: 1, end_line: 2 }],
            ..hit(path, score, &[])
        }
    }

    #[test]
    fn single_code_ident_query_distinguishes_unique_code_idents_from_bare_generics() {
        for unique in ["WorkspaceCodeSearch", "extract_auto_locate_tokens", "Foo::parse", "mod_a.parse", "parseConfig"] {
            assert!(is_single_code_ident_query(unique), "{unique}");
        }
        for generic in [
            "parse", "config", "new", "run", "build", "init", "get", "set", "handle", "error",
            "check", "test", "state", "client", "server", "Config", "State", "parse config",
        ] {
            assert!(!is_single_code_ident_query(generic), "{generic}");
        }
    }

    #[test]
    fn false_exact_guard_demotes_generic_ident_with_competing_def_but_keeps_unique_idents() {
        let competing = [hit("src/a.rs", 10.0, &["parse"]), hit("src/b.rs", 5.0, &["parse"])];
        assert_eq!(classify_search(&competing, "parse", 10).tier, ConfidenceTier::AmbiguousCluster);
        let same_file = [hit("src/lib.rs", 10.0, &["parse", "parse"])];
        assert_eq!(classify_search(&same_file, "parse", 10).tier, ConfidenceTier::AmbiguousCluster);
        let single_def = [hit("src/a.rs", 10.0, &["parse"]), hit("src/b.rs", 4.0, &["parse_all"])];
        assert_eq!(classify_search(&single_def, "parse", 10).tier, ConfidenceTier::HighConfidence);
        let unique = [hit("src/a.rs", 10.0, &["WorkspaceCodeSearch"]), hit("src/b.rs", 5.0, &["WorkspaceCodeSearch"])];
        assert_eq!(classify_search(&unique, "WorkspaceCodeSearch", 10).tier, ConfidenceTier::HighConfidence);
        let snake = [hit("src/a.rs", 10.0, &["extract_auto_locate_tokens"]), hit("src/b.rs", 5.0, &["extract_auto_locate_tokens"])];
        assert_eq!(classify_search(&snake, "extract_auto_locate_tokens", 10).tier, ConfidenceTier::HighConfidence);
    }

    #[test]
    fn few_discriminator_distinguishes_candidates_by_path_kind_and_container() {
        let hits = [
            typed_hit("src/a.rs", 5.0, "parse", SymbolKind::Function),
            typed_hit("src/b.rs", 4.5, "parse", SymbolKind::Struct),
        ];
        let shaped = classify_search(&hits, "parse", 10);
        assert_eq!(shaped.tier, ConfidenceTier::AmbiguousCluster);
        let line = shaped.format_few_discriminator(&hits, "parse", str::to_string, |_, _| None).expect("discriminator");
        assert!(line.starts_with("2 comparable defs: src/a.rs [fn] vs src/b.rs [struct]"), "{line}");
        let with_container = shaped
            .format_few_discriminator(&hits, "parse", str::to_string, |p, _| (p == "src/a.rs").then(|| "Lexer".into()))
            .expect("discriminator");
        assert!(with_container.contains("src/a.rs [fn Lexer]"), "{with_container}");
    }

    #[test]
    fn high_fan_in_triggers_across_many_hits_and_dirs_and_preserves_retry_hint_under_budget() {
        let dirs = ["crates/core", "crates/api", "crates/cli", "crates/db"];
        let hits: Vec<SearchHit> = (0..18)
            .map(|i| hit(&format!("{}/f{i:02}.rs", dirs[i % dirs.len()]), 10.0 - (i as f64) * 0.1, &[]))
            .collect();
        let shaped = classify_search(&hits, "config", 5);
        assert_eq!(shaped.tier, ConfidenceTier::HighFanIn);
        let rollup = shaped.format_rollup(str::to_string).expect("rollup");
        assert!(rollup.contains("+13 more matches across"), "{rollup}");
        assert!(
            rollup.contains("retry with path_prefix=\"crates/api\" or mode=\"trace\"")
                || rollup.contains("retry with path_prefix=\"crates/core\" or mode=\"trace\""),
            "{rollup}"
        );
        let all_shown = classify_search(&hits, "config", 25);
        let all_rollup = all_shown.format_rollup(str::to_string).expect("hub rollup");
        assert!(all_rollup.starts_with("high fan-in: 18 matches across ") && all_rollup.contains("retry with path_prefix=\""), "{all_rollup}");

        let long_dirs = [
            "agent/plugins/toshi.tool-runtime-alpha", "agent/plugins/toshi.tool-runtime-beta",
            "agent/plugins/toshi.tool-runtime-gamma", "agent/plugins/toshi.tool-runtime-delta",
            "agent/plugins/toshi.tool-runtime-epsilon", "agent/plugins/toshi.tool-runtime-zeta",
        ];
        let long_hits: Vec<SearchHit> = (0..18)
            .map(|i| hit(&format!("{}/mod{i:02}.rs", long_dirs[i % long_dirs.len()]), 10.0, &[]))
            .collect();
        let bounded = classify_search(&long_hits, "config", 3)
            .format_rollup_bounded(str::to_string, |d| Some(d.to_string()), 240)
            .expect("bounded rollup");
        assert!(bounded.len() <= 240, "len={} line={bounded}", bounded.len());
        assert!(bounded.ends_with("or mode=\"trace\"") && bounded.contains("retry with path_prefix=\""), "{bounded}");
    }
}
