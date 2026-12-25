//! Suggest only nearby indexed paths that this session can still read as indexed.
use std::cmp::Reverse;

use super::super::glob::GlobFilter;
use super::{CodeSearchArgs, Scope, WorkspaceCodeSearch};
use crate::pack::provenance::PathRole;

#[cfg(test)]
#[path = "code_search_enoent_tests.rs"]
mod tests;

const MIN_SCORE: u32 = 400;
const MAX_CONFIRM_CANDIDATES: usize = 24;
const MAX_HINTS: usize = 5;

pub(super) fn skeleton_no_match(
    search: &WorkspaceCodeSearch,
    args: &CodeSearchArgs,
    under: &str,
    scope: &Scope<'_>,
) -> String {
    let mut out = "No matching readable files found for skeleton.".to_owned();
    if let Ok(Some(_)) = args.diff_kind() {
        return out;
    }
    let mut targets = Vec::new();
    let mut fallback = None;
    if !args.query.trim().is_empty() {
        for token in args.query.split(|c: char| c.is_whitespace() || c == ',') {
            let token = normalize(token);
            if !token.is_empty() {
                if !under.is_empty() {
                    targets.push(format!("{under}/{token}"));
                }
                targets.push(token);
            }
        }
    } else if let Some(glob) = &args.glob {
        let patterns = match glob {
            GlobFilter::One(pattern) => std::slice::from_ref(pattern),
            GlobFilter::Many(patterns) => patterns.as_slice(),
        };
        for pattern in patterns
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.starts_with('!'))
        {
            for part in pattern.split(['*', '?', '[', ']', '{', '}', ',']) {
                let literal = normalize(part);
                if !literal.is_empty() && !literal.starts_with('.') {
                    targets.push(literal);
                }
            }
        }
        if scope.admitted_paths(search).is_empty() {
            // Only the glob may be relaxed: the prefix bounds the session's read lease.
            fallback = Some(Scope::new(scope.prefix, scope.gone, scope.policy, scope.fs));
        }
    } else if let Some(prefix) = args.path_prefix.as_deref().filter(|p| !p.is_empty()) {
        targets.push(prefix.to_owned());
    }
    if let Some(hint) = nearest_paths_hint(
        search,
        &targets,
        under,
        scope,
        fallback.as_ref().unwrap_or(scope),
    ) {
        out.push('\n');
        out.push_str(&hint);
    }
    out
}

pub(in super::super) fn trace_no_match(
    search: &WorkspaceCodeSearch,
    query: &str,
    under: &str,
    scope: &Scope<'_>,
) -> Option<String> {
    let trimmed = query.trim();
    if !looks_like_path(trimmed) {
        return None;
    }
    let hint = nearest_paths_hint(search, &[trimmed], under, scope, scope)?;
    Some(format!("No indexed file matches {query:?}.\n{hint}"))
}

fn looks_like_path(q: &str) -> bool {
    if q.is_empty()
        || q.contains("::")
        || q.starts_with("http://")
        || q.starts_with("https://")
        || q.chars()
            .any(|c| c.is_whitespace() || "(){}[];,\"'<>=!?*".contains(c))
    {
        return false;
    }
    q.contains(['/', '\\'])
        || q.rsplit_once('.').is_some_and(|(stem, ext)| {
            !stem.is_empty()
                && !stem.ends_with('.')
                && (1..=10).contains(&ext.len())
                && ext.bytes().all(|b| b.is_ascii_alphanumeric())
                && ext.bytes().any(|b| b.is_ascii_alphabetic())
        })
}

fn nearest_paths_hint(
    search: &WorkspaceCodeSearch,
    targets: &[impl AsRef<str>],
    under: &str,
    scope: &Scope<'_>,
    eval: &Scope<'_>,
) -> Option<String> {
    let queries: Vec<_> = targets
        .iter()
        .map(|t| Parts::new(t.as_ref()))
        .filter(|q| !q.base.is_empty())
        .collect();
    if queries.is_empty() {
        return None;
    }
    let mut ranked = Vec::new();
    for path in eval.admitted_paths(search) {
        let candidate = Parts::new(path);
        let score = queries
            .iter()
            .map(|q| q.score(&candidate))
            .max()
            .unwrap_or(0);
        if score >= MIN_SCORE {
            ranked.push((Reverse(score), path.len(), path.as_str()));
        }
    }
    ranked.sort_unstable();
    ranked.truncate(MAX_CONFIRM_CANDIDATES);
    let paths = ranked.iter().map(|&(_, _, path)| path);
    let scratch = Scope::new(eval.prefix, eval.gone, eval.policy, eval.fs).with_glob(eval.glob);
    let known = scope.read_back.borrow();
    scratch.confirm(search, paths.clone().filter(|p| !known.contains_key(*p)));
    let shown: Vec<_> = paths
        .filter(|p| eval.allows(search, p) && (scope.read_back_ok(p) || scratch.read_back_ok(p)))
        .take(MAX_HINTS)
        .map(|p| scope.shown(PathRole::Evidence, under, p))
        .collect();
    (!shown.is_empty()).then(|| format!("nearest indexed paths: {}", shown.join(", ")))
}

fn normalize(path: &str) -> String {
    path.replace('\\', "/")
        .trim_matches('/')
        .trim_start_matches("./")
        .trim_matches('/')
        .to_owned()
}

struct Parts {
    dirs: Vec<String>,
    base: String,
    stem: String,
    ext: Option<String>,
    tokens: Vec<String>,
}

impl Parts {
    fn new(path: &str) -> Self {
        let path = normalize(path);
        let mut segments = path.split('/');
        let base = segments.next_back().unwrap_or_default();
        let dirs = segments.map(str::to_ascii_lowercase).collect();
        let (stem, ext) = base
            .rsplit_once('.')
            .filter(|(s, _)| !s.is_empty())
            .map_or((base, None), |(s, e)| (s, Some(e.to_ascii_lowercase())));
        let mut words = String::new();
        let mut prev_lower = false;
        for ch in stem.chars() {
            if prev_lower && ch.is_ascii_uppercase() {
                words.push(' ');
            }
            words.push(ch.to_ascii_lowercase());
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        }
        let mut tokens: Vec<_> = words
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| t.len() >= 2)
            .map(str::to_owned)
            .collect();
        tokens.sort_unstable();
        tokens.dedup();
        Self {
            dirs,
            base: base.to_ascii_lowercase(),
            stem: stem.to_ascii_lowercase(),
            ext,
            tokens,
        }
    }

    fn base_score(&self, c: &Self) -> u32 {
        if self.base == c.base {
            return 1000;
        }
        let (a, b) = (self.stem.as_str(), c.stem.as_str());
        let (min, max) = (a.len().min(b.len()), a.len().max(b.len()));
        let mut score = 0;
        if a == b && min >= 2 && self.ext.as_ref().is_some_and(|e| e.len() <= 5) && c.ext.is_some()
        {
            score = 450;
        }
        let check_ext = self.ext != c.ext && self.base.len() >= 4 && (min >= 3 || a == b);
        if check_ext && bounded_levenshtein(&self.base, &c.base, 1).is_some() {
            score = 560;
        }
        if self.ext.is_none() || self.ext == c.ext {
            if a == b && min >= 2 {
                score = score.max(800);
            } else if min >= 3
                && let Some(d) = bounded_levenshtein(a, b, (max / 4).clamp(1, 3))
            {
                score = score.max(700u32.saturating_sub(d as u32 * 120));
            }
            let common = self.tokens.iter().filter(|t| c.tokens.contains(t)).count();
            if common > 0 {
                score = score.max((1000 * common / (self.tokens.len() + c.tokens.len())) as u32);
            }
            if min >= 3
                && (a.contains(b) || b.contains(a))
                && (min * 2 >= max
                    || self.tokens.contains(&c.stem)
                    || c.tokens.contains(&self.stem))
            {
                score = score.max(400 + (100 * min / max) as u32);
            }
        }
        if self.ext.is_none() {
            for dir in &c.dirs {
                if dir == a {
                    score = score.max(550);
                } else if a.len().min(dir.len()) >= 3 && bounded_levenshtein(a, dir, 1).is_some() {
                    score = score.max(420);
                }
            }
        }
        score
    }

    fn score(&self, c: &Self) -> u32 {
        let score = self.base_score(c);
        if score == 0 {
            return 0;
        }
        let suffix = self
            .dirs
            .iter()
            .rev()
            .zip(c.dirs.iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        let parents = &c.dirs[..c.dirs.len() - suffix];
        let shared = self.dirs[..self.dirs.len() - suffix]
            .iter()
            .filter(|d| parents.contains(d))
            .count();
        score + suffix.min(3) as u32 * 100 + shared.min(4) as u32 * 40
    }
}

// Only evaluate the diagonal band reachable within the edit budget.
fn bounded_levenshtein(a: &str, b: &str, max_dist: usize) -> Option<usize> {
    let (m, n) = (a.len(), b.len());
    if m.abs_diff(n) > max_dist {
        return None;
    }
    let mut row: Vec<_> = (0..=n).collect();
    for (i, x) in a.bytes().enumerate() {
        let start = i.saturating_sub(max_dist);
        let end = n.min(i + 1 + max_dist);
        let mut diag = row[start];
        row[start] = i + 1;
        for j in start..end {
            let above = row[j + 1];
            row[j + 1] = (diag + usize::from(x != b.as_bytes()[j])).min(1 + above.min(row[j]));
            diag = above;
        }
        if row[start..=end].iter().all(|&d| d > max_dist) {
            return None;
        }
    }
    (row[n] <= max_dist).then_some(row[n])
}
