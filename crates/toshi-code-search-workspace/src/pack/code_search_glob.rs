//! Ordered workspace-relative glob rules. A match can narrow, never extend, the search scope.

use std::collections::HashSet;

pub use super::{CompiledGlobFilter, GlobFilter};
use super::{ReadPolicy, SearchHit, WorkspaceCodeSearch, below_prefix};
use crate::code_search::DocClass;

/// Apply all scope restrictions before ranking cuts the result to `limit`. A prefix or glob that names generated code or
/// fixtures asks for them, so they are not ranked down.
pub(crate) fn kept_hits(
    search: &WorkspaceCodeSearch,
    query: &str,
    limit: usize,
    prefix: Option<&str>,
    policy: Option<&ReadPolicy>,
    gone: &[String],
    glob: Option<&CompiledGlobFilter>,
) -> Vec<SearchHit> {
    let gone: HashSet<&str> = gone.iter().map(String::as_str).collect();
    let rules = glob.map(CompiledGlobFilter::cache_key).unwrap_or_default();
    let wanted = rules.iter().filter(|(negated, _)| !negated);
    let asked = DocClass::asked_by_scope(prefix, wanted.map(|(_, pattern)| *pattern));
    search.search_scoped_readable(query, limit, policy, asked, |path| {
        prefix.is_none_or(|prefix| below_prefix(path, prefix))
            && !gone.contains(path)
            && glob.is_none_or(|g| g.matches(path))
    })
}

/// Existing ranking fixtures exercise the no-glob case.
#[cfg(test)]
pub(crate) fn unfiltered_hits(
    search: &WorkspaceCodeSearch,
    query: &str,
    limit: usize,
    prefix: Option<&str>,
    policy: Option<&ReadPolicy>,
    gone: &[String],
) -> Vec<SearchHit> {
    kept_hits(search, query, limit, prefix, policy, gone, None)
}
