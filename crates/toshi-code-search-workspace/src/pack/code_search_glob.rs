//! Ordered workspace-relative glob rules. A match can narrow, never extend, the search scope.

use std::collections::HashSet;

pub use super::{CompiledGlobFilter, GlobFilter};
use super::{ReadPolicy, SearchHit, WorkspaceCodeSearch, below_prefix};

/// Apply all scope restrictions before ranking cuts the result to `limit`.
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
    search.search_filtered_readable(query, limit, policy, |path| {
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
