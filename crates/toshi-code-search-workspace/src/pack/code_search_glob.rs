//! Ordered workspace-relative glob rules. A match can narrow, never extend, the search scope.

use std::collections::HashSet;

pub use super::{CompiledGlobFilter, GlobFilter};
use super::{ReadPolicy, SearchHit, WorkspaceCodeSearch, below_prefix};
use crate::code_search::DocClass;
use toshi_code_search::engine::SearchIntent;

pub(super) fn targets_tests(rules: &[(bool, &str)]) -> bool {
    rules.iter().any(|&(negated, pattern)| {
        !negated
            && pattern.split(|c: char| !c.is_alphanumeric()).any(|part| {
                matches!(
                    part.to_ascii_lowercase().as_str(),
                    "test" | "tests" | "spec" | "specs" | "conftest"
                )
            })
    })
}

// A basename glob is compiled as **/name; only a workspace-relative literal
// can single out a file. Replay prior matches only for these rare exceptions.
fn reinclusions<'a>(rules: &[(bool, &'a str)]) -> Vec<&'a str> {
    rules
        .iter()
        .enumerate()
        .filter_map(|(i, &(negated, path))| {
            if negated
                || path.contains(['*', '?', '[', '{', '\\'])
                || !rules[..i].iter().any(|r| r.0)
            {
                return None;
            }
            let previous = rules[..i].iter().rev().find(|(_, pattern)| {
                crate::pack::search::matcher(pattern).is_ok_and(|matcher| matcher.is_match(path))
            });
            previous.is_some_and(|r| r.0).then_some(path)
        })
        .collect()
}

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
    let preferred = reinclusions(&rules);
    let intent = SearchIntent {
        asked,
        wants_tests: targets_tests(&rules),
        preferred: &preferred,
    };
    search.search_with_intent(query, limit, policy, intent, |path| {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_reinclusion_wins_before_the_limit_and_negative_globs_do_not_ask_for_tests() {
        let mut search = WorkspaceCodeSearch::new("/w").unwrap();
        for path in [
            "a.rs",
            "b.rs",
            "c.rs",
            "d.rs",
            "e.rs",
            "f.rs",
            "slot/tests.rs",
        ] {
            search
                .upsert_on_edit(&format!("/w/src/{path}"), "pub fn redact() {}\n", None)
                .unwrap();
        }
        let query = |globs: &[&str]| {
            let filter = CompiledGlobFilter::compile(&GlobFilter::Many(
                globs.iter().map(|s| s.to_string()).collect(),
            ))
            .unwrap();
            kept_hits(&search, "redact", 1, None, None, &[], Some(&filter))
        };
        let included = query(&["src/**", "!**/*test*", "src/slot/tests.rs"]);
        assert_eq!(included[0].path, "src/slot/tests.rs");
        assert!(included[0].is_test_file);
        let excluded = query(&["src/**", "!**/*test*"]);
        assert_eq!(excluded[0].path, "src/a.rs");
        assert!(!excluded[0].is_test_file);
        assert!(!targets_tests(&[(true, "**/*test*"), (false, "src/**")]));
        assert!(targets_tests(&[(false, "**/*_test*.rs")]));
        assert!(targets_tests(&[(false, "**/__tests__/**")]));
        assert!(targets_tests(&[(false, "**/*.spec.ts")]));
    }
}
