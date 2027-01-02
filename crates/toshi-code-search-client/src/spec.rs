//! Request validation, trace options and ordered glob filters for code search.

use crate::git_history::DiffSpec;
use globset::{GlobBuilder, GlobMatcher};

/// Field-level validation failure for hosts that report structured errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecError {
    pub field: &'static str,
    pub message: String,
}

impl SpecError {
    fn invalid_argument(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for SpecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SpecError {}

/// A glob as ripgrep's `--glob` matches it: anchored at the folder searched when it holds a slash before its
/// last character, a name at any depth when it holds none.
pub fn matcher(glob: &str) -> Result<GlobMatcher, String> {
    let anchored = glob.trim_end_matches('/').contains('/');
    let glob = glob.strip_prefix('/').unwrap_or(glob);
    let glob = if anchored {
        glob.to_owned()
    } else {
        format!("**/{glob}")
    };
    GlobBuilder::new(&glob)
        .literal_separator(true)
        .backslash_escape(true)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|e| format!("not a glob: {e}"))
}

/// The name of the `code_search` tool.
pub const CODE_SEARCH: &str = "code_search";

/// The workspace's root ignore file, read with any folder below the workspace a search walks alone.
pub const GITIGNORE: &str = ".gitignore";

/// Most files one `code_search` answers, and how many it answers without a `limit`.
pub const MAX_LIMIT: usize = 25;
pub const DEFAULT_LIMIT: usize = 10;
/// Upper bound for explicit depth in a directional trace.
pub const MAX_TRANSITIVE_DEPTH: u8 = 10;
/// Bounds for `code_search`'s `max_bytes` cap. Values above [`MAX_MAX_BYTES`] are clamped instead of rejected.
pub const MIN_MAX_BYTES: usize = 256;
pub const MAX_MAX_BYTES: usize = 32_768;

/// Rewrite `args["max_bytes"]` in place when it is a `u64` above [`MAX_MAX_BYTES`].
pub fn clamp_max_bytes_json(args: &mut serde_json::Value) {
    if let Some(obj) = args.as_object_mut()
        && let Some(val) = obj.get_mut("max_bytes")
        && let Some(n) = val.as_u64()
        && n > MAX_MAX_BYTES as u64
    {
        *val = serde_json::Value::from(MAX_MAX_BYTES);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged)]
pub enum GlobFilter {
    One(String),
    Many(Vec<String>),
}

impl GlobFilter {
    pub fn patterns(&self) -> &[String] {
        match self {
            Self::One(pattern) => std::slice::from_ref(pattern),
            Self::Many(patterns) => patterns,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns().is_empty()
    }

    pub fn compile(&self) -> Result<CompiledGlobFilter, SpecError> {
        CompiledGlobFilter::compile(self)
    }
}

#[derive(Debug, Clone)]
struct GlobRule {
    matcher: GlobMatcher,
    negated: bool,
}

#[derive(Debug, Clone)]
pub struct CompiledGlobFilter {
    rules: Vec<GlobRule>,
    has_positive: bool,
}

impl CompiledGlobFilter {
    pub fn compile(filter: &GlobFilter) -> Result<Self, SpecError> {
        let patterns = filter.patterns();
        if patterns.is_empty() {
            return Err(SpecError::invalid_argument(
                "glob",
                "glob array cannot be empty",
            ));
        }
        let mut rules = Vec::with_capacity(patterns.len());
        for raw in patterns {
            let trimmed = raw.trim();
            let (negated, rest) = match trimmed.strip_prefix('!') {
                Some(rest) => (true, rest.trim()),
                None => (false, trimmed),
            };
            let rest = rest.trim_start_matches("./");
            if rest.is_empty() {
                return Err(SpecError::invalid_argument(
                    "glob",
                    "glob pattern cannot be blank",
                ));
            }
            let matcher = matcher(rest).map_err(|e| SpecError::invalid_argument("glob", e))?;
            rules.push(GlobRule { matcher, negated });
        }
        let has_positive = rules.iter().any(|rule| !rule.negated);
        Ok(Self {
            rules,
            has_positive,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn has_positive(&self) -> bool {
        self.has_positive
    }

    pub fn is_match(&self, rel_path: &str) -> bool {
        self.matches(rel_path)
    }

    pub fn matches(&self, rel_path: &str) -> bool {
        let mut matched = !self.has_positive;
        for rule in &self.rules {
            if rule.matcher.is_match(rel_path) {
                matched = !rule.negated;
            }
        }
        matched
    }

    /// Normalized patterns paired with their negation flags, in evaluation order.
    pub fn patterns(&self) -> impl Iterator<Item = (bool, &str)> {
        self.rules
            .iter()
            .map(|rule| (rule.negated, rule.matcher.glob().glob()))
    }

    /// Ordered rule identities for caches whose contents depend on admitted paths.
    pub fn cache_key(&self) -> Vec<(bool, &str)> {
        self.patterns().collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TraceDirection {
    Callers,
    Callees,
    #[default]
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TraceOptions {
    /// Maximum transitive depth (`1..=10`). `None` preserves default depth-2 caller behavior.
    pub depth: Option<u8>,
    pub direction: TraceDirection,
}

pub fn parse_trace_options(
    depth: Option<i64>,
    direction: Option<&str>,
) -> Result<TraceOptions, SpecError> {
    let depth = match depth {
        None => None,
        Some(d) if (1..=i64::from(MAX_TRANSITIVE_DEPTH)).contains(&d) => Some(d as u8),
        Some(other) => {
            return Err(SpecError::invalid_argument(
                "depth",
                format!("depth must be between 1 and {MAX_TRANSITIVE_DEPTH}, got {other}"),
            ));
        }
    };
    let direction = match direction {
        None | Some("both") => TraceDirection::Both,
        Some("callers") => TraceDirection::Callers,
        Some("callees") => TraceDirection::Callees,
        Some(other) => {
            return Err(SpecError::invalid_argument(
                "direction",
                format!("{other:?} is not a valid direction (callers, callees, both)"),
            ));
        }
    };
    Ok(TraceOptions { depth, direction })
}

impl TraceOptions {
    pub fn effective_depth(self) -> u8 {
        self.depth.unwrap_or(2).clamp(1, MAX_TRANSITIVE_DEPTH)
    }
}

/// A `code_search` call's arguments.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeSearchArgs {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub glob: Option<GlobFilter>,
    #[serde(default)]
    pub diff: Option<String>,
    #[serde(default)]
    pub depth: Option<i64>,
    #[serde(default)]
    pub direction: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchMode {
    Auto,
    Search,
    Trace,
    Atlas,
    Slice,
    Skeleton,
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind<'a> {
    Working,
    Staged,
    Ref(&'a str),
    Range(&'a str),
}

#[derive(Debug, Clone, Default)]
pub enum DiffSource {
    #[default]
    Unresolved,
    Fetched(Option<String>),
}

impl<'a> DiffKind<'a> {
    pub fn parse(raw: &'a str) -> Result<Self, String> {
        Ok(match DiffSpec::parse(raw)? {
            DiffSpec::Working => Self::Working,
            DiffSpec::Staged => Self::Staged,
            DiffSpec::Ref(_) => Self::Ref(raw),
            DiffSpec::Range(_) => Self::Range(raw),
        })
    }

    pub fn to_spec(self) -> DiffSpec {
        match self {
            Self::Working => DiffSpec::Working,
            Self::Staged => DiffSpec::Staged,
            Self::Ref(r) => DiffSpec::Ref(r.to_owned()),
            Self::Range(r) => DiffSpec::Range(r.to_owned()),
        }
    }

    pub fn is_staged(self) -> bool {
        self == Self::Staged
    }

    pub fn label(self) -> &'a str {
        match self {
            Self::Ref(r) | Self::Range(r) => r,
            _ if self.is_staged() => DiffSpec::Staged.label(),
            _ => DiffSpec::Working.label(),
        }
    }
}

impl CodeSearchArgs {
    pub fn trace_options(&self) -> Result<TraceOptions, SpecError> {
        parse_trace_options(self.depth, self.direction.as_deref())
    }

    pub fn mode(&self) -> Result<SearchMode, SpecError> {
        match self.mode.as_deref() {
            None => Ok(SearchMode::Auto),
            Some("search") => Ok(SearchMode::Search),
            Some("trace") => Ok(SearchMode::Trace),
            Some("atlas") => Ok(SearchMode::Atlas),
            Some("slice") => Ok(SearchMode::Slice),
            Some("skeleton") => Ok(SearchMode::Skeleton),
            Some("status") => Ok(SearchMode::Status),
            Some(other) => Err(SpecError::invalid_argument(
                "mode",
                format!(
                    "{other:?} is not a valid mode (search, trace, atlas, slice, skeleton, status)"
                ),
            )),
        }
    }

    pub fn diff_kind(&self) -> Result<Option<DiffKind<'_>>, SpecError> {
        self.diff
            .as_deref()
            .map(DiffKind::parse)
            .transpose()
            .map_err(|reason| {
                SpecError::invalid_argument(
                    "diff",
                    format!("expected working, unstaged, staged, <ref>, A..B or A...B: {reason}"),
                )
            })
    }

    /// How many hits the answer shows: `limit`, at most [`MAX_LIMIT`], or [`DEFAULT_LIMIT`] where it is absent or 0.
    pub fn display_limit(&self) -> usize {
        match self.limit {
            Some(0) | None => DEFAULT_LIMIT,
            Some(limit) => usize::try_from(limit).unwrap_or(MAX_LIMIT).min(MAX_LIMIT),
        }
    }

    pub fn is_trace(&self) -> bool {
        matches!(self.mode(), Ok(SearchMode::Trace))
    }

    pub fn is_auto(&self) -> bool {
        matches!(self.mode(), Ok(SearchMode::Auto))
    }
}

impl CodeSearchArgs {
    /// Parse and validate a JSON request without consuming it.
    pub fn parse(value: &serde_json::Value) -> Result<Self, String> {
        Self::from_json(value.clone()).map_err(|error| error.message)
    }

    /// Validate an owned request, preserving the offending field for diagnostics.
    pub fn from_json(mut value: serde_json::Value) -> Result<Self, SpecError> {
        clamp_max_bytes_json(&mut value);
        let args = serde_json::from_value::<Self>(value)
            .map_err(|error| SpecError::invalid_argument("arguments", error.to_string()))?;
        let mode = args.mode()?;
        if args.max_bytes.is_some_and(|cap| cap < MIN_MAX_BYTES) {
            return Err(SpecError::invalid_argument(
                "max_bytes",
                format!(
                    "max_bytes must be between {MIN_MAX_BYTES} and {MAX_MAX_BYTES} (values above {MAX_MAX_BYTES} are clamped)"
                ),
            ));
        }
        let diff_kind = args.diff_kind()?;
        args.trace_options()?;
        if let Some(filter) = &args.glob {
            CompiledGlobFilter::compile(filter)?;
        }
        if diff_kind.is_some() {
            if matches!(
                mode,
                SearchMode::Search | SearchMode::Atlas | SearchMode::Slice | SearchMode::Status
            ) {
                return Err(SpecError::invalid_argument(
                    "diff",
                    "'diff' is only valid with mode='trace', mode='skeleton', or auto",
                ));
            }
            if args.to.is_some() {
                return Err(SpecError::invalid_argument(
                    "diff",
                    "'diff' cannot be combined with 'to'",
                ));
            }
        }
        if let Some(to) = args.to.as_deref() {
            if to.trim().is_empty() {
                return Err(SpecError::invalid_argument("to", "'to' must not be empty"));
            }
            if !matches!(mode, SearchMode::Auto | SearchMode::Trace) {
                return Err(SpecError::invalid_argument(
                    "to",
                    "'to' is only valid with mode='trace' or auto",
                ));
            }
        }
        if args.query.trim().is_empty()
            && !matches!(mode, SearchMode::Atlas | SearchMode::Status)
            && diff_kind.is_none()
        {
            if mode != SearchMode::Skeleton {
                return Err(SpecError::invalid_argument(
                    "query",
                    "an empty query matches nothing",
                ));
            }
            if args.glob.is_none()
                && args
                    .path_prefix
                    .as_deref()
                    .is_none_or(|p| p.trim().is_empty())
            {
                return Err(SpecError::invalid_argument(
                    "query",
                    "mode='skeleton' requires query, glob, path_prefix, or diff",
                ));
            }
        }
        Ok(args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn max_bytes_above_cap_clamps_and_below_min_errors() {
        for raw in [64_000, 100_000, u64::MAX] {
            let args = CodeSearchArgs::parse(&json!({"query":"work", "max_bytes":raw})).unwrap();
            assert_eq!(args.max_bytes, Some(MAX_MAX_BYTES));
        }
        for raw in [1, 255] {
            let error =
                CodeSearchArgs::from_json(json!({"query":"work","max_bytes":raw})).unwrap_err();
            assert_eq!(error.field, "max_bytes");
            assert!(error.message.contains("max_bytes must be between"));
        }
    }

    #[test]
    fn status_is_a_standalone_request() {
        let args = CodeSearchArgs::parse(&json!({"mode":"status"})).unwrap();
        assert_eq!(args.mode(), Ok(SearchMode::Status));
        assert!(CodeSearchArgs::parse(&json!({"mode":"status","diff":"working"})).is_err());
    }

    #[test]
    fn clamp_max_bytes_json_rewrites_only_oversized_integers() {
        let mut oversized = json!({"query": "work", "max_bytes": 100_000});
        clamp_max_bytes_json(&mut oversized);
        assert_eq!(oversized["max_bytes"], json!(MAX_MAX_BYTES));

        let mut within = json!({"query": "work", "max_bytes": 1024});
        clamp_max_bytes_json(&mut within);
        assert_eq!(within["max_bytes"], json!(1024));

        let mut missing = json!({"query": "work"});
        clamp_max_bytes_json(&mut missing);
        assert!(missing.get("max_bytes").is_none());
    }
}
