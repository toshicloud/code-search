//! Request validation, read scope and filters shared by the router and the search index.

use super::{path, tool};
use crate::FsError;
use crate::git_history::DiffSpec;
use globset::GlobMatcher;

#[derive(Debug, Default)]
pub struct ToolCall {
    pub name: String,
    pub arguments: String,
}

#[derive(Debug)]
pub struct ToolCallRequest {
    pub call: Option<ToolCall>,
    pub cwd: String,
}

#[derive(Debug)]
pub struct SearchScope {
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
}

/// The name of the `code_search` tool, served over the router's live index rather than by a `Tool`.
pub const CODE_SEARCH: &str = "code_search";

/// The workspace's root ignore file, read with any folder below the workspace a search walks alone.
pub const GITIGNORE: &str = ".gitignore";

/// Most files one `code_search` answers, and how many it answers without a `limit`.
pub const MAX_LIMIT: usize = 25;
pub const DEFAULT_LIMIT: usize = 10;
/// Upper bound for explicit depth in a directional trace.
pub const MAX_TRANSITIVE_DEPTH: u8 = 10;

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(untagged)]
pub enum GlobFilter {
    One(String),
    Many(Vec<String>),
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
    pub fn compile(filter: &GlobFilter) -> Result<Self, FsError> {
        let patterns = match filter {
            GlobFilter::One(pattern) => std::slice::from_ref(pattern),
            GlobFilter::Many(patterns) => patterns.as_slice(),
        };
        if patterns.is_empty() {
            return Err(FsError::invalid_argument(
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
                return Err(FsError::invalid_argument(
                    "glob",
                    "glob pattern cannot be blank",
                ));
            }
            let matcher =
                super::search::matcher(rest).map_err(|e| FsError::invalid_argument("glob", e))?;
            rules.push(GlobRule { matcher, negated });
        }
        let has_positive = rules.iter().any(|rule| !rule.negated);
        Ok(Self {
            rules,
            has_positive,
        })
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

    /// Ordered rule identities for caches whose contents depend on admitted paths.
    pub fn cache_key(&self) -> Vec<(bool, &str)> {
        self.rules
            .iter()
            .map(|rule| (rule.negated, rule.matcher.glob().glob()))
            .collect()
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
) -> Result<TraceOptions, FsError> {
    let depth = match depth {
        None => None,
        Some(d) if (1..=i64::from(MAX_TRANSITIVE_DEPTH)).contains(&d) => Some(d as u8),
        Some(other) => {
            return Err(FsError::invalid_argument(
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
            return Err(FsError::invalid_argument(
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
    pub fn trace_options(&self) -> Result<TraceOptions, FsError> {
        parse_trace_options(self.depth, self.direction.as_deref())
    }

    pub fn mode(&self) -> Result<SearchMode, FsError> {
        match self.mode.as_deref() {
            None => Ok(SearchMode::Auto),
            Some("search") => Ok(SearchMode::Search),
            Some("trace") => Ok(SearchMode::Trace),
            Some("atlas") => Ok(SearchMode::Atlas),
            Some("slice") => Ok(SearchMode::Slice),
            Some("skeleton") => Ok(SearchMode::Skeleton),
            Some(other) => Err(FsError::invalid_argument(
                "mode",
                format!("{other:?} is not a valid mode (search, trace, atlas, slice, skeleton)"),
            )),
        }
    }

    pub fn diff_kind(&self) -> Result<Option<DiffKind<'_>>, FsError> {
        self.diff
            .as_deref()
            .map(DiffKind::parse)
            .transpose()
            .map_err(|reason| {
                FsError::invalid_argument(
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

/// Validate before planning the read scope or calling a history provider.
pub fn code_search_args(call: Option<&ToolCall>) -> Result<(&ToolCall, CodeSearchArgs), FsError> {
    let call = call.ok_or_else(|| FsError::invalid_argument("call", "no tool call"))?;
    if call.name != CODE_SEARCH {
        return Err(FsError::invalid_argument(
            "call.name",
            format!("{:?} is not {CODE_SEARCH}", call.name),
        ));
    }
    let args = serde_json::from_value::<CodeSearchArgs>(tool::arguments(&call.arguments)?)
        .map_err(|error| FsError::invalid_argument("arguments", error.to_string()))?;
    let mode = args.mode()?;
    if args
        .max_bytes
        .is_some_and(|cap| !(256..=32_768).contains(&cap))
    {
        return Err(FsError::invalid_argument(
            "max_bytes",
            "max_bytes must be between 256 and 32768",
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
            SearchMode::Search | SearchMode::Atlas | SearchMode::Slice
        ) {
            return Err(FsError::invalid_argument(
                "diff",
                "'diff' is only valid with mode='trace', mode='skeleton', or auto",
            ));
        }
        if args.to.is_some() {
            return Err(FsError::invalid_argument(
                "diff",
                "'diff' cannot be combined with 'to'",
            ));
        }
    }
    if let Some(to) = args.to.as_deref() {
        if to.trim().is_empty() {
            return Err(FsError::invalid_argument("to", "'to' must not be empty"));
        }
        if !matches!(mode, SearchMode::Auto | SearchMode::Trace) {
            return Err(FsError::invalid_argument(
                "to",
                "'to' is only valid with mode='trace' or auto",
            ));
        }
    }
    if args.query.trim().is_empty() && mode != SearchMode::Atlas && diff_kind.is_none() {
        if mode != SearchMode::Skeleton {
            return Err(FsError::invalid_argument(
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
            return Err(FsError::invalid_argument(
                "query",
                "mode='skeleton' requires query, glob, path_prefix, or diff",
            ));
        }
    }
    Ok((call, args))
}

/// `Tools/ScopeOf` for `code_search`: the folder [`resolve_search_folder`] names, and where it lies below the
/// session's `cwd`, that workspace's root `.gitignore`, whose rules a walk of the folder alone still keeps. That is
/// all the call reads; no sibling folder of it is in the lease.
pub fn code_search_scope(request: ToolCallRequest) -> Result<SearchScope, FsError> {
    let (_, args) = code_search_args(request.call.as_ref())?;
    let cwd = (!request.cwd.is_empty()).then_some(request.cwd.as_str());
    let folder = resolve_search_folder(args.path_prefix.as_deref(), cwd)?;
    let mut read_paths = vec![folder.clone()];
    if let Some(workspace) = cwd.and_then(|cwd| path::absolute(cwd).ok())
        && folder != workspace
        && within(&workspace, &folder)
    {
        read_paths.push(format!("{}/{GITIGNORE}", workspace.trim_end_matches('/')));
    }
    Ok(SearchScope {
        read_paths,
        write_paths: vec![],
    })
}

/// The folded folder a `code_search` with `path_prefix` reads for a session working in `cwd`: an absolute prefix is
/// that folder; a relative one is resolved against `cwd` and must stay below it, and none names `cwd` itself. With
/// no absolute `cwd` to name, a relative prefix or none is unscoped, as `grep` with no `path` is. `Tools/ScopeOf`
/// and the call both resolve it here, so the call reads only below the folder its scope leased.
pub fn resolve_search_folder(
    path_prefix: Option<&str>,
    cwd: Option<&str>,
) -> Result<String, FsError> {
    match path_prefix.filter(|raw| !raw.is_empty()) {
        Some(raw) if raw.starts_with('/') || raw.starts_with("agent://") => {
            path::absolute(raw).map_err(|error| FsError::invalid_argument("path_prefix", error))
        }
        raw => {
            let Some(cwd) = cwd else {
                let why = match raw {
                    Some(_) => {
                        "a workspace-relative prefix: the search reads the session's workspace"
                    }
                    None => "no path: the search reads the session's workspace",
                };
                return Err(tool::unscoped("path_prefix", why.to_owned()));
            };
            let workspace = path::absolute(cwd).map_err(|error| {
                tool::unscoped(
                    "path_prefix",
                    format!("the working directory is not one: {error}"),
                )
            })?;
            let Some(raw) = raw else {
                return Ok(workspace);
            };
            let folder = path::resolve(raw, Some(&workspace))
                .map_err(|error| FsError::invalid_argument("path_prefix", error))?;
            if !within(&workspace, &folder) {
                return Err(FsError::invalid_argument(
                    "path_prefix",
                    format!("{raw}: the prefix leaves the workspace {workspace}"),
                ));
            }
            Ok(folder)
        }
    }
}

/// Whether the folded `folder` is the folded `root` or lies below it.
pub fn within(root: &str, folder: &str) -> bool {
    folder == root || path::below(root, folder).is_some()
}

/// Whether the workspace-relative `path` is `prefix` or lies below it.
pub fn below_prefix(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
