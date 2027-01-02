//! Request validation, read scope and filters shared by the router and the search index.

use super::{path, tool};
use crate::FsError;
pub use toshi_code_search_client::spec::*;

impl From<SpecError> for FsError {
    fn from(error: SpecError) -> Self {
        Self::invalid_argument(error.field, error.message)
    }
}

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

pub fn code_search_args(call: Option<&ToolCall>) -> Result<(&ToolCall, CodeSearchArgs), FsError> {
    let call = call.ok_or_else(|| FsError::invalid_argument("call", "no tool call"))?;
    if call.name != CODE_SEARCH {
        return Err(FsError::invalid_argument(
            "call.name",
            format!("{:?} is not {CODE_SEARCH}", call.name),
        ));
    }
    let args = CodeSearchArgs::from_json(tool::arguments(&call.arguments)?)?;
    // Status is served by the separate git snapshot endpoint, not the workspace index.
    if args.mode()? == SearchMode::Status {
        return Err(FsError::invalid_argument(
            "mode",
            "use git_snapshot for status",
        ));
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
